package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"lantern/internal/identity"
)

// How often the agent asks LanternHome about this box: often while it waits
// to be claimed (so the setup Wi-Fi locks soon after), less once claimed (often
// enough to learn of a move to another box when the hub's poke didn't reach us).
var (
	SetupEveryUnclaimed = time.Minute
	SetupEveryClaimed   = 10 * time.Minute
)

// CloudSetup registers the box with LanternHome for setup without a card
// (POST /api/devices/setup, signed with the box's key) and keeps
// State.Claimed up to date. Only the wizard code's hash is sent.
type CloudSetup struct {
	URL      string // LanternHome
	ID       *identity.Identity
	Store    *Store
	Model    string
	Version  string
	PiSerial string
	HTTP     *http.Client
	Log      *slog.Logger
	Now      func() time.Time
	// OnMigration gets the cloud's word on a move to or from this box (migrate.go) after each check;
	// nil when nothing is moving.
	OnMigration func(*MigrationInfo)

	mu     sync.Mutex
	offset time.Duration // the cloud's clock minus ours, after a "clock" reply
	lastTS int64
}

func (c *CloudSetup) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// Check asks once: "claimed" or "unclaimed", and saves it.
func (c *CloudSetup) Check(ctx context.Context) (string, error) {
	for attempt := 0; ; attempt++ {
		st := c.Store.Get()
		c.mu.Lock()
		ts := c.now().Add(c.offset).UnixMilli()
		if ts <= c.lastTS {
			ts = c.lastTS + 1
		}
		c.lastTS = ts
		c.mu.Unlock()
		req := map[string]any{"device_id": c.ID.DeviceID, "public_key": c.ID.PublicKey(), "ts": ts,
			"model": c.Model, "version": c.Version, "pi_serial": c.PiSerial}
		// What an old box encrypts its data to when this box takes over its hub (migrate.go).
		if k := BoxKey(c.ID); k != nil {
			req["box_key"] = base64.StdEncoding.EncodeToString(k.PublicKey().Bytes())
		}
		if !st.Claimed {
			req["claim_hash"] = ClaimHash(ClaimCode(c.ID, st.ResetEpoch))
		}
		body, _ := json.Marshal(req)
		hr, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(c.URL, "/")+"/api/devices/setup", bytes.NewReader(body))
		if err != nil {
			return "", err
		}
		hr.Header.Set("Content-Type", "application/json")
		hr.Header.Set("User-Agent", "lantern-agent/"+c.Version)
		hr.Header.Set("X-Lantern-Signature", c.ID.Sign(body))
		client := c.HTTP
		if client == nil {
			client = &http.Client{Timeout: 20 * time.Second}
		}
		resp, err := client.Do(hr)
		if err != nil {
			return "", err
		}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
		resp.Body.Close()
		var out struct {
			State      string         `json:"state"`
			Error      string         `json:"error"`
			ServerTime int64          `json:"server_time"`
			Migration  *MigrationInfo `json:"migration"`
		}
		_ = json.Unmarshal(raw, &out)
		if resp.StatusCode == http.StatusUnauthorized && (out.Error == "clock" || out.Error == "replayed") && out.ServerTime > 0 && attempt == 0 {
			c.mu.Lock()
			c.offset = time.UnixMilli(out.ServerTime).Sub(c.now())
			c.mu.Unlock()
			continue
		}
		if resp.StatusCode != http.StatusOK || (out.State != "claimed" && out.State != "unclaimed") {
			return "", &setupError{status: resp.StatusCode, msg: out.Error}
		}
		claimed := out.State == "claimed"
		if claimed != st.Claimed {
			if err := c.Store.Update(func(s *State) { s.Claimed = claimed }); err != nil {
				return out.State, err
			}
			c.Log.Info("agent: LanternHome says this box is "+out.State, "device_id", c.ID.DeviceID)
		}
		if c.OnMigration != nil {
			c.OnMigration(out.Migration)
		}
		return out.State, nil
	}
}

// nextTS is a check-in timestamp: the cloud's clock (after a "clock" reply), always increasing.
func (c *CloudSetup) nextTS() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	ts := c.now().Add(c.offset).UnixMilli()
	if ts <= c.lastTS {
		ts = c.lastTS + 1
	}
	c.lastTS = ts
	return ts
}

func (c *CloudSetup) client() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{Timeout: 20 * time.Second}
}

// Migrate is one signed request about a move (POST /api/devices/migration): op is "status", "fail" or
// "imported". The reply is the cloud's view of the move.
func (c *CloudSetup) Migrate(ctx context.Context, id, op string, extra map[string]any) (*MigrationInfo, error) {
	for attempt := 0; ; attempt++ {
		req := map[string]any{"device_id": c.ID.DeviceID, "ts": c.nextTS(), "migration": id, "op": op}
		for k, v := range extra {
			req[k] = v
		}
		body, _ := json.Marshal(req)
		hr, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(c.URL, "/")+"/api/devices/migration", bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		hr.Header.Set("Content-Type", "application/json")
		hr.Header.Set("User-Agent", "lantern-agent/"+c.Version)
		hr.Header.Set("X-Lantern-Signature", c.ID.Sign(body))
		var out struct {
			Migration  *MigrationInfo `json:"migration"`
			Error      string         `json:"error"`
			ServerTime int64          `json:"server_time"`
		}
		status, err := c.do(hr, &out)
		if err != nil {
			return nil, err
		}
		if c.retryClock(status, out.Error, out.ServerTime, attempt) {
			continue
		}
		if status != http.StatusOK || out.Migration == nil {
			return nil, &setupError{status: status, msg: out.Error}
		}
		return out.Migration, nil
	}
}

// snapshotRequest signs a snapshot transfer: the request rides in X-Lantern-Request, so the body can
// be the snapshot itself.
func (c *CloudSetup) snapshotRequest(ctx context.Context, method, id, op string, extra map[string]any, body io.Reader) (*http.Request, error) {
	req := map[string]any{"device_id": c.ID.DeviceID, "ts": c.nextTS(), "migration": id, "op": op}
	for k, v := range extra {
		req[k] = v
	}
	signed, _ := json.Marshal(req)
	hr, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(c.URL, "/")+"/api/devices/migration/snapshot", body)
	if err != nil {
		return nil, err
	}
	hr.Header.Set("User-Agent", "lantern-agent/"+c.Version)
	hr.Header.Set("X-Lantern-Request", base64.StdEncoding.EncodeToString(signed))
	hr.Header.Set("X-Lantern-Signature", c.ID.Sign(signed))
	return hr, nil
}

// Upload sends the old box's encrypted snapshot.
func (c *CloudSetup) Upload(ctx context.Context, id string, blob []byte) (*MigrationInfo, error) {
	sum := sha256.Sum256(blob)
	for attempt := 0; ; attempt++ {
		hr, err := c.snapshotRequest(ctx, http.MethodPut, id, "upload", map[string]any{"size": len(blob), "sha256": hex.EncodeToString(sum[:])}, bytes.NewReader(blob))
		if err != nil {
			return nil, err
		}
		hr.Header.Set("Content-Type", "application/octet-stream")
		hr.ContentLength = int64(len(blob))
		var out struct {
			Migration  *MigrationInfo `json:"migration"`
			Error      string         `json:"error"`
			ServerTime int64          `json:"server_time"`
		}
		status, err := c.do(hr, &out)
		if err != nil {
			return nil, err
		}
		if c.retryClock(status, out.Error, out.ServerTime, attempt) {
			continue
		}
		if status != http.StatusOK || out.Migration == nil {
			return nil, &setupError{status: status, msg: out.Error}
		}
		return out.Migration, nil
	}
}

// Download fetches the snapshot for the new box and checks it against the sha256 the cloud recorded.
func (c *CloudSetup) Download(ctx context.Context, id string, max int64) ([]byte, error) {
	for attempt := 0; ; attempt++ {
		hr, err := c.snapshotRequest(ctx, http.MethodGet, id, "download", nil, nil)
		if err != nil {
			return nil, err
		}
		cl := *c.client()
		cl.Timeout = 5 * time.Minute
		resp, err := cl.Do(hr)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != http.StatusOK {
			raw, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
			resp.Body.Close()
			var out struct {
				Error      string `json:"error"`
				ServerTime int64  `json:"server_time"`
			}
			_ = json.Unmarshal(raw, &out)
			if c.retryClock(resp.StatusCode, out.Error, out.ServerTime, attempt) {
				continue
			}
			return nil, &setupError{status: resp.StatusCode, msg: out.Error}
		}
		blob, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
		resp.Body.Close()
		if err != nil {
			return nil, err
		}
		if int64(len(blob)) > max {
			return nil, errors.New("the snapshot is too large")
		}
		sum := sha256.Sum256(blob)
		if want := resp.Header.Get("X-Lantern-Sha256"); want != "" && want != hex.EncodeToString(sum[:]) {
			return nil, errors.New("the snapshot arrived damaged (sha256)")
		}
		return blob, nil
	}
}

func (c *CloudSetup) do(hr *http.Request, out any) (int, error) {
	resp, err := c.client().Do(hr)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	_ = json.Unmarshal(raw, out)
	return resp.StatusCode, nil
}

// retryClock adopts the cloud's clock after a first "clock" refusal; true means sign again.
func (c *CloudSetup) retryClock(status int, msg string, serverTime int64, attempt int) bool {
	if status != http.StatusUnauthorized || msg != "clock" || serverTime <= 0 || attempt > 0 {
		return false
	}
	c.mu.Lock()
	c.offset = time.UnixMilli(serverTime).Sub(c.now())
	c.mu.Unlock()
	return true
}

type setupError struct {
	status int
	msg    string
}

func (e *setupError) Error() string {
	return "LanternHome answered " + http.StatusText(e.status) + ": " + e.msg
}

// Run checks whenever online() says the box is online, until ctx ends.
func (c *CloudSetup) Run(ctx context.Context, online func() bool) {
	wait := 10 * time.Second
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		if online != nil && !online() {
			wait = 10 * time.Second
			continue
		}
		state, err := c.Check(ctx)
		switch {
		case err != nil:
			c.Log.Warn("agent: couldn't reach LanternHome", "err", err)
			wait = SetupEveryUnclaimed
		case state == "claimed":
			wait = SetupEveryClaimed
		default:
			wait = SetupEveryUnclaimed
		}
	}
}
