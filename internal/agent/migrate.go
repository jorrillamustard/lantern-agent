package agent

// Moving a hub to a new box. LanternHome keeps the hub and
// swaps the box serving it; the boxes' agents move the data. The old box's agent has both apps freeze and
// hand over their parts, bundles them, encrypts the bundle to the new box's X25519 key and uploads it.
// The new box's agent downloads it, hands each app its part, and once every app has brought its part in,
// tells LanternHome, which cuts over and tells the old box to wipe itself.
//
// The apps keep their own formats: to the agent a part is bytes. They follow the agent over the socket
// (GET /v1/migrate?app=…, then PUT or GET their part and POST when done).

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"lantern/internal/identity"
)

const (
	// MaxSnapshotBytes is the most the cloud relays.
	MaxSnapshotBytes = 32 << 20
	// MaxPartBytes is the most one app may hand over.
	MaxPartBytes = 24 << 20
	// The old box waits this long for every app that's running to hand over its part.
	CollectTimeout = 5 * time.Minute
	// The new box waits this long for every app to bring its part in.
	ApplyTimeout = 10 * time.Minute
	// Apps are told to wipe for this long after a move wiped them (they restart once, by epoch).
	WipeShown = time.Hour
	// An app that asked this recently is running, so the old box waits for its part.
	appSeen = 30 * time.Second
	// The old box gives apps this long after a move starts to ask, before it decides who's running.
	collectGrace = 10 * time.Second
)

// MigrateEvery is how often the agent asks the cloud while a move is under way.
var MigrateEvery = 5 * time.Second

var appName = regexp.MustCompile(`^[a-z]{1,16}$`)

// MigrationInfo is the cloud's view of a move, for this box.
type MigrationInfo struct {
	ID             string `json:"id"`
	Role           string `json:"role"`  // export | import
	State          string `json:"state"` // freezing uploaded importing imported done failed cancelled (gone: the cloud no longer knows it)
	Error          string `json:"error,omitempty"`
	ToDevice       string `json:"to_device,omitempty"`
	ToKey          string `json:"to_key,omitempty"`
	FromDevice     string `json:"from_device,omitempty"`
	SnapshotSHA256 string `json:"snapshot_sha256,omitempty"`
	SnapshotSize   int64  `json:"snapshot_size,omitempty"`
}

// BoxKey is this box's X25519 key, for snapshots encrypted to it. Derived from the box's key, so
// nothing more is stored; nil if the identity has no private key here (an app's agent-backed identity).
func BoxKey(id *identity.Identity) *ecdh.PrivateKey {
	secret := id.Secret("migrate-x25519")
	if secret == nil {
		return nil
	}
	k, err := ecdh.X25519().NewPrivateKey(secret)
	if err != nil {
		return nil
	}
	return k
}

const sealMagic = "LMIG1\n"

func sealKey(shared, ephPub, toPub []byte, migration string) (cipher.AEAD, error) {
	salt := append(append([]byte{}, ephPub...), toPub...)
	key, err := hkdf.Key(sha256.New, shared, salt, "lantern-migrate-v1:"+migration, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// SealSnapshot encrypts plain to the new box's X25519 key (base64 raw), bound to the move's ID:
// "LMIG1\n" | ephemeral public key (32) | nonce (12) | AES-256-GCM ciphertext.
func SealSnapshot(toKey, migration string, plain []byte) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(toKey)
	if err != nil {
		return nil, errors.New("the new box's key isn't base64")
	}
	to, err := ecdh.X25519().NewPublicKey(raw)
	if err != nil {
		return nil, fmt.Errorf("the new box's key: %w", err)
	}
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	shared, err := eph.ECDH(to)
	if err != nil {
		return nil, err
	}
	aead, err := sealKey(shared, eph.PublicKey().Bytes(), raw, migration)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	out := append([]byte(sealMagic), eph.PublicKey().Bytes()...)
	out = append(out, nonce...)
	return aead.Seal(out, nonce, plain, []byte(migration)), nil
}

// OpenSnapshot decrypts a SealSnapshot blob with this box's key.
func OpenSnapshot(key *ecdh.PrivateKey, migration string, blob []byte) ([]byte, error) {
	if key == nil {
		return nil, errors.New("no box key")
	}
	if len(blob) < len(sealMagic)+32+12+16 || string(blob[:len(sealMagic)]) != sealMagic {
		return nil, errors.New("not a Lantern snapshot")
	}
	rest := blob[len(sealMagic):]
	eph, err := ecdh.X25519().NewPublicKey(rest[:32])
	if err != nil {
		return nil, err
	}
	shared, err := key.ECDH(eph)
	if err != nil {
		return nil, err
	}
	aead, err := sealKey(shared, rest[:32], key.PublicKey().Bytes(), migration)
	if err != nil {
		return nil, err
	}
	nonce := rest[32 : 32+aead.NonceSize()]
	plain, err := aead.Open(nil, nonce, rest[32+aead.NonceSize():], []byte(migration))
	if err != nil {
		return nil, errors.New("the snapshot isn't for this box, or is damaged")
	}
	return plain, nil
}

type manifest struct {
	V          int      `json:"v"`
	Migration  string   `json:"migration"`
	FromDevice string   `json:"from_device"`
	Created    int64    `json:"created"`
	Parts      []string `json:"parts"`
}

// bundle packs the apps' parts: a gzipped tar of manifest.json and parts/<app>.
func bundle(m manifest, parts map[string][]byte) ([]byte, error) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	add := func(name string, b []byte) error {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(b)), ModTime: time.UnixMilli(m.Created)}); err != nil {
			return err
		}
		_, err := tw.Write(b)
		return err
	}
	m.V = 1
	m.Parts = m.Parts[:0]
	for app := range parts {
		m.Parts = append(m.Parts, app)
	}
	sort.Strings(m.Parts)
	mb, _ := json.Marshal(m)
	if err := add("manifest.json", mb); err != nil {
		return nil, err
	}
	for _, app := range m.Parts {
		if err := add("parts/"+app, parts[app]); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// unbundle reads a bundle back, at most MaxSnapshotBytes unpacked per part.
func unbundle(b []byte) (manifest, map[string][]byte, error) {
	var m manifest
	gz, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return m, nil, errors.New("the snapshot isn't a bundle")
	}
	tr := tar.NewReader(gz)
	parts := map[string][]byte{}
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return m, nil, fmt.Errorf("the bundle is damaged: %w", err)
		}
		data, err := io.ReadAll(io.LimitReader(tr, MaxPartBytes+1))
		if err != nil || len(data) > MaxPartBytes {
			return m, nil, errors.New("the bundle is damaged or too large")
		}
		switch {
		case h.Name == "manifest.json":
			if err := json.Unmarshal(data, &m); err != nil {
				return m, nil, errors.New("the bundle's manifest is damaged")
			}
		case strings.HasPrefix(h.Name, "parts/") && appName.MatchString(strings.TrimPrefix(h.Name, "parts/")):
			parts[strings.TrimPrefix(h.Name, "parts/")] = data
		}
	}
	if m.V != 1 {
		return m, nil, errors.New("the bundle is from a newer agent; update this box")
	}
	return m, parts, nil
}

// Mover is LanternHome's side of a move (CloudSetup).
type Mover interface {
	Migrate(ctx context.Context, id, op string, extra map[string]any) (*MigrationInfo, error)
	Upload(ctx context.Context, id string, blob []byte) (*MigrationInfo, error)
	Download(ctx context.Context, id string, max int64) ([]byte, error)
}

// Migrator runs this box's part of a move.
type Migrator struct {
	ID    *identity.Identity
	Store *Store
	Cloud Mover
	Dir   string // parts on their way: <Dir>/<move>/<app>
	Log   *slog.Logger
	Now   func() time.Time
	// Check asks LanternHome about this box now (CloudSetup.Check, which reports moves to Observe).
	Check func(ctx context.Context)
	// ForgetWiFi runs when the old box wipes itself (nil without Wi-Fi).
	ForgetWiFi func(ctx context.Context)

	mu     sync.Mutex
	seen   map[string]time.Time
	latest *MigrationInfo
	poke   chan struct{}
}

func (m *Migrator) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

func (m *Migrator) poked() chan struct{} {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.poke == nil {
		m.poke = make(chan struct{}, 1)
	}
	return m.poke
}

// Poke has the agent look now (the hub heard from the cloud, or an app handed something over).
func (m *Migrator) Poke() {
	select {
	case m.poked() <- struct{}{}:
	default:
	}
}

// Observe takes the cloud's word on a move from a setup check-in.
func (m *Migrator) Observe(info *MigrationInfo) {
	if info == nil {
		return
	}
	st := m.Store.Get()
	if st.Move == nil && info.ID == st.LastMove {
		return
	}
	m.mu.Lock()
	m.latest = info
	m.mu.Unlock()
	m.Poke()
}

// Run follows moves until ctx ends: every MigrateEvery while one is under way, else when poked.
func (m *Migrator) Run(ctx context.Context) {
	poke := m.poked()
	for {
		var tick <-chan time.Time
		if m.Store.Get().Move != nil {
			tick = time.After(MigrateEvery)
		}
		checkCloud := false
		select {
		case <-ctx.Done():
			return
		case <-poke:
			checkCloud = true
		case <-tick:
		}
		m.Round(ctx, checkCloud)
	}
}

// Round is one look at the move: the cloud's state, then whatever this box does next.
func (m *Migrator) Round(ctx context.Context, checkCloud bool) {
	st := m.Store.Get()
	var info *MigrationInfo
	if st.Move != nil {
		got, err := m.Cloud.Migrate(ctx, st.Move.ID, "status", nil)
		var se *setupError
		switch {
		case err == nil:
			info = got
		case errors.As(err, &se) && se.status == http.StatusNotFound:
			info = &MigrationInfo{ID: st.Move.ID, Role: st.Move.Role, State: "gone"}
		default:
			m.Log.Warn("move: couldn't reach LanternHome", "err", err)
			m.timeouts(ctx)
			return
		}
	} else {
		m.mu.Lock()
		info, m.latest = m.latest, nil
		m.mu.Unlock()
		if info == nil && checkCloud && m.Check != nil {
			m.Check(ctx)
			m.mu.Lock()
			info, m.latest = m.latest, nil
			m.mu.Unlock()
		}
	}
	if info == nil {
		return
	}
	if st.Move == nil && info.ID == st.LastMove {
		return
	}
	switch info.Role {
	case "export":
		m.export(ctx, info)
	case "import":
		m.importing(ctx, info)
	}
}

func (m *Migrator) partsDir(id string) string { return filepath.Join(m.Dir, filepath.Base(id)) }

func (m *Migrator) setMove(f func(*Move)) {
	_ = m.Store.Update(func(s *State) {
		if s.Move != nil {
			f(s.Move)
		}
	})
}

// finish forgets a move that's over; the apps go back to normal (a frozen app restarts).
func (m *Migrator) finish(id string) {
	_ = m.Store.Update(func(s *State) {
		if s.Move != nil && s.Move.ID == id {
			s.Move = nil
		}
		s.LastMove = id
	})
	_ = os.RemoveAll(m.partsDir(id))
}

// wipe has both apps start over: a new reset epoch, as after a local reset. The old box also forgets
// its Wi-Fi and its claim, and comes back as a fresh box.
func (m *Migrator) wipe(ctx context.Context, id string, oldBox bool) {
	_ = m.Store.Update(func(s *State) {
		s.ResetEpoch++
		s.Move = nil
		s.LastMove = id
		s.Wiped = &Wipe{Epoch: s.ResetEpoch, At: m.now().UnixMilli()}
		if oldBox {
			s.Claimed = false
		}
	})
	_ = os.RemoveAll(m.partsDir(id))
	m.Log.Warn("move: wiping both apps' data", "move", id, "old_box", oldBox, "reset_epoch", m.Store.Get().ResetEpoch)
	if oldBox && m.ForgetWiFi != nil {
		m.ForgetWiFi(ctx)
	}
}

func (m *Migrator) fail(ctx context.Context, id, msg string) {
	m.Log.Error("move: giving up", "move", id, "err", msg)
	if _, err := m.Cloud.Migrate(ctx, id, "fail", map[string]any{"error": msg}); err != nil {
		m.Log.Warn("move: couldn't tell LanternHome", "err", err)
	}
}

// export is the old box: collect the apps' parts, then upload, then stay frozen until it's over.
func (m *Migrator) export(ctx context.Context, info *MigrationInfo) {
	st := m.Store.Get()
	ours := st.Move != nil && st.Move.ID == info.ID
	switch info.State {
	case "freezing", "uploaded", "importing", "imported":
		if !ours {
			phase := "collect"
			if info.State != "freezing" {
				phase = "uploaded"
			}
			_ = m.Store.Update(func(s *State) {
				s.Move = &Move{ID: info.ID, Role: "export", Phase: phase, ToKey: info.ToKey, Started: m.now().UnixMilli()}
				s.Wiped = nil
			})
			m.Log.Info("move: this box's hub is moving to another box; the apps freeze", "move", info.ID, "to", info.ToDevice)
			if phase == "collect" {
				_ = os.MkdirAll(m.partsDir(info.ID), 0o700)
			}
			st = m.Store.Get()
		}
		if info.State == "freezing" && st.Move.Phase == "collect" {
			m.collect(ctx, info, st.Move)
		}
	case "done":
		m.Log.Info("move: the new box took over; this box starts over", "move", info.ID)
		m.wipe(ctx, info.ID, true)
	default: // failed, cancelled, gone
		if ours {
			m.Log.Warn("move: it didn't happen; the apps carry on", "move", info.ID, "state", info.State, "err", info.Error)
		}
		m.finish(info.ID)
	}
}

func (m *Migrator) collect(ctx context.Context, info *MigrationInfo, mv *Move) {
	started := time.UnixMilli(mv.Started)
	if m.now().Sub(started) < collectGrace {
		return
	}
	dir := m.partsDir(mv.ID)
	parts := map[string][]byte{}
	var missing []string
	for _, app := range m.running() {
		b, err := os.ReadFile(filepath.Join(dir, app))
		if err != nil {
			missing = append(missing, app)
			continue
		}
		parts[app] = b
	}
	if len(missing) > 0 || len(parts) == 0 {
		if m.now().Sub(started) > CollectTimeout {
			what := "no app"
			if len(missing) > 0 {
				what = strings.Join(missing, " and ")
			}
			m.fail(ctx, mv.ID, what+" didn't hand over its data")
			m.finish(mv.ID)
		}
		return
	}
	key := info.ToKey
	if key == "" {
		key = mv.ToKey
	}
	plain, err := bundle(manifest{Migration: mv.ID, FromDevice: m.ID.DeviceID, Created: m.now().UnixMilli()}, parts)
	if err == nil && len(plain) > MaxSnapshotBytes-64 {
		err = fmt.Errorf("this box's data is %d MB; a move takes at most %d MB", len(plain)>>20, MaxSnapshotBytes>>20)
	}
	var blob []byte
	if err == nil {
		blob, err = SealSnapshot(key, mv.ID, plain)
	}
	if err != nil {
		m.fail(ctx, mv.ID, err.Error())
		m.finish(mv.ID)
		return
	}
	if _, err := m.Cloud.Upload(ctx, mv.ID, blob); err != nil {
		m.Log.Warn("move: upload failed; trying again", "err", err)
		return
	}
	m.setMove(func(x *Move) { x.Phase = "uploaded" })
	_ = os.RemoveAll(dir)
	m.Log.Info("move: uploaded this box's data, encrypted to the new box", "move", mv.ID, "bytes", len(blob), "apps", strings.Join(m.running(), ","))
}

// importing is the new box: download, hand the apps their parts, report back.
func (m *Migrator) importing(ctx context.Context, info *MigrationInfo) {
	st := m.Store.Get()
	ours := st.Move != nil && st.Move.ID == info.ID && st.Move.Phase == "apply"
	switch info.State {
	case "uploaded", "importing":
		if !ours {
			m.download(ctx, info)
			return
		}
		m.applied(ctx, st.Move)
	case "imported":
		if ours {
			m.applied(ctx, st.Move)
		}
	case "done":
		m.Log.Info("move: this box took over the hub", "move", info.ID)
		m.finish(info.ID)
	case "freezing":
	default: // failed, cancelled, gone
		if ours {
			// The apps may already run the moved data (a Matter fabric must only run on one box).
			m.wipe(ctx, info.ID, false)
			return
		}
		m.finish(info.ID)
	}
}

func (m *Migrator) download(ctx context.Context, info *MigrationInfo) {
	blob, err := m.Cloud.Download(ctx, info.ID, MaxSnapshotBytes)
	if err != nil {
		m.Log.Warn("move: download failed; trying again", "err", err)
		return
	}
	plain, err := OpenSnapshot(BoxKey(m.ID), info.ID, blob)
	var man manifest
	var parts map[string][]byte
	if err == nil {
		man, parts, err = unbundle(plain)
	}
	if err == nil && man.Migration != info.ID {
		err = errors.New("the snapshot is for another move")
	}
	if err == nil && len(parts) == 0 {
		err = errors.New("the snapshot is empty")
	}
	dir := m.partsDir(info.ID)
	if err == nil {
		_ = os.RemoveAll(dir)
		err = os.MkdirAll(dir, 0o700)
	}
	var apps []string
	for app, b := range parts {
		if err != nil {
			break
		}
		err = os.WriteFile(filepath.Join(dir, app), b, 0o600)
		apps = append(apps, app)
	}
	if err != nil {
		m.fail(ctx, info.ID, err.Error())
		m.finish(info.ID)
		return
	}
	sort.Strings(apps)
	_ = m.Store.Update(func(s *State) {
		s.Move = &Move{ID: info.ID, Role: "import", Phase: "apply", Apps: apps, Done: map[string]string{}, Started: m.now().UnixMilli()}
		s.Wiped = nil
	})
	m.Log.Info("move: downloaded the old box's data; the apps bring it in", "move", info.ID, "apps", strings.Join(apps, ","))
}

// applied reports once every app brought its part in (or one couldn't).
func (m *Migrator) applied(ctx context.Context, mv *Move) {
	var errs []string
	for _, app := range mv.Apps {
		e, ok := mv.Done[app]
		if !ok {
			if m.now().Sub(time.UnixMilli(mv.Started)) > ApplyTimeout {
				m.fail(ctx, mv.ID, app+" didn't bring its data in")
				m.wipe(ctx, mv.ID, false)
			}
			return
		}
		if e != "" {
			errs = append(errs, app+": "+e)
		}
	}
	if len(errs) > 0 {
		m.fail(ctx, mv.ID, strings.Join(errs, "; "))
		m.wipe(ctx, mv.ID, false)
		return
	}
	info, err := m.Cloud.Migrate(ctx, mv.ID, "imported", nil)
	if err != nil {
		m.Log.Warn("move: couldn't report the import; trying again", "err", err)
		return
	}
	if info.State == "done" {
		m.Log.Info("move: done; this box serves the hub now", "move", mv.ID)
		m.finish(mv.ID)
	}
}

// timeouts apply even while LanternHome can't be reached.
func (m *Migrator) timeouts(ctx context.Context) {
	st := m.Store.Get()
	if st.Move == nil {
		return
	}
	age := m.now().Sub(time.UnixMilli(st.Move.Started))
	// Unreachable for this long, the cloud times the move out too; an old box resumes, a new one that
	// may run the moved data starts over.
	if age > MigrateIdleLocal {
		if st.Move.Role == "import" && st.Move.Phase == "apply" {
			m.wipe(ctx, st.Move.ID, false)
		} else {
			m.finish(st.Move.ID)
		}
	}
}

// MigrateIdleLocal is how long a move may go without word from LanternHome before this box gives up
// on its own (a bit past the cloud's own 30 minutes).
var MigrateIdleLocal = 40 * time.Minute

func (m *Migrator) sawApp(app string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.seen == nil {
		m.seen = map[string]time.Time{}
	}
	m.seen[app] = m.now()
}

// running is the apps that asked lately, so are on this box and running.
func (m *Migrator) running() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []string
	for app, at := range m.seen {
		if m.now().Sub(at) < appSeen {
			out = append(out, app)
		}
	}
	sort.Strings(out)
	return out
}

// AppStatus is what an app is told: {} when nothing is moving.
type AppStatus struct {
	ID    string `json:"id,omitempty"`
	Role  string `json:"role,omitempty"`
	Phase string `json:"phase,omitempty"` // export: export | frozen. import: apply | wait. wipe (with epoch)
	Epoch *int   `json:"epoch,omitempty"`
}

func (m *Migrator) appStatus(app string) AppStatus {
	m.sawApp(app)
	st := m.Store.Get()
	if mv := st.Move; mv != nil {
		out := AppStatus{ID: mv.ID, Role: mv.Role}
		switch mv.Role {
		case "export":
			out.Phase = "frozen"
			if mv.Phase == "collect" {
				if _, err := os.Stat(filepath.Join(m.partsDir(mv.ID), app)); err != nil {
					out.Phase = "export"
				}
			}
		case "import":
			out.Phase = "wait"
			if _, done := mv.Done[app]; mv.Phase == "apply" && !done && contains(mv.Apps, app) {
				out.Phase = "apply"
			}
		}
		return out
	}
	if w := st.Wiped; w != nil && m.now().Sub(time.UnixMilli(w.At)) < WipeShown {
		epoch := w.Epoch
		return AppStatus{ID: st.LastMove, Phase: "wipe", Epoch: &epoch}
	}
	return AppStatus{}
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// handle serves the apps' move endpoints on the socket.
func (m *Migrator) handle(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/migrate", func(w http.ResponseWriter, r *http.Request) {
		app := r.URL.Query().Get("app")
		if !appName.MatchString(app) {
			writeJSON(w, 400, map[string]string{"error": "app is required"})
			return
		}
		writeJSON(w, 200, m.appStatus(app))
	})
	mux.HandleFunc("POST /v1/migrate/check", func(w http.ResponseWriter, r *http.Request) {
		m.Poke()
		writeJSON(w, 200, map[string]bool{"ok": true})
	})
	mux.HandleFunc("PUT /v1/migrate/{id}/parts/{app}", func(w http.ResponseWriter, r *http.Request) {
		id, app := r.PathValue("id"), r.PathValue("app")
		mv := m.Store.Get().Move
		if !appName.MatchString(app) || mv == nil || mv.ID != id || mv.Role != "export" || mv.Phase != "collect" {
			writeJSON(w, 409, map[string]string{"error": "this box isn't collecting for that move"})
			return
		}
		b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxPartBytes))
		if err != nil {
			writeJSON(w, 413, map[string]string{"error": fmt.Sprintf("a part is at most %d MB", MaxPartBytes>>20)})
			return
		}
		m.sawApp(app)
		dir := m.partsDir(id)
		if err := os.MkdirAll(dir, 0o700); err == nil {
			tmp := filepath.Join(dir, "."+app+".tmp")
			if err = os.WriteFile(tmp, b, 0o600); err == nil {
				err = os.Rename(tmp, filepath.Join(dir, app))
			}
		}
		if err != nil {
			writeJSON(w, 500, map[string]string{"error": err.Error()})
			return
		}
		m.Log.Info("move: got an app's data", "app", app, "bytes", len(b))
		m.Poke()
		writeJSON(w, 200, map[string]bool{"ok": true})
	})
	mux.HandleFunc("GET /v1/migrate/{id}/parts/{app}", func(w http.ResponseWriter, r *http.Request) {
		id, app := r.PathValue("id"), r.PathValue("app")
		mv := m.Store.Get().Move
		if !appName.MatchString(app) || mv == nil || mv.ID != id || mv.Role != "import" || mv.Phase != "apply" || !contains(mv.Apps, app) {
			writeJSON(w, 404, map[string]string{"error": "no part for that app"})
			return
		}
		b, err := os.ReadFile(filepath.Join(m.partsDir(id), app))
		if err != nil {
			writeJSON(w, 404, map[string]string{"error": "no part for that app"})
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(b)
	})
	mux.HandleFunc("POST /v1/migrate/{id}/done/{app}", func(w http.ResponseWriter, r *http.Request) {
		id, app := r.PathValue("id"), r.PathValue("app")
		var in struct {
			OK    bool   `json:"ok"`
			Error string `json:"error"`
		}
		_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&in)
		mv := m.Store.Get().Move
		if !appName.MatchString(app) || mv == nil || mv.ID != id || mv.Role != "import" {
			writeJSON(w, 404, map[string]string{"error": "no such move"})
			return
		}
		msg := ""
		if !in.OK {
			msg = in.Error
			if msg == "" {
				msg = "failed"
			}
			if len(msg) > 200 {
				msg = msg[:200]
			}
		}
		m.setMove(func(x *Move) {
			if x.Done == nil {
				x.Done = map[string]string{}
			}
			x.Done[app] = msg
		})
		m.Log.Info("move: an app brought its data in", "app", app, "ok", in.OK, "err", msg)
		m.Poke()
		writeJSON(w, 200, map[string]bool{"ok": true})
	})
}
