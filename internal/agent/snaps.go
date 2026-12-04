package agent

// Software updates for the box's own snaps, through snapd's REST API
// (/run/snapd.socket, needs the snapd-control plug). LanternHome asks for them
// through the hub: the app shows what each snap runs, what its channel has, and
// lets the owner update now or go back to the revision it ran before.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// BoxSnaps are the only snaps the apps can update or revert through the agent.
var BoxSnaps = []string{"lantern-home", "lantern-agent", "lantern-bridge"}

// Snapd talks to snapd's socket.
type Snapd struct {
	Socket string // default /run/snapd.socket
	client *http.Client
}

func (s *Snapd) http() *http.Client {
	if s.client == nil {
		path := s.Socket
		if path == "" {
			path = "/run/snapd.socket"
		}
		s.client = &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", path)
			},
		}}
	}
	return s.client
}

type snapdReply struct {
	Type   string          `json:"type"`
	Status int             `json:"status-code"`
	Result json.RawMessage `json:"result"`
	Change string          `json:"change"`
}

// ErrNoSnapdControl: the snapd-control plug isn't connected (snapd refuses the socket).
var ErrNoSnapdControl = errors.New("snapd-control is not connected: sudo snap connect lantern-agent:snapd-control")

func (s *Snapd) do(ctx context.Context, method, path string, body any) (*snapdReply, error) {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://snapd"+path, rd)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := s.http().Do(req)
	if err != nil {
		if strings.Contains(err.Error(), "permission denied") {
			return nil, ErrNoSnapdControl
		}
		return nil, err
	}
	defer resp.Body.Close()
	var r snapdReply
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&r); err != nil {
		return nil, fmt.Errorf("snapd: %w", err)
	}
	if r.Type == "error" {
		var e struct {
			Message string `json:"message"`
			Kind    string `json:"kind"`
		}
		_ = json.Unmarshal(r.Result, &e)
		if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusUnauthorized {
			return &r, ErrNoSnapdControl
		}
		return &r, &SnapdError{Kind: e.Kind, Message: e.Message, Status: resp.StatusCode}
	}
	return &r, nil
}

// SnapdError is an error snapd answered with.
type SnapdError struct {
	Kind, Message string
	Status        int
}

func (e *SnapdError) Error() string { return "snapd: " + e.Message }

// Available is a newer revision on the snap's channel.
type Available struct {
	Revision string `json:"revision"`
	Version  string `json:"version"`
}

// SnapInfo is one installed snap, as the apps see it.
type SnapInfo struct {
	Name      string     `json:"name"`
	Revision  string     `json:"revision"`
	Version   string     `json:"version"`
	Tracking  string     `json:"tracking"` // the channel it follows, e.g. latest/edge
	Channel   string     `json:"channel"`  // the channel this revision came from
	Available *Available `json:"available"`
}

// List returns the box snaps that are installed, with the refresh each has waiting (snapd asks the store).
func (s *Snapd) List(ctx context.Context) ([]SnapInfo, error) {
	r, err := s.do(ctx, "GET", "/v2/snaps?snaps="+url.QueryEscape(strings.Join(BoxSnaps, ",")), nil)
	if err != nil {
		var se *SnapdError
		if errors.As(err, &se) && se.Kind == "snap-not-found" {
			return []SnapInfo{}, nil
		}
		return nil, err
	}
	var raw []struct {
		Name            string `json:"name"`
		Revision        string `json:"revision"`
		Version         string `json:"version"`
		TrackingChannel string `json:"tracking-channel"`
		Channel         string `json:"channel"`
	}
	if err := json.Unmarshal(r.Result, &raw); err != nil {
		return nil, fmt.Errorf("snapd: %w", err)
	}
	out := make([]SnapInfo, 0, len(raw))
	for _, item := range raw {
		out = append(out, SnapInfo{Name: item.Name, Revision: item.Revision, Version: item.Version, Tracking: item.TrackingChannel, Channel: item.Channel})
	}
	// What a refresh would bring. snapd answers an error when nothing is waiting; that's "up to date".
	if r, err := s.do(ctx, "GET", "/v2/find?select=refresh", nil); err == nil {
		var found []struct {
			Name     string `json:"name"`
			Revision string `json:"revision"`
			Version  string `json:"version"`
		}
		if json.Unmarshal(r.Result, &found) == nil {
			for _, f := range found {
				for i := range out {
					if out[i].Name == f.Name && f.Revision != out[i].Revision {
						out[i].Available = &Available{Revision: f.Revision, Version: f.Version}
					}
				}
			}
		}
	} else if errors.Is(err, ErrNoSnapdControl) {
		return nil, err
	}
	return out, nil
}

var (
	channelRe  = regexp.MustCompile(`^([a-z0-9][a-z0-9.-]{0,39}/)?(stable|candidate|beta|edge)$`)
	revisionRe = regexp.MustCompile(`^[0-9]{1,10}$`)
	changeRe   = regexp.MustCompile(`^[0-9]{1,12}$`)
)

func boxSnap(name string) bool {
	for _, n := range BoxSnaps {
		if n == name {
			return true
		}
	}
	return false
}

// Refresh starts updating a box snap (optionally switching channel). Returns snapd's change ID.
func (s *Snapd) Refresh(ctx context.Context, name, channel string) (string, error) {
	if !boxSnap(name) {
		return "", fmt.Errorf("not a box snap: %q", name)
	}
	body := map[string]string{"action": "refresh"}
	if channel != "" {
		if !channelRe.MatchString(channel) {
			return "", fmt.Errorf("bad channel %q", channel)
		}
		body["channel"] = channel
	}
	r, err := s.do(ctx, "POST", "/v2/snaps/"+name, body)
	if err != nil {
		return "", err
	}
	return r.Change, nil
}

// Revert starts going back to a box snap's previous revision (or the given one, if snapd still has it).
func (s *Snapd) Revert(ctx context.Context, name, revision string) (string, error) {
	if !boxSnap(name) {
		return "", fmt.Errorf("not a box snap: %q", name)
	}
	body := map[string]string{"action": "revert"}
	if revision != "" {
		if !revisionRe.MatchString(revision) {
			return "", fmt.Errorf("bad revision %q", revision)
		}
		body["revision"] = revision
	}
	r, err := s.do(ctx, "POST", "/v2/snaps/"+name, body)
	if err != nil {
		return "", err
	}
	return r.Change, nil
}

// ChangeStatus is how a refresh or revert is going.
type ChangeStatus struct {
	ID     string `json:"id"`
	Status string `json:"status"` // Do, Doing, Done, Error, Undone, …
	Ready  bool   `json:"ready"`
	Error  string `json:"error,omitempty"`
	Kind   string `json:"kind"`
}

// Change reads one snapd change.
func (s *Snapd) Change(ctx context.Context, id string) (*ChangeStatus, error) {
	if !changeRe.MatchString(id) {
		return nil, fmt.Errorf("bad change id")
	}
	r, err := s.do(ctx, "GET", "/v2/changes/"+id, nil)
	if err != nil {
		return nil, err
	}
	var c struct {
		ID     string `json:"id"`
		Kind   string `json:"kind"`
		Status string `json:"status"`
		Ready  bool   `json:"ready"`
		Err    string `json:"err"`
	}
	if err := json.Unmarshal(r.Result, &c); err != nil {
		return nil, fmt.Errorf("snapd: %w", err)
	}
	// Only our kinds: the apps don't get to read every change on the box.
	if c.Kind != "refresh-snap" && c.Kind != "revert-snap" {
		return nil, &SnapdError{Kind: "not-found", Message: "not a box update", Status: 404}
	}
	return &ChangeStatus{ID: c.ID, Status: c.Status, Ready: c.Ready, Error: c.Err, Kind: c.Kind}, nil
}

func snapdStatus(err error) int {
	var se *SnapdError
	switch {
	case errors.Is(err, ErrNoSnapdControl):
		return http.StatusServiceUnavailable
	case errors.As(err, &se) && se.Status >= 400 && se.Status < 500:
		return se.Status
	case strings.HasPrefix(err.Error(), "not a box snap"), strings.HasPrefix(err.Error(), "bad "):
		return http.StatusBadRequest
	}
	return http.StatusBadGateway
}

// handleSnaps adds the update API to the apps' socket.
func (a *Agent) handleSnaps(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/snaps", func(w http.ResponseWriter, r *http.Request) {
		list, err := a.Snapd.List(r.Context())
		if err != nil {
			writeJSON(w, 200, map[string]any{"can_update": false, "error": err.Error(), "snaps": []SnapInfo{}})
			return
		}
		writeJSON(w, 200, map[string]any{"can_update": true, "snaps": list})
	})
	act := func(revert bool) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			var in struct {
				Channel  string `json:"channel"`
				Revision string `json:"revision"`
			}
			if r.ContentLength != 0 {
				if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&in); err != nil {
					writeJSON(w, 400, map[string]string{"error": "bad json"})
					return
				}
			}
			var id string
			var err error
			if revert {
				id, err = a.Snapd.Revert(r.Context(), r.PathValue("name"), in.Revision)
			} else {
				id, err = a.Snapd.Refresh(r.Context(), r.PathValue("name"), in.Channel)
			}
			if err != nil {
				writeJSON(w, snapdStatus(err), map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, 202, map[string]string{"change": id})
		}
	}
	mux.HandleFunc("POST /v1/snaps/{name}/refresh", act(false))
	mux.HandleFunc("POST /v1/snaps/{name}/revert", act(true))
	mux.HandleFunc("GET /v1/changes/{id}", func(w http.ResponseWriter, r *http.Request) {
		c, err := a.Snapd.Change(r.Context(), r.PathValue("id"))
		if err != nil {
			writeJSON(w, snapdStatus(err), map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, 200, c)
	})
}
