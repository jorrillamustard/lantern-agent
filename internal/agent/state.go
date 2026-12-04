// Package agent is the Lantern box's agent: the snap
// that owns the box rather than an app on it. It holds the box's key and
// signs check-ins for the apps (lantern-home, lantern-bridge), gets the box
// online (Ethernet, or a setup Wi-Fi with a captive portal to join the home
// Wi-Fi), and does the local reset.
package agent

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
)

// State is what the agent keeps between boots ($SNAP_COMMON/agent.json).
type State struct {
	// Boots counts starts that didn't last ResetWindow: three in a row reset the box.
	Boots int `json:"boots"`
	// ResetEpoch goes up with each local reset; the apps wipe their data when it changes.
	ResetEpoch int `json:"reset_epoch"`
	// UptimeMin is minutes the agent has run, in all (capped): the factory
	// window, when the setup Wi-Fi password is readable on the LAN, is the
	// first FactoryWindowMin of them.
	UptimeMin int `json:"uptime_min"`
	// Claimed is the cloud's last word on whether a home has this box: an
	// unclaimed box's setup Wi-Fi is open and its wizard shows the claim code.
	Claimed bool `json:"claimed"`
	// Move is the move to or from this box under way (migrate.go), nil when none.
	Move *Move `json:"move,omitempty"`
	// LastMove is the last move this box finished with (done, failed or cancelled): the cloud keeps
	// reporting it for a while, and it must not be acted on twice.
	LastMove string `json:"last_move,omitempty"`
	// Wiped is set when a move wiped the apps' data: they restart until they've seen this epoch.
	Wiped *Wipe `json:"wiped,omitempty"`
}

// Move is this box's part of moving a hub between boxes.
type Move struct {
	ID    string `json:"id"`
	Role  string `json:"role"`  // export (the old box) or import (the new box)
	Phase string `json:"phase"` // export: collect, uploaded. import: apply
	ToKey string `json:"to_key,omitempty"`
	// Apps (import): the parts in the snapshot, each handed to its app; Done: each app's result ("" ok).
	Apps    []string          `json:"apps,omitempty"`
	Done    map[string]string `json:"done,omitempty"`
	Started int64             `json:"started"` // Unix ms this phase began, for the timeouts
}

// Wipe is a wipe a move asked for: the reset epoch it set, and when.
type Wipe struct {
	Epoch int   `json:"epoch"`
	At    int64 `json:"at"`
}

// Store is the State on disk.
type Store struct {
	path string
	mu   sync.Mutex
	s    State
}

// OpenStore reads the state; a missing file is a fresh box.
func OpenStore(dir string) (*Store, error) {
	st := &Store{path: filepath.Join(dir, "agent.json")}
	b, err := os.ReadFile(st.path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if len(b) > 0 {
		if err := json.Unmarshal(b, &st.s); err != nil {
			// A damaged state file costs a reset count, nothing more.
			st.s = State{}
		}
	}
	return st, nil
}

// Get returns a copy of the state (a deep one: callers may read it while others update).
func (st *Store) Get() State {
	st.mu.Lock()
	defer st.mu.Unlock()
	out := st.s
	if mv := st.s.Move; mv != nil {
		c := *mv
		c.Apps = append([]string(nil), mv.Apps...)
		if mv.Done != nil {
			c.Done = make(map[string]string, len(mv.Done))
			for k, v := range mv.Done {
				c.Done[k] = v
			}
		}
		out.Move = &c
	}
	if w := st.s.Wiped; w != nil {
		c := *w
		out.Wiped = &c
	}
	return out
}

// Update changes the state and saves it.
func (st *Store) Update(f func(*State)) error {
	st.mu.Lock()
	defer st.mu.Unlock()
	f(&st.s)
	b, _ := json.MarshalIndent(st.s, "", "  ")
	if err := os.MkdirAll(filepath.Dir(st.path), 0o700); err != nil {
		return err
	}
	tmp := st.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, st.path)
}
