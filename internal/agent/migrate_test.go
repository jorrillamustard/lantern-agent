package agent

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestSealedSnapshotOpensOnlyOnTheNewBoxForThatMove(t *testing.T) {
	to, other := testID(t), testID(t)
	key := base64.StdEncoding.EncodeToString(BoxKey(to).PublicKey().Bytes())
	plain := bytes.Repeat([]byte("lantern"), 1000)
	blob, err := SealSnapshot(key, "m-1", plain)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(blob, []byte("lantern")) {
		t.Fatal("not encrypted")
	}
	if got, err := OpenSnapshot(BoxKey(to), "m-1", blob); err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("open: %v", err)
	}
	if _, err := OpenSnapshot(BoxKey(other), "m-1", blob); err == nil {
		t.Fatal("another box opened it")
	}
	if _, err := OpenSnapshot(BoxKey(to), "m-2", blob); err == nil {
		t.Fatal("opened for another move")
	}
	blob[len(blob)-1] ^= 1
	if _, err := OpenSnapshot(BoxKey(to), "m-1", blob); err == nil {
		t.Fatal("opened a damaged blob")
	}
	// The key is the box's own, every time.
	if !bytes.Equal(BoxKey(to).Bytes(), BoxKey(to).Bytes()) {
		t.Fatal("box key not stable")
	}
}

// fakeMover is LanternHome's side of one move between two boxes.
type fakeMover struct {
	mu      sync.Mutex
	id      string
	from    string
	to      string
	toKey   string
	state   string
	err     string
	blob    []byte
	uploads int
}

type boxMover struct {
	f   *fakeMover
	dev string
}

func (f *fakeMover) view(dev string) *MigrationInfo {
	role := "import"
	if dev == f.from {
		role = "export"
	}
	return &MigrationInfo{ID: f.id, Role: role, State: f.state, Error: f.err, ToDevice: f.to, ToKey: f.toKey}
}

func (b boxMover) Migrate(ctx context.Context, id, op string, extra map[string]any) (*MigrationInfo, error) {
	b.f.mu.Lock()
	defer b.f.mu.Unlock()
	switch op {
	case "fail":
		if b.f.state != "done" {
			b.f.state, b.f.err = "failed", extra["error"].(string)
		}
	case "imported":
		if b.dev == b.f.to && b.f.state == "importing" {
			b.f.state = "done"
		}
	}
	return b.f.view(b.dev), nil
}

func (b boxMover) Upload(ctx context.Context, id string, blob []byte) (*MigrationInfo, error) {
	b.f.mu.Lock()
	defer b.f.mu.Unlock()
	b.f.blob, b.f.state = blob, "uploaded"
	b.f.uploads++
	return b.f.view(b.dev), nil
}

func (b boxMover) Download(ctx context.Context, id string, max int64) ([]byte, error) {
	b.f.mu.Lock()
	defer b.f.mu.Unlock()
	b.f.state = "importing"
	return b.f.blob, nil
}

type testBox struct {
	m      *Migrator
	store  *Store
	sock   http.Handler
	forgot bool
}

func newTestBox(t *testing.T, f *fakeMover, clock *time.Time) *testBox {
	id := testID(t)
	store, _ := OpenStore(t.TempDir())
	_ = store.Update(func(s *State) { s.Claimed = true })
	b := &testBox{store: store}
	b.m = &Migrator{ID: id, Store: store, Cloud: boxMover{f: f, dev: id.DeviceID}, Dir: t.TempDir(), Log: quiet, Now: func() time.Time { return *clock },
		ForgetWiFi: func(context.Context) { b.forgot = true }}
	b.sock = (&Agent{ID: id, Store: store, Migrator: b.m}).SocketHandler()
	return b
}

func (b *testBox) call(t *testing.T, method, path string, body []byte) (int, []byte) {
	t.Helper()
	w := httptest.NewRecorder()
	b.sock.ServeHTTP(w, httptest.NewRequest(method, path, bytes.NewReader(body)))
	return w.Code, w.Body.Bytes()
}

func (b *testBox) status(t *testing.T, app string) AppStatus {
	t.Helper()
	_, body := b.call(t, "GET", "/v1/migrate?app="+app, nil)
	var s AppStatus
	if err := json.Unmarshal(body, &s); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestMoveFromOldBoxToNewBox(t *testing.T) {
	clock := time.UnixMilli(1_800_000_000_000)
	f := &fakeMover{id: "m-1", state: "freezing"}
	old, fresh := newTestBox(t, f, &clock), newTestBox(t, f, &clock)
	f.from, f.to = old.m.ID.DeviceID, fresh.m.ID.DeviceID
	f.toKey = base64.StdEncoding.EncodeToString(BoxKey(fresh.m.ID).PublicKey().Bytes())
	ctx := context.Background()

	// Nothing moving: the apps hear nothing.
	if s := old.status(t, "home"); s != (AppStatus{}) {
		t.Fatalf("%+v", s)
	}
	old.status(t, "bridge")

	// The cloud's word arrives with a setup check-in: the old box freezes both apps.
	old.m.Observe(f.view(f.from))
	old.m.Round(ctx, true)
	if s := old.status(t, "home"); s.Role != "export" || s.Phase != "export" || s.ID != "m-1" {
		t.Fatalf("%+v", s)
	}
	if code, _ := old.call(t, "PUT", "/v1/migrate/m-1/parts/home", []byte(`{"home":"data"}`)); code != 200 {
		t.Fatal(code)
	}
	if s := old.status(t, "home"); s.Phase != "frozen" {
		t.Fatalf("home after handing over: %+v", s)
	}
	// It waits for the bridge too, since it's running.
	clock = clock.Add(collectGrace + time.Second)
	old.m.Round(ctx, false)
	if f.uploads != 0 {
		t.Fatal("uploaded without the bridge's part")
	}
	old.call(t, "PUT", "/v1/migrate/m-1/parts/bridge", []byte("homekit"))
	old.m.Round(ctx, false)
	if f.uploads != 1 || f.state != "uploaded" || bytes.Contains(f.blob, []byte("homekit")) {
		t.Fatalf("upload: %d %s", f.uploads, f.state)
	}
	if code, _ := old.call(t, "PUT", "/v1/migrate/m-1/parts/home", []byte("again")); code != 409 {
		t.Fatal("took a part after uploading")
	}

	// The new box downloads, opens it and hands each app its part.
	fresh.status(t, "home")
	fresh.m.Observe(f.view(f.to))
	fresh.m.Round(ctx, true)
	if s := fresh.status(t, "home"); s.Role != "import" || s.Phase != "apply" {
		t.Fatalf("%+v", s)
	}
	if code, body := fresh.call(t, "GET", "/v1/migrate/m-1/parts/home", nil); code != 200 || string(body) != `{"home":"data"}` {
		t.Fatalf("%d %s", code, body)
	}
	if code, _ := fresh.call(t, "GET", "/v1/migrate/m-1/parts/garage", nil); code != 404 {
		t.Fatal("a part nobody sent")
	}
	fresh.call(t, "POST", "/v1/migrate/m-1/done/home", []byte(`{"ok":true}`))
	fresh.m.Round(ctx, false)
	if f.state != "importing" {
		t.Fatal("reported before the bridge brought its part in")
	}
	_, body := fresh.call(t, "GET", "/v1/migrate/m-1/parts/bridge", nil)
	if string(body) != "homekit" {
		t.Fatal(string(body))
	}
	fresh.call(t, "POST", "/v1/migrate/m-1/done/bridge", []byte(`{"ok":true}`))
	fresh.m.Round(ctx, false)
	if f.state != "done" || fresh.store.Get().Move != nil || fresh.store.Get().ResetEpoch != 0 {
		t.Fatalf("new box: %s %+v", f.state, fresh.store.Get())
	}
	if s := fresh.status(t, "home"); s != (AppStatus{}) {
		t.Fatalf("%+v", s)
	}

	// The old box learns it's done: it wipes, forgets its Wi-Fi and its claim, once.
	old.m.Round(ctx, false)
	st := old.store.Get()
	if st.ResetEpoch != 1 || st.Claimed || st.Move != nil || st.LastMove != "m-1" || !old.forgot {
		t.Fatalf("old box: %+v", st)
	}
	if s := old.status(t, "bridge"); s.Phase != "wipe" || s.Epoch == nil || *s.Epoch != 1 {
		t.Fatalf("%+v", s)
	}
	old.m.Observe(f.view(f.from))
	old.m.Round(ctx, true)
	if old.store.Get().ResetEpoch != 1 {
		t.Fatal("wiped twice")
	}
}

func TestNewBoxThatCantBringItInStartsOverAndTheOldOneCarriesOn(t *testing.T) {
	clock := time.UnixMilli(1_800_000_000_000)
	f := &fakeMover{id: "m-2", state: "freezing"}
	old, fresh := newTestBox(t, f, &clock), newTestBox(t, f, &clock)
	f.from, f.to = old.m.ID.DeviceID, fresh.m.ID.DeviceID
	f.toKey = base64.StdEncoding.EncodeToString(BoxKey(fresh.m.ID).PublicKey().Bytes())
	ctx := context.Background()

	old.status(t, "home")
	old.m.Observe(f.view(f.from))
	old.m.Round(ctx, true)
	old.call(t, "PUT", "/v1/migrate/m-2/parts/home", []byte("data"))
	clock = clock.Add(collectGrace + time.Second)
	old.m.Round(ctx, false)

	fresh.status(t, "home")
	fresh.m.Observe(f.view(f.to))
	fresh.m.Round(ctx, true)
	fresh.call(t, "POST", "/v1/migrate/m-2/done/home", []byte(`{"ok":false,"error":"disk full"}`))
	fresh.m.Round(ctx, false)
	if f.state != "failed" || !strings.Contains(f.err, "disk full") {
		t.Fatalf("%s %q", f.state, f.err)
	}
	// It may already run the moved data: its apps start over, but it stays claimed and keeps its Wi-Fi.
	st := fresh.store.Get()
	if st.ResetEpoch != 1 || !st.Claimed || fresh.forgot {
		t.Fatalf("new box: %+v", st)
	}
	// The old box unfreezes: nothing is moving any more.
	old.m.Round(ctx, false)
	if s := old.status(t, "home"); s != (AppStatus{}) || old.store.Get().ResetEpoch != 0 {
		t.Fatalf("old box: %+v %+v", s, old.store.Get())
	}
}

func TestOldBoxGivesUpWhenAnAppNeverHandsOver(t *testing.T) {
	clock := time.UnixMilli(1_800_000_000_000)
	f := &fakeMover{id: "m-3", state: "freezing", toKey: base64.StdEncoding.EncodeToString(make([]byte, 32))}
	old := newTestBox(t, f, &clock)
	f.from = old.m.ID.DeviceID
	old.status(t, "home")
	old.m.Observe(f.view(f.from))
	old.m.Round(context.Background(), true)
	clock = clock.Add(CollectTimeout + time.Minute)
	old.status(t, "home") // still running, never hands over
	old.m.Round(context.Background(), false)
	if f.state != "failed" || !strings.Contains(f.err, "home") || old.store.Get().Move != nil {
		t.Fatalf("%s %q %+v", f.state, f.err, old.store.Get().Move)
	}
}

func TestCloudSetupSendsTheBoxKeyAndReportsMoves(t *testing.T) {
	id := testID(t)
	store, _ := OpenStore(t.TempDir())
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		json.Unmarshal(body, &got)
		json.NewEncoder(w).Encode(map[string]any{"state": "claimed", "migration": map[string]any{"id": "m-9", "role": "export", "state": "freezing"}})
	}))
	defer srv.Close()
	var seen *MigrationInfo
	c := &CloudSetup{URL: srv.URL, ID: id, Store: store, Log: quiet, OnMigration: func(m *MigrationInfo) { seen = m }}
	if _, err := c.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got["box_key"] != base64.StdEncoding.EncodeToString(BoxKey(id).PublicKey().Bytes()) {
		t.Fatalf("box_key %v", got["box_key"])
	}
	if seen == nil || seen.ID != "m-9" || seen.Role != "export" {
		t.Fatalf("%+v", seen)
	}
}
