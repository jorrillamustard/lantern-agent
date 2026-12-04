package agent

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// fakeSnapd answers like snapd's REST API on a Unix socket.
func fakeSnapd(t *testing.T) (*Snapd, *[]string) {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "snapd.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var posts []string
	reply := func(w http.ResponseWriter, result any) {
		b, _ := json.Marshal(result)
		w.Write([]byte(`{"type":"sync","status-code":200,"result":` + string(b) + `}`))
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v2/snaps", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("snaps") != "lantern-home,lantern-agent,lantern-bridge" {
			t.Errorf("snaps query %q", r.URL.RawQuery)
		}
		reply(w, []map[string]string{
			{"name": "lantern-home", "revision": "140", "version": "0.1.0-90", "tracking-channel": "latest/edge", "channel": "latest/edge"},
			{"name": "lantern-agent", "revision": "12", "version": "0.4.0-3", "tracking-channel": "latest/edge", "channel": "latest/edge"},
		})
	})
	mux.HandleFunc("GET /v2/find", func(w http.ResponseWriter, r *http.Request) {
		reply(w, []map[string]string{{"name": "lantern-home", "revision": "142", "version": "0.1.0-92"}})
	})
	mux.HandleFunc("POST /v2/snaps/{name}", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		posts = append(posts, r.PathValue("name")+" "+body["action"]+" "+body["channel"]+body["revision"])
		mu.Unlock()
		w.WriteHeader(202)
		w.Write([]byte(`{"type":"async","status-code":202,"change":"77"}`))
	})
	mux.HandleFunc("GET /v2/changes/{id}", func(w http.ResponseWriter, r *http.Request) {
		kind := "refresh-snap"
		if r.PathValue("id") == "5" {
			kind = "install-snap"
		}
		reply(w, map[string]any{"id": r.PathValue("id"), "kind": kind, "status": "Doing", "ready": false})
	})
	srv := &http.Server{Handler: mux}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
	return &Snapd{Socket: sock}, &posts
}

func TestSnapsListUpdateRevert(t *testing.T) {
	sd, posts := fakeSnapd(t)
	a := &Agent{ID: testID(t), Store: openTestStore(t), Snapd: sd}
	h := a.SocketHandler()
	do := func(method, path, body string) (int, map[string]any) {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(method, path, strings.NewReader(body)))
		var out map[string]any
		json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}

	code, out := do("GET", "/v1/snaps", "")
	if code != 200 || out["can_update"] != true {
		t.Fatalf("list: %d %v", code, out)
	}
	snaps := out["snaps"].([]any)
	home := snaps[0].(map[string]any)
	if home["tracking"] != "latest/edge" || home["available"].(map[string]any)["revision"] != "142" {
		t.Fatalf("lantern-home: %v", home)
	}
	if snaps[1].(map[string]any)["available"] != nil {
		t.Fatalf("agent should be up to date: %v", snaps[1])
	}

	if code, out = do("POST", "/v1/snaps/lantern-home/refresh", `{}`); code != 202 || out["change"] != "77" {
		t.Fatalf("refresh: %d %v", code, out)
	}
	if code, _ = do("POST", "/v1/snaps/lantern-home/refresh", `{"channel":"latest/stable"}`); code != 202 {
		t.Fatalf("refresh with channel: %d", code)
	}
	if code, _ = do("POST", "/v1/snaps/lantern-home/revert", `{"revision":"139"}`); code != 202 {
		t.Fatalf("revert: %d", code)
	}
	// Only the box's own snaps, and only sane channels and revisions.
	for _, bad := range []struct{ path, body string }{
		{"/v1/snaps/core24/refresh", `{}`},
		{"/v1/snaps/lantern-home/refresh", `{"channel":"edge; rm -rf"}`},
		{"/v1/snaps/lantern-home/revert", `{"revision":"x1"}`},
	} {
		if code, _ := do("POST", bad.path, bad.body); code != 400 {
			t.Errorf("%s %s: %d, want 400", bad.path, bad.body, code)
		}
	}
	want := []string{"lantern-home refresh ", "lantern-home refresh latest/stable", "lantern-home revert 139"}
	if strings.Join(*posts, "|") != strings.Join(want, "|") {
		t.Fatalf("snapd got %q", *posts)
	}

	if code, out = do("GET", "/v1/changes/77", ""); code != 200 || out["status"] != "Doing" {
		t.Fatalf("change: %d %v", code, out)
	}
	if code, _ = do("GET", "/v1/changes/5", ""); code != 404 {
		t.Fatalf("other kinds of change must stay hidden: %d", code)
	}
}

func TestSnapsWithoutSnapdControl(t *testing.T) {
	a := &Agent{ID: testID(t), Store: openTestStore(t), Snapd: &Snapd{Socket: filepath.Join(t.TempDir(), "missing.sock")}}
	rec := httptest.NewRecorder()
	a.SocketHandler().ServeHTTP(rec, httptest.NewRequest("GET", "/v1/snaps", nil))
	var out map[string]any
	json.Unmarshal(rec.Body.Bytes(), &out)
	if rec.Code != 200 || out["can_update"] != false || out["error"] == "" {
		t.Fatalf("%d %v", rec.Code, out)
	}
}

func openTestStore(t *testing.T) *Store {
	t.Helper()
	st, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return st
}
