package identity_test

import (
	"crypto/ed25519"
	"encoding/base64"
	"net"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"lantern/internal/agent"
	"lantern/internal/identity"
)

// The bridge on a box signs through the agent's socket, with the box's key.
func TestSignsThroughTheAgent(t *testing.T) {
	id, _, err := identity.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	st, _ := agent.OpenStore(t.TempDir())
	sock := filepath.Join(t.TempDir(), "agent.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: (&agent.Agent{ID: id, Store: st}).SocketHandler()}
	go srv.Serve(ln)
	defer srv.Close()

	if got := identity.AgentSocket(func(k string) string { return map[string]string{"LANTERN_AGENT_SOCKET": sock}[k] }); got != sock {
		t.Fatalf("AgentSocket = %q", got)
	}
	if got := identity.AgentSocket(func(string) string { return "" }); got != "" {
		t.Fatalf("no agent: %q", got)
	}
	remote, info, err := identity.AgentIdentity(sock, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if remote.DeviceID != id.DeviceID || remote.PublicKey() != id.PublicKey() || info.ResetEpoch != 0 {
		t.Fatalf("%+v %+v", remote, info)
	}
	body := []byte(`{"device_id":"` + id.DeviceID + `","ts":5}`)
	sig, _ := base64.StdEncoding.DecodeString(remote.Sign(body))
	pub, _ := base64.StdEncoding.DecodeString(id.PublicKey())
	if !ed25519.Verify(pub, body, sig) {
		t.Fatal("bad signature")
	}
	if remote.Sign([]byte(`{"hello":1}`)) != "" {
		t.Fatal("the agent should refuse to sign anything but a check-in")
	}
	if _, _, err := identity.AgentIdentity(filepath.Join(t.TempDir(), "none.sock"), 0); err == nil {
		t.Fatal("no agent should be an error")
	}
}
