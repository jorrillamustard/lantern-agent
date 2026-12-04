package identity

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"time"
)

// On a Lantern box the key belongs to the lantern-agent
// snap, which signs for both apps on the box (this bridge and the LanternHome
// hub), so the box has one device ID and one claim card. The agent's socket is
// shared through the content interface; with it, the bridge has no key of its
// own.

// AgentSocket is the agent's socket if this is a Lantern box, else "".
func AgentSocket(getenv func(string) string) string {
	p := getenv("LANTERN_AGENT_SOCKET")
	if p == "" && getenv("SNAP_DATA") != "" {
		p = getenv("SNAP_DATA") + "/agent/agent.sock"
	}
	if p == "" {
		return ""
	}
	if st, err := os.Stat(p); err != nil || st.Mode()&os.ModeSocket == 0 {
		return ""
	}
	return p
}

// AgentInfo is the agent's GET /v1/identity.
type AgentInfo struct {
	DeviceID   string `json:"device_id"`
	PublicKey  string `json:"public_key"`
	PiSerial   string `json:"pi_serial"`
	Model      string `json:"model"`
	ResetEpoch int    `json:"reset_epoch"`
}

type agentClient struct {
	http *http.Client
}

func newAgentClient(socket string) *agentClient {
	return &agentClient{http: &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socket)
		}},
	}}
}

func (a *agentClient) do(method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, _ := json.Marshal(in)
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, "http://agent"+path, body)
	if err != nil {
		return err
	}
	resp, err := a.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("agent: %s %s", resp.Status, bytes.TrimSpace(raw))
	}
	return json.Unmarshal(raw, out)
}

// AgentIdentity asks the agent for the box's identity, retrying while the
// agent starts (it comes up alongside the apps at boot).
func AgentIdentity(socket string, wait time.Duration) (*Identity, AgentInfo, error) {
	a := newAgentClient(socket)
	deadline := time.Now().Add(wait)
	for {
		var info AgentInfo
		err := a.do(http.MethodGet, "/v1/identity", nil, &info)
		if err == nil {
			pub, perr := base64.StdEncoding.DecodeString(info.PublicKey)
			if perr != nil || len(pub) != 32 || DeviceID(pub) != info.DeviceID {
				return nil, info, errors.New("agent: its identity doesn't check out")
			}
			return &Identity{DeviceID: info.DeviceID, agent: a, pub: info.PublicKey}, info, nil
		}
		if time.Now().After(deadline) {
			return nil, info, err
		}
		time.Sleep(time.Second)
	}
}

// signAgent signs through the agent. "" on failure: the cloud refuses the
// check-in, and the next one tries again.
func (id *Identity) signAgent(msg []byte) string {
	var out struct {
		Signature string `json:"signature"`
	}
	if err := id.agent.do(http.MethodPost, "/v1/sign", map[string]string{"body": base64.StdEncoding.EncodeToString(msg)}, &out); err != nil {
		return ""
	}
	return out.Signature
}
