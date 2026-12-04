package agent

import (
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"html/template"
	"net/http"
	"strconv"
	"strings"

	"lantern/internal/identity"
)

// FactoryWindowMin: the setup Wi-Fi password is on /api/identity for the
// factory station only during the box's first minutes of uptime ever.
const FactoryWindowMin = 30

// Agent serves the apps' socket and the LAN setup page.
type Agent struct {
	ID       *identity.Identity
	Store    *Store
	Net      *Network // nil without Wi-Fi
	Version  string
	Cloud    string // LanternHome, for the factory station's check
	Model    string
	PiSerial string
	Migrator *Migrator // moves to or from this box (migrate.go); nil: off
	Snapd    *Snapd    // the box's snaps: list, update, go back (snaps.go); nil: off
}

var crock = base32.NewEncoding("0123456789ABCDEFGHJKMNPQRSTVWXYZ").WithPadding(base32.NoPadding)

// SetupSSID is the box's setup Wi-Fi: Lantern-<last 5 of its ID>.
func SetupSSID(deviceID string) string {
	return "Lantern-" + deviceID[len(deviceID)-5:]
}

// SetupPassword is the setup Wi-Fi's WPA2 password, printed on the card:
// XXXX-XXXX-XXXX from the box's key, so nothing needs storing.
func SetupPassword(id *identity.Identity) string {
	c := crock.EncodeToString(id.Secret("softap"))[:12]
	return c[:4] + "-" + c[4:8] + "-" + c[8:]
}

// ClaimCode is the code the setup wizard shows (setup without a card):
// XXXX-XXXX-XXXX from the box's key and reset epoch, so a local reset gives a
// new one and nothing needs storing. Its hash is what the cloud keeps.
func ClaimCode(id *identity.Identity, epoch int) string {
	c := crock.EncodeToString(id.Secret("claim:" + strconv.Itoa(epoch)))[:12]
	return c[:4] + "-" + c[4:8] + "-" + c[8:]
}

// ClaimHash is LanternHome's hash of a claim code.
func ClaimHash(code string) string {
	sum := sha256.Sum256([]byte("lantern-claim:" + strings.ReplaceAll(strings.ToUpper(code), "-", "")))
	return hex.EncodeToString(sum[:])
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// SocketHandler is the apps' API on the shared Unix socket.
func (a *Agent) SocketHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/identity", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{
			"device_id": a.ID.DeviceID, "public_key": a.ID.PublicKey(), "pi_serial": a.PiSerial, "model": a.Model,
			"reset_epoch": a.Store.Get().ResetEpoch,
		})
	})
	mux.HandleFunc("POST /v1/sign", a.sign)
	mux.HandleFunc("GET /v1/network", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, a.netStatus())
	})
	if a.Migrator != nil {
		a.Migrator.handle(mux)
	}
	if a.Snapd != nil {
		a.handleSnaps(mux)
	}
	return mux
}

// sign signs check-ins only: a JSON object naming this device with a
// timestamp. Not a general signing service, even for apps on the box.
func (a *Agent) sign(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Body string `json:"body"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&in); err != nil {
		writeJSON(w, 400, map[string]string{"error": "bad json"})
		return
	}
	body, err := base64.StdEncoding.DecodeString(in.Body)
	if err != nil || len(body) > 4096 {
		writeJSON(w, 400, map[string]string{"error": "body must be base64, at most 4 KiB"})
		return
	}
	var hello struct {
		DeviceID string   `json:"device_id"`
		TS       *float64 `json:"ts"`
	}
	if json.Unmarshal(body, &hello) != nil || hello.DeviceID != a.ID.DeviceID || hello.TS == nil {
		writeJSON(w, 403, map[string]string{"error": "only check-ins for this device are signed"})
		return
	}
	writeJSON(w, 200, map[string]string{"signature": a.ID.Sign(body)})
}

func (a *Agent) netStatus() NetStatus {
	if a.Net == nil {
		return NetStatus{Mode: "wired-only"}
	}
	return a.Net.Status()
}

// SetupHandler is the LAN page (setup-addr): the device ID and network, and
// /api/identity for the factory station. Never Wi-Fi changes: those are only
// on the setup Wi-Fi's own portal.
func (a *Agent) SetupHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok\n")) })
	mux.HandleFunc("GET /api/identity", func(w http.ResponseWriter, r *http.Request) {
		out := map[string]any{"device_id": a.ID.DeviceID, "public_key": a.ID.PublicKey(), "pi_serial": a.PiSerial, "version": a.Version, "model": a.Model, "product": "box"}
		if a.Store.Get().UptimeMin < FactoryWindowMin {
			out["setup_ssid"], out["setup_password"] = SetupSSID(a.ID.DeviceID), SetupPassword(a.ID)
		}
		writeJSON(w, 200, out)
	})
	mux.HandleFunc("GET /api/status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"device_id": a.ID.DeviceID, "version": a.Version, "product": "box", "cloud": map[string]any{"url": a.Cloud}, "network": a.netStatus()})
	})
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_ = setupPage.Execute(w, map[string]any{"DeviceID": a.ID.DeviceID, "Version": a.Version, "Net": a.netStatus(), "Claim": strings.TrimRight(a.Cloud, "/") + "/claim?d=" + a.ID.DeviceID})
	})
	return mux
}

var setupPage = template.Must(template.New("setup").Parse(`<!doctype html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Lantern box</title>
<meta http-equiv="refresh" content="15">
<style>body{font:16px system-ui,sans-serif;margin:24px;color:#222;max-width:40em}code{font-size:1.15em}small{color:#666}</style>
</head><body>
<h1>Lantern box</h1>
<p>Device ID <code>{{.DeviceID}}</code></p>
<p>Network: {{.Net.Summary}}</p>
<p>To add it to your home, open <a href="{{.Claim}}">{{.Claim}}</a> and enter the claim code from the card in the box.</p>
<p><small>version {{.Version}}</small></p>
</body></html>`))
