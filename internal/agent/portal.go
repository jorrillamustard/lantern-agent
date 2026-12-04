package agent

import (
	"context"
	"errors"
	"html/template"
	"net"
	"net/http"
	"time"

	"github.com/miekg/dns"
)

// The captive portal: every name resolves to the box (dnsAnswer), and every
// web request on the setup Wi-Fi lands on the Wi-Fi form, which phones open
// on their own when they join.

// dnsAnswer answers every A question with the box's address.
func dnsAnswer(w dns.ResponseWriter, r *dns.Msg) {
	m := new(dns.Msg)
	m.SetReply(r)
	m.Authoritative = true
	for _, q := range r.Question {
		if q.Qtype == dns.TypeA && q.Qclass == dns.ClassINET {
			m.Answer = append(m.Answer, &dns.A{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 10}, A: apIP})
		}
	}
	_ = w.WriteMsg(m)
}

// ServeDNS runs the portal's DNS on the setup Wi-Fi until ctx ends.
func ServeDNS(ctx context.Context) error {
	srv := &dns.Server{Addr: net.JoinHostPort(APAddr, "53"), Net: "udp", Handler: dns.HandlerFunc(dnsAnswer)}
	go func() { <-ctx.Done(); _ = srv.Shutdown() }()
	err := srv.ListenAndServe()
	if ctx.Err() != nil {
		return nil
	}
	return err
}

// PortalHandler is the Wi-Fi form.
func (n *Network) PortalHandler(deviceID string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"device_id": deviceID, "network": n.Status(), "networks": n.Networks()})
	})
	mux.HandleFunc("POST /join", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		ssid := r.PostForm.Get("ssid")
		if ssid == "" || ssid == "other" {
			ssid = r.PostForm.Get("other")
		}
		err := n.Join(ssid, r.PostForm.Get("password"))
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		page := map[string]any{"DeviceID": deviceID, "Net": n.Status(), "Networks": n.Networks(), "Claim": n.claimLink(), "Code": n.code(), "Error": "", "Joining": ssid}
		if err != nil {
			page["Error"], page["Joining"] = err.Error(), ""
		}
		_ = portalPage.Execute(w, page)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		// Phones check a known URL (generate_204, hotspot-detect.html, …): anything
		// but this page means "sign in to this network", which opens it.
		if r.Host != APAddr && r.Host != APAddr+":80" {
			http.Redirect(w, r, "http://"+APAddr+"/", http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		st := n.Status()
		_ = portalPage.Execute(w, map[string]any{"DeviceID": deviceID, "Net": st, "Networks": n.Networks(), "Claim": n.claimLink(), "Code": n.code(), "Error": st.LastJoin, "Joining": ""})
	})
	return mux
}

// ServePortal runs the portal's web page on the setup Wi-Fi until ctx ends.
func (n *Network) ServePortal(ctx context.Context, deviceID string) error {
	srv := &http.Server{Addr: net.JoinHostPort(APAddr, "80"), Handler: n.PortalHandler(deviceID), ReadHeaderTimeout: 10 * time.Second}
	go func() { <-ctx.Done(); _ = srv.Close() }()
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

var portalPage = template.Must(template.New("portal").Parse(`<!doctype html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Set up your Lantern box</title>
<style>
body{font:17px system-ui,sans-serif;margin:0;color:#1d2a24;background:#f6f3ec}
main{max-width:26em;margin:0 auto;padding:24px 20px}
h1{font-size:1.4em;margin:.2em 0 .6em}
label{display:block;margin:14px 0 4px;font-weight:600}
select,input{width:100%;box-sizing:border-box;font:inherit;padding:10px;border:1px solid #b9b2a3;border-radius:8px;background:#fff}
button{margin-top:18px;width:100%;font:inherit;font-weight:600;padding:12px;border:0;border-radius:8px;background:#233b30;color:#fff}
.err{background:#fde8e6;color:#8a1c12;padding:10px 12px;border-radius:8px}
.ok{background:#e6f2ea;padding:10px 12px;border-radius:8px}
small{color:#5c625e}
code{font-size:1.05em}
h2{font-size:1.1em;margin:1.2em 0 .4em}
.code{background:#fff;border:1px solid #b9b2a3;border-radius:8px;padding:12px 14px}
.code small{display:block}
.code b{display:block;font:600 1.35em ui-monospace,monospace;letter-spacing:.04em;margin-bottom:8px}
</style></head><body><main>
<h1>Set up your Lantern box</h1>
{{if .Joining}}
<p class="ok">Joining <b>{{.Joining}}</b>…</p>
<p>The <b>Lantern</b> Wi-Fi turns off while the box tries. Your phone goes back to its usual network.</p>
{{if .Code}}
<p>Then add the box in LanternHome (Hubs, <b>Add a Lantern box</b>) with:</p>
<div class="code"><small>Device ID</small><b>{{.DeviceID}}</b><small>Claim code</small><b>{{.Code}}</b></div>
<p>or open <b>{{.Claim}}</b></p>
{{else}}
<p>If it works, finish in the LanternHome app: <b>{{.Claim}}</b> with the claim code from the card.</p>
{{end}}
<p><small>If the Lantern Wi-Fi comes back in a minute or two, it couldn't join: connect to it again to see why.</small></p>
{{else}}
{{if .Error}}<p class="err">{{.Error}}</p>{{end}}
{{if .Code}}
<h2>1. Save your box's code</h2>
<p>Take a screenshot. You'll add the box to LanternHome with these once it's online.</p>
<div class="code"><small>Device ID</small><b>{{.DeviceID}}</b><small>Claim code</small><b>{{.Code}}</b></div>
<h2>2. Connect it to your Wi-Fi</h2>
{{end}}
<p>Pick your home Wi-Fi so the box can get online. Or plug it into your router with a network cable instead.</p>
<form method="post" action="/join">
<label for="ssid">Wi-Fi network</label>
<select id="ssid" name="ssid">{{range .Networks}}<option value="{{.SSID}}">{{.SSID}}{{if not .Security}} (open){{end}}</option>{{end}}<option value="other">Other (type the name)…</option></select>
<label for="other">Network name <small>(only for Other)</small></label>
<input id="other" name="other" autocomplete="off" maxlength="32">
<label for="password">Password</label>
<input id="password" name="password" type="password" autocomplete="off" maxlength="63">
<button type="submit">Join</button>
</form>
{{if not .Code}}<p><small>Device {{.DeviceID}}</small></p>{{end}}
{{end}}
</main></body></html>`))
