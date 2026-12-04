package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"lantern/internal/identity"
)

func testID(t *testing.T) *identity.Identity {
	t.Helper()
	id, _, err := identity.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return id
}

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

func TestSignsOnlyThisDevicesCheckIns(t *testing.T) {
	id := testID(t)
	st, _ := OpenStore(t.TempDir())
	a := &Agent{ID: id, Store: st}
	h := a.SocketHandler()
	sign := func(body string) (int, string) {
		b, _ := json.Marshal(map[string]string{"body": base64.StdEncoding.EncodeToString([]byte(body))})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("POST", "/v1/sign", bytes.NewReader(b)))
		var out struct{ Signature string }
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out.Signature
	}
	good := `{"device_id":"` + id.DeviceID + `","ts":1794812345678}`
	code, sig := sign(good)
	if code != 200 || sig != id.Sign([]byte(good)) {
		t.Fatalf("check-in: %d %q", code, sig)
	}
	for _, bad := range []string{`{"device_id":"LB-00000-00000","ts":1}`, `{"device_id":"` + id.DeviceID + `"}`, `not json`, `{"anything":"else"}`} {
		if code, _ := sign(bad); code != 403 {
			t.Errorf("%s: signed (%d)", bad, code)
		}
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/v1/identity", nil))
	var info identity.AgentInfo
	_ = json.Unmarshal(rec.Body.Bytes(), &info)
	if info.DeviceID != id.DeviceID || info.PublicKey != id.PublicKey() || info.ResetEpoch != 0 {
		t.Fatalf("identity: %+v", info)
	}
}

func TestSetupPasswordOnlyInTheFactoryWindow(t *testing.T) {
	id := testID(t)
	st, _ := OpenStore(t.TempDir())
	a := &Agent{ID: id, Store: st}
	get := func() map[string]any {
		rec := httptest.NewRecorder()
		a.SetupHandler().ServeHTTP(rec, httptest.NewRequest("GET", "/api/identity", nil))
		var m map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &m)
		return m
	}
	m := get()
	pw := SetupPassword(id)
	if m["setup_password"] != pw || m["setup_ssid"] != "Lantern-"+id.DeviceID[9:] || len(pw) != 14 {
		t.Fatalf("factory window: %v (%s)", m, pw)
	}
	if SetupPassword(id) != pw {
		t.Fatal("password isn't stable")
	}
	_ = st.Update(func(s *State) { s.UptimeMin = FactoryWindowMin })
	if _, ok := get()["setup_password"]; ok {
		t.Fatal("password still shown after the factory window")
	}
}

func TestThreeQuickBootsReset(t *testing.T) {
	dir := t.TempDir()
	st, _ := OpenStore(dir)
	for i, want := range []bool{false, false, true, false} {
		reset, err := CountBoot(st)
		if err != nil || reset != want {
			t.Fatalf("boot %d: reset=%v err=%v", i+1, reset, err)
		}
	}
	if st.Get().ResetEpoch != 1 || st.Get().Boots != 1 {
		t.Fatalf("state: %+v", st.Get())
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { SurviveBoot(ctx, st, quiet, 10*time.Millisecond); close(done) }()
	time.Sleep(50 * time.Millisecond)
	cancel()
	<-done
	again, _ := OpenStore(dir)
	if again.Get().Boots != 0 || again.Get().ResetEpoch != 1 {
		t.Fatalf("a boot that lasted should clear the count: %+v", again.Get())
	}
}

func TestNmcliParsing(t *testing.T) {
	if got := splitTerse(`My\:Net:80:WPA2`); len(got) != 3 || got[0] != "My:Net" {
		t.Fatalf("%q", got)
	}
	list := parseScan("Home:40:WPA2\nGuest:70:\nHome:90:WPA2\n:50:WPA2\n")
	if len(list) != 2 || list[0].SSID != "Home" || list[0].Signal != 90 || list[1].SSID != "Guest" {
		t.Fatalf("%+v", list)
	}
}

// fakeNM is NetworkManager as the tests set it.
type fakeNM struct {
	mu      sync.Mutex
	devs    []NetDevice
	saved   []string
	ap      bool
	psk     string
	joinErr error
	joined  []string
}

func (f *fakeNM) Devices(context.Context) ([]NetDevice, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]NetDevice(nil), f.devs...), nil
}
func (f *fakeNM) Scan(context.Context, string) ([]WiFi, error) {
	return []WiFi{{SSID: "Home", Signal: 80, Security: "WPA2"}}, nil
}
func (f *fakeNM) StartAP(_ context.Context, _, ssid, psk, cidr string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ap = true
	f.psk = psk
	return nil
}
func (f *fakeNM) StopAP(context.Context) error { f.mu.Lock(); f.ap = false; f.mu.Unlock(); return nil }
func (f *fakeNM) Join(_ context.Context, _, ssid, _ string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.joinErr != nil {
		return f.joinErr
	}
	f.joined = append(f.joined, ssid)
	f.saved = append(f.saved, "lantern-wifi-"+ssid)
	f.devs = []NetDevice{{Name: "eth0", Type: "ethernet", State: "unavailable"}, {Name: "wlan0", Type: "wifi", State: "connected", Connection: "lantern-wifi-" + ssid}}
	return nil
}
func (f *fakeNM) SavedWiFi(context.Context) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.saved...), nil
}
func (f *fakeNM) Forget(_ context.Context, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	var keep []string
	for _, s := range f.saved {
		if s != name {
			keep = append(keep, s)
		}
	}
	f.saved = keep
	return nil
}
func (f *fakeNM) apUp() bool { f.mu.Lock(); defer f.mu.Unlock(); return f.ap }

func TestSetupWiFiOpensWhenOfflineAndClosesOnceOnline(t *testing.T) {
	nm := &fakeNM{devs: []NetDevice{{Name: "eth0", Type: "ethernet", State: "unavailable"}, {Name: "wlan0", Type: "wifi", State: "disconnected"}}}
	now := time.Unix(1_800_000_000, 0)
	n := NewNetwork(nm, testID(t), "https://app.lanternhome.net/claim?d=x", quiet)
	n.Now = func() time.Time { return now }
	ctx := context.Background()
	n.Step(ctx)
	if nm.apUp() || n.Status().Mode != "offline" {
		t.Fatal("opened at once")
	}
	now = now.Add(APAfterFresh)
	n.Step(ctx)
	if !nm.apUp() || n.Status().Mode != "setup" || len(n.Networks()) != 1 {
		t.Fatalf("a fresh box offline for %s should open the setup Wi-Fi: %+v", APAfterFresh, n.Status())
	}
	// Ethernet plugged in: it closes.
	nm.mu.Lock()
	nm.devs[0].State, nm.devs[0].Connection = "connected", "Wired connection 1"
	nm.mu.Unlock()
	n.Step(ctx)
	if nm.apUp() || !n.Status().Online || n.Status().Via != "ethernet" {
		t.Fatalf("online: %+v", n.Status())
	}
}

func TestJoinFromThePortal(t *testing.T) {
	nm := &fakeNM{devs: []NetDevice{{Name: "wlan0", Type: "wifi", State: "disconnected"}}, joinErr: errors.New("secrets were required")}
	now := time.Unix(1_800_000_000, 0)
	id := testID(t)
	n := NewNetwork(nm, id, "https://app.lanternhome.net/claim?d="+id.DeviceID, quiet)
	n.Now = func() time.Time { return now }
	ctx := context.Background()
	n.Step(ctx)
	now = now.Add(APAfterFresh)
	n.Step(ctx)
	h := n.PortalHandler(id.DeviceID)

	// Phones' connectivity checks land on the portal.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "http://connectivitycheck.gstatic.com/generate_204", nil)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "http://10.42.0.1/" {
		t.Fatalf("captive redirect: %d %s", rec.Code, rec.Header().Get("Location"))
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "http://10.42.0.1/", nil))
	if !strings.Contains(rec.Body.String(), `<option value="Home">`) {
		t.Fatalf("portal lists the scan: %s", rec.Body.String())
	}
	post := func(form string) string {
		rec := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "http://10.42.0.1/join", strings.NewReader(form))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		h.ServeHTTP(rec, r)
		return rec.Body.String()
	}
	if body := post("ssid=Home&password=short"); !strings.Contains(body, "8 to 63") {
		t.Fatalf("short password: %s", body)
	}
	if body := post("ssid=Home&password=correct-horse"); !strings.Contains(body, "Joining <b>Home</b>") {
		t.Fatalf("join: %s", body)
	}
	wait := func(cond func() bool) {
		for i := 0; i < 100 && !cond(); i++ {
			time.Sleep(50 * time.Millisecond)
		}
	}
	// A wrong password: the setup Wi-Fi opens again, with the error.
	wait(func() bool { return n.Status().LastJoin != "" && nm.apUp() })
	if !nm.apUp() || !strings.Contains(n.Status().LastJoin, "Couldn't join Home") {
		t.Fatalf("after a failed join: %+v ap=%v", n.Status(), nm.apUp())
	}
	nm.mu.Lock()
	nm.joinErr = nil
	nm.mu.Unlock()
	post("ssid=other&other=Home&password=correct-horse")
	wait(func() bool { return n.Status().Online })
	if nm.apUp() || n.Status().SSID != "Home" || n.Status().LastJoin != "" {
		t.Fatalf("after joining: %+v ap=%v", n.Status(), nm.apUp())
	}
	n.ForgetWiFi(ctx)
	if saved, _ := nm.SavedWiFi(ctx); len(saved) != 0 {
		t.Fatalf("reset kept %v", saved)
	}
}

func TestSavedWiFiWaitsLongerAndRetries(t *testing.T) {
	nm := &fakeNM{devs: []NetDevice{{Name: "wlan0", Type: "wifi", State: "disconnected"}}, saved: []string{"lantern-wifi-Home"}}
	now := time.Unix(1_800_000_000, 0)
	n := NewNetwork(nm, testID(t), "", quiet)
	n.Now = func() time.Time { return now }
	ctx := context.Background()
	n.Step(ctx)
	now = now.Add(APAfterFresh)
	n.Step(ctx)
	if nm.apUp() {
		t.Fatal("a router reboot shouldn't open the setup Wi-Fi")
	}
	now = now.Add(APAfterSaved)
	n.Step(ctx)
	if !nm.apUp() {
		t.Fatal("a long outage should")
	}
	now = now.Add(APMaxOpen)
	n.Step(ctx)
	if nm.apUp() {
		t.Fatal("unused, it should close to retry the saved Wi-Fi")
	}
}

func TestDHCPOffersAndAcks(t *testing.T) {
	s := NewDHCPServer()
	mac := net.HardwareAddr{2, 0, 0, 0, 0, 1}
	pkt := func(kind byte, opts ...byte) []byte {
		b := make([]byte, 240)
		b[0], b[1], b[2] = 1, 1, 6
		copy(b[4:8], []byte{1, 2, 3, 4})
		copy(b[28:34], mac)
		copy(b[236:240], magicCookie)
		b = append(b, 53, 1, kind)
		b = append(b, opts...)
		return append(b, 255)
	}
	offer := s.Answer(pkt(dhcpDiscover))
	p, err := parseReply(offer)
	if err != nil || p.kind != dhcpOffer || !p.yiaddr.Equal(net.IPv4(10, 42, 0, 10)) || p.portal != "" || !p.dns.Equal(apIP) {
		t.Fatalf("offer: %+v %v", p, err)
	}
	ack, _ := parseReply(s.Answer(pkt(dhcpRequest, append([]byte{50, 4}, p.yiaddr.To4()...)...)))
	if ack.kind != dhcpAck || !ack.yiaddr.Equal(p.yiaddr) {
		t.Fatalf("ack: %+v", ack)
	}
	nak, _ := parseReply(s.Answer(pkt(dhcpRequest, 50, 4, 10, 42, 0, 99)))
	if nak.kind != dhcpNak {
		t.Fatalf("wrong address should be refused: %+v", nak)
	}
	if s.Answer(pkt(dhcpRequest, 54, 4, 192, 168, 1, 1)) != nil {
		t.Fatal("answered a request meant for another server")
	}
	if s.Answer([]byte("garbage")) != nil {
		t.Fatal("answered garbage")
	}
}

type reply struct {
	kind   byte
	yiaddr net.IP
	dns    net.IP
	portal string
}

func parseReply(b []byte) (reply, error) {
	if len(b) < 241 || b[0] != 2 {
		return reply{}, errors.New("not a reply")
	}
	r := reply{yiaddr: net.IP(b[16:20])}
	for i := 240; i < len(b) && b[i] != 255; {
		code, l := b[i], int(b[i+1])
		v := b[i+2 : i+2+l]
		switch code {
		case 53:
			r.kind = v[0]
		case 6:
			r.dns = net.IP(v)
		case 114:
			r.portal = string(v)
		}
		i += 2 + l
	}
	return r, nil
}

func TestDNSAnswersEverythingWithTheBox(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(dnsAnswer)}
	go srv.ActivateAndServe()
	defer srv.Shutdown()
	m := new(dns.Msg)
	m.SetQuestion("captive.apple.com.", dns.TypeA)
	r, _, err := new(dns.Client).Exchange(m, pc.LocalAddr().String())
	if err != nil || len(r.Answer) != 1 || !r.Answer[0].(*dns.A).A.Equal(apIP) {
		t.Fatalf("%v %v", r, err)
	}
	m.SetQuestion("captive.apple.com.", dns.TypeAAAA)
	r, _, _ = new(dns.Client).Exchange(m, pc.LocalAddr().String())
	if len(r.Answer) != 0 {
		t.Fatal("AAAA should be empty")
	}
}

func TestOpenSetupWiFiShowsTheClaimCodeUntilClaimed(t *testing.T) {
	nm := &fakeNM{devs: []NetDevice{{Name: "wlan0", Type: "wifi", State: "disconnected"}}}
	now := time.Unix(1_800_000_000, 0)
	id := testID(t)
	claimed := false
	n := NewNetwork(nm, id, "https://app.lanternhome.net/claim?d="+id.DeviceID, quiet)
	n.Now = func() time.Time { return now }
	n.Open = func() bool { return !claimed }
	n.ClaimCode = func() string {
		if claimed {
			return ""
		}
		return ClaimCode(id, 0)
	}
	ctx := context.Background()
	n.Step(ctx)
	now = now.Add(APAfterFresh)
	n.Step(ctx)
	if !nm.apUp() || nm.psk != "" {
		t.Fatalf("unclaimed: open setup Wi-Fi, psk %q", nm.psk)
	}
	rec := httptest.NewRecorder()
	n.PortalHandler(id.DeviceID).ServeHTTP(rec, httptest.NewRequest("GET", "http://10.42.0.1/", nil))
	if body := rec.Body.String(); !strings.Contains(body, ClaimCode(id, 0)) {
		t.Fatalf("wizard shows the code and link: %s", body)
	}

	// Claimed: the next time the setup Wi-Fi opens it has the card's password and no code.
	claimed = true
	nm.mu.Lock()
	nm.ap = false
	nm.mu.Unlock()
	n2 := NewNetwork(nm, id, "", quiet)
	n2.Now = n.Now
	n2.Open, n2.ClaimCode = n.Open, n.ClaimCode
	n2.Step(ctx)
	now = now.Add(APAfterFresh)
	n2.Step(ctx)
	if !nm.apUp() || nm.psk != SetupPassword(id) {
		t.Fatalf("claimed: psk %q", nm.psk)
	}
}

func TestClaimCode(t *testing.T) {
	id := testID(t)
	a, b := ClaimCode(id, 0), ClaimCode(id, 1)
	if a != ClaimCode(id, 0) || a == b || len(a) != 14 || a[4] != '-' || a[9] != '-' {
		t.Fatalf("codes %q %q", a, b)
	}
	// Same as the cloud's claimHash (sha256 hex of "lantern-claim:" + code without dashes).
	if got := ClaimHash("abcd-efgh-jkmn"); got != "a65cdd41bff3d38fb74ac4d748a0439038fd1dc45dff4c3234c86947d0eaa1aa" {
		t.Fatal(got)
	}
	if ClaimHash("abcd-efgh-jkmn") != ClaimHash("ABCDEFGHJKMN") {
		t.Fatal("hash ignores case and dashes")
	}
}

func TestCloudSetupLearnsClaimed(t *testing.T) {
	id := testID(t)
	store, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := base64.StdEncoding.DecodeString(id.PublicKey())
	var mu sync.Mutex
	state, gotHash, calls := "unclaimed", "", 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		sig, _ := base64.StdEncoding.DecodeString(r.Header.Get("X-Lantern-Signature"))
		if r.URL.Path != "/api/devices/setup" || !ed25519.Verify(pub, body, sig) {
			http.Error(w, "bad", 400)
			return
		}
		var req map[string]any
		json.Unmarshal(body, &req)
		mu.Lock()
		defer mu.Unlock()
		calls++
		if calls == 1 {
			w.WriteHeader(401)
			json.NewEncoder(w).Encode(map[string]any{"error": "clock", "server_time": time.Now().Add(time.Hour).UnixMilli()})
			return
		}
		h, _ := req["claim_hash"].(string)
		gotHash = h
		json.NewEncoder(w).Encode(map[string]any{"state": state})
	}))
	defer srv.Close()
	c := &CloudSetup{URL: srv.URL, ID: id, Store: store, Version: "test", Log: quiet}
	ctx := context.Background()
	if st, err := c.Check(ctx); err != nil || st != "unclaimed" || store.Get().Claimed {
		t.Fatalf("%q %v", st, err)
	}
	if gotHash != ClaimHash(ClaimCode(id, 0)) {
		t.Fatalf("hash %q", gotHash)
	}
	mu.Lock()
	state = "claimed"
	mu.Unlock()
	if st, err := c.Check(ctx); err != nil || st != "claimed" || !store.Get().Claimed {
		t.Fatalf("%q %v", st, err)
	}
	c.Check(ctx)
	if gotHash != "" {
		t.Fatal("a claimed box doesn't send a hash")
	}
}
