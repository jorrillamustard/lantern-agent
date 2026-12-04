package agent

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"

	"lantern/internal/identity"
)

// Setup Wi-Fi timing. With no saved Wi-Fi (a new box, or after a reset) the
// setup Wi-Fi opens soon after boot; with one, only after a long outage, so a
// router reboot doesn't open it. It closes after APMaxOpen without a join if
// there is a saved Wi-Fi to try again.
var (
	APAfterFresh = 2 * time.Minute
	APAfterSaved = 15 * time.Minute
	APMaxOpen    = 30 * time.Minute
	StepEvery    = 5 * time.Second
)

// The setup Wi-Fi's own network.
const (
	APAddr = "10.42.0.1"
	APCIDR = APAddr + "/24"
)

// NetStatus is for the setup page, the portal and the apps.
type NetStatus struct {
	Mode     string `json:"mode"` // online, offline, setup (the setup Wi-Fi is open), joining, wired-only
	Online   bool   `json:"online"`
	Via      string `json:"via,omitempty"` // ethernet or wifi
	SSID     string `json:"ssid,omitempty"`
	SetupAP  string `json:"setup_ssid,omitempty"`
	LastJoin string `json:"last_join,omitempty"` // the last join's error, or "" if it worked
}

// code is the wizard's claim code, or "".
func (n *Network) code() string {
	if n.ClaimCode == nil {
		return ""
	}
	return n.ClaimCode()
}

// claimLink is the claim form with this box's ID and, if there is one, its code.
func (n *Network) claimLink() string {
	link := n.ClaimURL
	if c := n.code(); c != "" {
		link += "&c=" + c
	}
	return link
}

// Summary is one line for the setup page.
func (s NetStatus) Summary() string {
	switch {
	case s.Online && s.Via == "wifi":
		return "online on Wi-Fi " + s.SSID
	case s.Online:
		return "online (" + s.Via + ")"
	case s.Mode == "setup":
		return "offline; setup Wi-Fi " + s.SetupAP + " is open"
	case s.Mode == "joining":
		return "joining Wi-Fi " + s.SSID
	}
	return s.Mode
}

// Network keeps the box online: Ethernet or saved Wi-Fi if it can, else the
// setup Wi-Fi with a captive portal to pick the home Wi-Fi.
type Network struct {
	NM       NM
	Log      *slog.Logger
	SSID     string // the setup Wi-Fi's name
	PSK      string // and its password (on the card)
	ClaimURL string // the claim form; the portal adds the code
	// Open says whether the setup Wi-Fi goes without a password (an unclaimed
	// box: the wizard shows its claim code). Nil: always the card's password.
	Open func() bool
	// ClaimCode is the code the wizard shows, or "" (claimed, or a card-only box).
	ClaimCode func() string
	Now       func() time.Time
	// StartServices runs DHCP, DNS and the portal on the setup Wi-Fi until ctx ends.
	StartServices func(ctx context.Context, ifname string) error

	mu           sync.Mutex
	started      time.Time
	offlineSince time.Time
	apSince      time.Time
	apIf         string
	apStop       context.CancelFunc
	joining      string
	lastJoin     string
	scan         []WiFi
	status       NetStatus
}

// NewNetwork sets up the supervisor for a box's identity.
func NewNetwork(nm NM, id *identity.Identity, claimURL string, log *slog.Logger) *Network {
	return &Network{NM: nm, Log: log, SSID: SetupSSID(id.DeviceID), PSK: SetupPassword(id), ClaimURL: claimURL, Now: time.Now}
}

// Status is the current state.
func (n *Network) Status() NetStatus {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.status
}

// Networks is the last scan (taken before the setup Wi-Fi opened: one radio).
func (n *Network) Networks() []WiFi {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]WiFi(nil), n.scan...)
}

// Run steps until ctx ends.
func (n *Network) Run(ctx context.Context) {
	n.mu.Lock()
	n.started = n.Now()
	n.mu.Unlock()
	t := time.NewTicker(StepEvery)
	defer t.Stop()
	for {
		n.Step(ctx)
		select {
		case <-ctx.Done():
			n.stopAP(context.Background())
			return
		case <-t.C:
		}
	}
}

// Step looks at the network once and opens or closes the setup Wi-Fi.
func (n *Network) Step(ctx context.Context) {
	devs, err := n.NM.Devices(ctx)
	if err != nil {
		n.Log.Warn("agent: can't read the network", "err", err)
		return
	}
	online, via, ssid, wifiIf := false, "", "", ""
	for _, d := range devs {
		if d.Type == "wifi" && wifiIf == "" {
			wifiIf = d.Name
		}
		if d.State != "connected" || d.Connection == APConnection {
			continue
		}
		if d.Type == "ethernet" || d.Type == "wifi" {
			if !online || d.Type == "ethernet" {
				online, via = true, d.Type
				ssid = ""
				if d.Type == "wifi" {
					ssid = strings.TrimPrefix(d.Connection, "lantern-wifi-")
				}
			}
		}
	}
	now := n.Now()
	n.mu.Lock()
	if n.started.IsZero() {
		n.started = now
	}
	joining, apUp := n.joining, n.apStop != nil
	n.mu.Unlock()
	if joining != "" {
		return
	}
	if online {
		n.mu.Lock()
		n.offlineSince = time.Time{}
		n.status = NetStatus{Mode: "online", Online: true, Via: via, SSID: ssid, LastJoin: n.lastJoin}
		n.mu.Unlock()
		if apUp {
			n.Log.Info("agent: online; closing the setup Wi-Fi", "via", via)
			n.stopAP(ctx)
		}
		return
	}
	n.mu.Lock()
	if n.offlineSince.IsZero() {
		n.offlineSince = now
	}
	offlineFor, apFor := now.Sub(n.offlineSince), now.Sub(n.apSince)
	n.mu.Unlock()
	if wifiIf == "" {
		n.setStatus(NetStatus{Mode: "offline"})
		return
	}
	saved, err := n.NM.SavedWiFi(ctx)
	if err != nil {
		n.Log.Warn("agent: can't list saved Wi-Fi", "err", err)
	}
	if !apUp {
		wait := APAfterFresh
		if len(saved) > 0 {
			wait = APAfterSaved
		}
		if offlineFor >= wait {
			n.startAP(ctx, wifiIf)
		} else {
			n.setStatus(NetStatus{Mode: "offline", LastJoin: n.lastJoinErr()})
		}
		return
	}
	if len(saved) > 0 && apFor >= APMaxOpen {
		n.Log.Info("agent: nobody set up Wi-Fi; closing the setup Wi-Fi to try the saved one again")
		n.stopAP(ctx)
		n.mu.Lock()
		n.offlineSince = now
		n.mu.Unlock()
	}
}

func (n *Network) lastJoinErr() string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.lastJoin
}

func (n *Network) setStatus(s NetStatus) {
	n.mu.Lock()
	n.status = s
	n.mu.Unlock()
}

func (n *Network) startAP(ctx context.Context, ifname string) {
	// Scan first: the radio can't scan while it's the access point.
	if list, err := n.NM.Scan(ctx, ifname); err == nil {
		n.mu.Lock()
		n.scan = list
		n.mu.Unlock()
	} else {
		n.Log.Warn("agent: Wi-Fi scan failed", "err", err)
	}
	psk := n.PSK
	if n.Open != nil && n.Open() {
		psk = ""
	}
	if err := n.NM.StartAP(ctx, ifname, n.SSID, psk, APCIDR); err != nil {
		n.Log.Error("agent: couldn't open the setup Wi-Fi", "err", err)
		n.setStatus(NetStatus{Mode: "offline", LastJoin: n.lastJoinErr()})
		return
	}
	sctx, cancel := context.WithCancel(context.Background())
	n.mu.Lock()
	n.apStop, n.apIf, n.apSince = cancel, ifname, n.Now()
	n.status = NetStatus{Mode: "setup", SetupAP: n.SSID, LastJoin: n.lastJoin}
	n.mu.Unlock()
	n.Log.Info("agent: offline; setup Wi-Fi is up", "ssid", n.SSID, "password", psk != "")
	if n.StartServices != nil {
		go func() {
			if err := n.StartServices(sctx, ifname); err != nil && sctx.Err() == nil {
				n.Log.Error("agent: setup Wi-Fi services stopped", "err", err)
			}
		}()
	}
}

func (n *Network) stopAP(ctx context.Context) {
	n.mu.Lock()
	stop := n.apStop
	n.apStop = nil
	n.mu.Unlock()
	if stop == nil {
		return
	}
	stop()
	if err := n.NM.StopAP(ctx); err != nil {
		n.Log.Warn("agent: closing the setup Wi-Fi", "err", err)
	}
}

// Join tries the home Wi-Fi the person picked on the portal. The setup Wi-Fi
// closes while it tries (one radio) and opens again if it fails, with the
// error on the portal.
func (n *Network) Join(ssid, psk string) error {
	ssid = strings.TrimSpace(ssid)
	if ssid == "" || len(ssid) > 32 {
		return fmt.Errorf("pick a Wi-Fi network")
	}
	if psk != "" && (len(psk) < 8 || len(psk) > 63) {
		return fmt.Errorf("a Wi-Fi password is 8 to 63 characters")
	}
	n.mu.Lock()
	if n.joining != "" {
		n.mu.Unlock()
		return fmt.Errorf("already joining %s", n.joining)
	}
	ifname := n.apIf
	n.joining = ssid
	n.status = NetStatus{Mode: "joining", SSID: ssid}
	n.mu.Unlock()
	go func() {
		// Let the portal's reply reach the phone before the setup Wi-Fi goes.
		time.Sleep(2 * time.Second)
		ctx := context.Background()
		n.stopAP(ctx)
		err := n.NM.Join(ctx, ifname, ssid, psk)
		n.mu.Lock()
		n.joining = ""
		if err != nil {
			n.lastJoin = fmt.Sprintf("Couldn't join %s: check the password and that it's a 2.4 GHz or 5 GHz network in range.", ssid)
		} else {
			n.lastJoin = ""
		}
		n.mu.Unlock()
		if err != nil {
			n.Log.Warn("agent: joining Wi-Fi failed; opening the setup Wi-Fi again", "ssid", ssid, "err", err)
			n.startAP(ctx, ifname)
			return
		}
		n.Log.Info("agent: joined Wi-Fi", "ssid", ssid)
		n.Step(ctx)
	}()
	return nil
}

// ForgetWiFi removes every saved Wi-Fi (local reset).
func (n *Network) ForgetWiFi(ctx context.Context) {
	saved, err := n.NM.SavedWiFi(ctx)
	if err != nil {
		n.Log.Warn("agent: can't list saved Wi-Fi", "err", err)
		return
	}
	for _, name := range saved {
		if err := n.NM.Forget(ctx, name); err != nil {
			n.Log.Warn("agent: can't forget Wi-Fi", "name", name, "err", err)
		}
	}
}

// apIP is the setup Wi-Fi's address as an IP.
var apIP = net.ParseIP(APAddr).To4()
