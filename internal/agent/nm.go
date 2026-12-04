package agent

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// NM is what the agent needs from NetworkManager. The real one runs nmcli
// (staged in the snap; it talks to the network-manager snap over D-Bus
// through the network-manager interface).
type NM interface {
	Devices(ctx context.Context) ([]NetDevice, error)
	Scan(ctx context.Context, ifname string) ([]WiFi, error)
	StartAP(ctx context.Context, ifname, ssid, psk, cidr string) error
	StopAP(ctx context.Context) error
	Join(ctx context.Context, ifname, ssid, psk string) error
	SavedWiFi(ctx context.Context) ([]string, error) // saved Wi-Fi connection names, not the setup one
	Forget(ctx context.Context, name string) error
}

// NetDevice is one row of `nmcli device`.
type NetDevice struct {
	Name, Type, State, Connection string
}

// WiFi is a network from a scan.
type WiFi struct {
	SSID     string `json:"ssid"`
	Signal   int    `json:"signal"`
	Security string `json:"security"`
}

// APConnection is the setup Wi-Fi's NetworkManager connection name.
const APConnection = "lantern-setup"

// Nmcli is NM through the nmcli binary.
type Nmcli struct {
	Bin string // default "nmcli"
}

func (n Nmcli) run(ctx context.Context, timeout time.Duration, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	bin := n.Bin
	if bin == "" {
		bin = "nmcli"
	}
	var out, errb bytes.Buffer
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errb.String())
		if msg == "" {
			msg = err.Error()
		}
		return out.String(), fmt.Errorf("nmcli %s: %s", args[0], msg)
	}
	return out.String(), nil
}

// splitTerse splits one line of `nmcli -t` output, where ':' in a value is
// escaped as '\:' and '\' as '\\'.
func splitTerse(line string) []string {
	var out []string
	var cur strings.Builder
	for i := 0; i < len(line); i++ {
		switch c := line[i]; {
		case c == '\\' && i+1 < len(line):
			i++
			cur.WriteByte(line[i])
		case c == ':':
			out = append(out, cur.String())
			cur.Reset()
		default:
			cur.WriteByte(c)
		}
	}
	return append(out, cur.String())
}

func (n Nmcli) Devices(ctx context.Context) ([]NetDevice, error) {
	out, err := n.run(ctx, 10*time.Second, "-t", "-f", "DEVICE,TYPE,STATE,CONNECTION", "device")
	if err != nil {
		return nil, err
	}
	var devs []NetDevice
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		f := splitTerse(line)
		if len(f) >= 4 {
			devs = append(devs, NetDevice{Name: f[0], Type: f[1], State: f[2], Connection: f[3]})
		}
	}
	return devs, nil
}

func (n Nmcli) Scan(ctx context.Context, ifname string) ([]WiFi, error) {
	out, err := n.run(ctx, 30*time.Second, "-t", "-f", "SSID,SIGNAL,SECURITY", "device", "wifi", "list", "ifname", ifname, "--rescan", "yes")
	if err != nil {
		return nil, err
	}
	return parseScan(out), nil
}

// parseScan keeps the strongest entry per SSID, strongest first, hidden networks dropped.
func parseScan(out string) []WiFi {
	best := map[string]WiFi{}
	var order []string
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		f := splitTerse(line)
		if len(f) < 3 || f[0] == "" {
			continue
		}
		sig, _ := strconv.Atoi(f[1])
		w := WiFi{SSID: f[0], Signal: sig, Security: f[2]}
		if old, ok := best[w.SSID]; !ok {
			order = append(order, w.SSID)
			best[w.SSID] = w
		} else if sig > old.Signal {
			best[w.SSID] = w
		}
	}
	list := make([]WiFi, 0, len(order))
	for _, s := range order {
		list = append(list, best[s])
	}
	for i := 1; i < len(list); i++ {
		for j := i; j > 0 && list[j].Signal > list[j-1].Signal; j-- {
			list[j], list[j-1] = list[j-1], list[j]
		}
	}
	return list
}

func (n Nmcli) StartAP(ctx context.Context, ifname, ssid, psk, cidr string) error {
	_, _ = n.run(ctx, 10*time.Second, "connection", "delete", APConnection) // a stale one from before
	args := []string{"connection", "add", "type", "wifi", "ifname", ifname, "con-name", APConnection,
		"autoconnect", "no", "ssid", ssid, "802-11-wireless.mode", "ap", "802-11-wireless.band", "bg",
		// Addresses by hand: the agent runs its own DHCP and DNS for the captive portal.
		"ipv4.method", "manual", "ipv4.addresses", cidr, "ipv6.method", "disabled"}
	if psk != "" { // else an open network (an unclaimed box)
		args = append(args, "wifi-sec.key-mgmt", "wpa-psk", "wifi-sec.proto", "rsn", "wifi-sec.pairwise", "ccmp", "wifi-sec.psk", psk)
	}
	if _, err := n.run(ctx, 20*time.Second, args...); err != nil {
		return err
	}
	_, err := n.run(ctx, 45*time.Second, "connection", "up", APConnection)
	return err
}

func (n Nmcli) StopAP(ctx context.Context) error {
	_, err := n.run(ctx, 20*time.Second, "connection", "delete", APConnection)
	return err
}

func (n Nmcli) Join(ctx context.Context, ifname, ssid, psk string) error {
	args := []string{"--wait", "45", "device", "wifi", "connect", ssid, "ifname", ifname, "name", "lantern-wifi-" + ssid}
	if psk != "" {
		args = append(args, "password", psk)
	}
	out, err := n.run(ctx, 60*time.Second, args...)
	if err != nil {
		// Don't keep a connection that didn't work.
		_, _ = n.run(ctx, 10*time.Second, "connection", "delete", "lantern-wifi-"+ssid)
		return err
	}
	_ = out
	return nil
}

func (n Nmcli) SavedWiFi(ctx context.Context) ([]string, error) {
	out, err := n.run(ctx, 10*time.Second, "-t", "-f", "NAME,TYPE", "connection", "show")
	if err != nil {
		return nil, err
	}
	var names []string
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		f := splitTerse(line)
		if len(f) >= 2 && f[1] == "802-11-wireless" && f[0] != APConnection {
			names = append(names, f[0])
		}
	}
	return names, nil
}

func (n Nmcli) Forget(ctx context.Context, name string) error {
	_, err := n.run(ctx, 10*time.Second, "connection", "delete", name)
	return err
}
