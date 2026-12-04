// Command lantern-agent is the Lantern box's agent: the
// box's key, its network setup (Ethernet, or a setup Wi-Fi with a captive
// portal) and its local reset, for the two apps on the box: the LanternHome
// hub and the LanternSecurity bridge. They reach it on a Unix socket shared
// through the snap content interface.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"lantern/internal/agent"
	"lantern/internal/identity"
)

var version = "dev"

func env(name, def string) string {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		return v
	}
	return def
}

func main() {
	dataDir := flag.String("data", env("SNAP_COMMON", "./agent-data"), "state directory")
	socket := flag.String("socket", "", "the apps' socket (default <data>/run/agent.sock)")
	setupAddr := flag.String("setup-addr", env("LANTERN_SETUP_ADDR", "0.0.0.0:8081"), "LAN setup page (empty: off)")
	cloud := flag.String("cloud", env("LANTERN_CLOUD", "https://app.lanternhome.net"), "LanternHome, for the claim link")
	model := flag.String("model", env("LANTERN_MODEL", ""), "hardware model, e.g. pi4b-2g")
	wifi := flag.Bool("wifi", env("LANTERN_WIFI", "on") != "off", "manage Wi-Fi (setup Wi-Fi when offline)")
	openSetup := flag.Bool("open-setup-wifi", env("LANTERN_SETUP_WIFI", "open") != "secured", "an unclaimed box's setup Wi-Fi has no password; its wizard shows the claim code")
	showVersion := flag.Bool("version", false, "print the version")
	flag.Parse()
	if *showVersion {
		fmt.Println(version)
		return
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	if err := run(log, *dataDir, *socket, *setupAddr, *cloud, *model, *wifi, *openSetup); err != nil {
		log.Error("agent stopped", "err", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger, dataDir, socket, setupAddr, cloud, model string, wifi, openSetup bool) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	id, created, err := identity.LoadOrCreate(identity.Dirs(os.Getenv, dataDir)...)
	if err != nil {
		return fmt.Errorf("identity: %w", err)
	}
	if created {
		log.Info("made this box's identity", "device_id", id.DeviceID)
	}
	store, err := agent.OpenStore(dataDir)
	if err != nil {
		return err
	}
	// Before the socket: an app that reads the epoch after a reset sees the new one.
	reset, err := agent.CountBoot(store)
	if err != nil {
		log.Error("agent: couldn't save state", "err", err)
	}
	if reset {
		log.Warn("agent: local reset (power-cycled three times): forgetting Wi-Fi; the apps clear their data", "reset_epoch", store.Get().ResetEpoch)
	}
	go agent.SurviveBoot(ctx, store, log, agent.ResetWindow)

	claimURL := strings.TrimRight(cloud, "/") + "/claim?d=" + id.DeviceID
	a := &agent.Agent{ID: id, Store: store, Version: version, Cloud: cloud, Model: model, PiSerial: identity.PiSerial()}
	if wifi {
		nm := agent.Nmcli{}
		if _, err := exec.LookPath("nmcli"); err != nil {
			log.Warn("agent: nmcli not found; Wi-Fi setup is off (Ethernet only)")
		} else {
			n := agent.NewNetwork(nm, id, claimURL, log)
			if openSetup {
				// Unclaimed: no password, and the wizard shows the claim code.
				n.Open = func() bool { return !store.Get().Claimed }
				n.ClaimCode = func() string {
					if st := store.Get(); !st.Claimed {
						return agent.ClaimCode(id, st.ResetEpoch)
					}
					return ""
				}
			}
			dhcp := agent.NewDHCPServer()
			n.StartServices = func(ctx context.Context, ifname string) error {
				errs := make(chan error, 3)
				go func() { errs <- dhcp.Serve(ctx, ifname) }()
				go func() { errs <- agent.ServeDNS(ctx) }()
				go func() { errs <- n.ServePortal(ctx, id.DeviceID) }()
				var all error
				for i := 0; i < 3; i++ {
					all = errors.Join(all, <-errs)
				}
				return all
			}
			if reset {
				go forgetWhenReady(ctx, n, log)
			}
			a.Net = n
			go n.Run(ctx)
		}
	}

	// Register with LanternHome (setup without a card) and learn when the box is claimed.
	setup := &agent.CloudSetup{URL: cloud, ID: id, Store: store, Model: model, Version: version, PiSerial: a.PiSerial, Log: log}
	// Moving a hub between boxes: LanternHome's word arrives with the setup check-ins (or when the hub
	// pokes us), and the apps hand over or take their parts on the socket.
	mover := &agent.Migrator{ID: id, Store: store, Cloud: setup, Dir: filepath.Join(dataDir, "migrate"), Log: log,
		Check: func(ctx context.Context) {
			if _, err := setup.Check(ctx); err != nil {
				log.Warn("agent: couldn't reach LanternHome", "err", err)
			}
		}}
	if a.Net != nil {
		mover.ForgetWiFi = a.Net.ForgetWiFi
	}
	setup.OnMigration = mover.Observe
	a.Migrator = mover
	a.Snapd = &agent.Snapd{}
	go mover.Run(ctx)
	go setup.Run(ctx, func() bool { return a.Net == nil || a.Net.Status().Online })

	if socket == "" {
		socket = filepath.Join(dataDir, "run", "agent.sock")
	}
	if err := os.MkdirAll(filepath.Dir(socket), 0o755); err != nil {
		return err
	}
	_ = os.Remove(socket)
	ln, err := net.Listen("unix", socket)
	if err != nil {
		return fmt.Errorf("socket: %w", err)
	}
	_ = os.Chmod(socket, 0o600)
	sock := &http.Server{Handler: a.SocketHandler(), ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = sock.Serve(ln) }()

	// Bound before "ready": once the agent says it's up, so is its setup page.
	if setupAddr != "" {
		setupLn, err := net.Listen("tcp", setupAddr)
		if err != nil {
			log.Error("setup page", "err", err)
		} else {
			setup := &http.Server{Handler: a.SetupHandler(), ReadHeaderTimeout: 10 * time.Second}
			go func() {
				if err := setup.Serve(setupLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
					log.Error("setup page", "err", err)
				}
			}()
			defer setup.Close()
		}
	}
	log.Info("agent ready", "device_id", id.DeviceID, "socket", socket, "setup", setupAddr, "version", version)
	<-ctx.Done()
	_ = sock.Close()
	return nil
}

// forgetWhenReady forgets saved Wi-Fi once NetworkManager answers (it may
// still be starting at boot).
func forgetWhenReady(ctx context.Context, n *agent.Network, log *slog.Logger) {
	for i := 0; i < 30; i++ {
		if _, err := n.NM.SavedWiFi(ctx); err == nil {
			n.ForgetWiFi(ctx)
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(2 * time.Second):
		}
	}
	log.Error("agent: NetworkManager never answered; saved Wi-Fi was not forgotten")
}
