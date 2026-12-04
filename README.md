# lantern-agent

Source for the [`lantern-agent`](https://snapcraft.io/lantern-agent) snap: the device agent on the
Lantern box, a headless Raspberry Pi appliance on Ubuntu Core 24 that runs the LanternHome hub
(`lantern-home`) and the Lantern camera bridge (`lantern-bridge`).

This repository is a read-only mirror of the agent's code, published so Snap Store reviewers and
anyone else can check what the snap does with its interfaces. Development and the snap's builds
happen in a private repository; this tree is exported from it as-is.

## What the agent does

- **First-run networking.** The box has no screen or keyboard. If it has no Ethernet and no saved
  Wi-Fi, the agent brings up a setup access point (`Lantern-XXXXX`) with a captive portal, lets
  the owner pick their Wi-Fi, joins it, and takes the access point down.
- **Box identity.** Holds the box's Ed25519 key and signs the other apps' check-ins, so the box
  can be claimed into a home without anyone typing a code on it.
- **Box software updates.** Lets the owner update the box's own snaps from the app, or go back to
  the previous revision if an update breaks something.
- **Local reset** (power-cycle three times within two minutes of starting) and moving a hub's data
  to a new box.

The other apps reach the agent on a Unix socket shared through a content interface
(`lantern-agent-socket`, `$SNAP_COMMON/run/agent.sock`).

## Interfaces and where they're used

| Plug | Why | Code |
| --- | --- | --- |
| `network-manager` | Wi-Fi scan, join, and the setup access point, via the bundled `nmcli` over D-Bus | `internal/agent/nm.go`, `network.go` |
| `network-control` | DHCP server for the setup access point, bound to that interface only (`SO_BINDTODEVICE`); bringing it down after setup | `internal/agent/dhcp.go` |
| `network-observe` | Interface and link state, to skip the access point when the box is already online | `internal/agent/network.go` |
| `hardware-observe` | The Pi's serial number, for device registration and support | `internal/identity/identity.go` (`PiSerial`, reads `/sys/firmware/devicetree/base/serial-number`) |
| `snapd-control` | Update or revert the box's own snaps (below) | `internal/agent/snaps.go` |
| `network`, `network-bind` | Talking to LanternHome; the LAN setup page (`:8081`) | |

### snapd-control scope

All snapd calls are in `internal/agent/snaps.go`, over `/run/snapd.socket`:

- `GET /v2/snaps?snaps=lantern-home,lantern-agent,lantern-bridge`: what each of those runs.
- `GET /v2/find?select=refresh`: pending refreshes, of which only those three names are kept.
- `POST /v2/snaps/{name}` with `action: refresh` (optional `channel`) or `action: revert`
  (optional `revision`), only when `{name}` is in `BoxSnaps`
  (`lantern-home`, `lantern-agent`, `lantern-bridge`). Channel and revision are checked
  against strict patterns.
- `GET /v2/changes/{id}`, answered only for `refresh-snap` and `revert-snap` changes.

The agent never installs, removes or configures any snap, and never touches snaps outside that
allowlist. `internal/agent/snaps_test.go` covers the allowlist and input checks.

## Layout

```
cmd/lantern-agent/   main
internal/agent/      networking, setup portal, socket API, snapd, migration, reset
internal/identity/   the box key and device ID
snap/snapcraft.yaml  the snap (strict, core24)
snap/hooks/          configure, post-refresh
snap/agent/local/    launch wrapper
```

## Build

```
go test ./...
snapcraft pack
```

Issues and questions: open an issue here.
