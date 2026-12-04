#!/usr/bin/env bash
# CI: install the agent snap, check it made the box's identity and serves its
# socket and LAN setup page, that nmcli's libraries are all there, then remove.
set -euo pipefail
snap="$1"
sudo snap install --dangerous "$snap"
trap 'sudo snap logs lantern-agent -n 50 || true; sudo snap remove --purge lantern-agent' EXIT
sudo lantern-agent.version
sudo lantern-agent.nmcli --version
sock=/var/snap/lantern-agent/common/run/agent.sock
for i in $(seq 30); do sudo test -S "$sock" && break; sleep 1; done
id="$(sudo curl -fsS --unix-socket "$sock" http://agent/v1/identity)"
echo "$id"
echo "$id" | grep -Eq '"device_id":"LB-[0-9A-Z]{5}-[0-9A-Z]{5}"'
# The socket can appear a moment before the agent finishes starting.
for i in $(seq 15); do curl -fsS -o /dev/null http://127.0.0.1:8081/api/identity && break; sleep 1; done
setup="$(curl -fsS http://127.0.0.1:8081/api/identity)"
echo "$setup" | grep -q '"setup_password"'
# The configure hook takes the values the box gadget sets (a failing hook undoes seeding on a box).
sudo snap set lantern-agent setup-addr=0.0.0.0:8081 cloud=https://app.lanternhome.net wifi=on setup-wifi=open
sudo snap set lantern-agent setup-addr='[::]:8081'
if sudo snap set lantern-agent setup-addr=bad 2>/dev/null; then echo "configure accepted setup-addr=bad" >&2; exit 1; fi
sudo snap set lantern-agent setup-addr=0.0.0.0:8081
echo "agent snap OK"
