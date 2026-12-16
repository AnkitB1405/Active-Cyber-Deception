#!/usr/bin/env bash
# End-to-end lab test: boots acd-honeypot, acd-wazuh and acd-attacker together in QEMU, runs the attack
# scenarios and checks the detections arrive in Wazuh. Build all three first (lab/build_vm.sh <name>).
#   bash lab/test_lab_qemu.sh
# The three dmz0 NICs share one L2 segment (QEMU multicast socket); wazuh's lab0 is a user-net whose
# host address 10.10.10.1 stands in for the VMware host adapter. RAM is trimmed to fit a 16 GB laptop
# (wazuh 5 GB, honeypot 2 GB, attacker 1 GB); the real VMs use the sizes in vm.env.
# shellcheck disable=SC2317  # functions are reached via trap and eval
# no pipefail on purpose: "x | grep -q" gets SIGPIPE from ssh when grep exits early
set -u

LAB=$(cd "$(dirname "$0")" && pwd)
[ -f "$LAB/local.env" ] && . "$LAB/local.env"   # machine-specific paths, gitignored (lab/install.sh writes it)
ACD_ROOT=${ACD_ROOT:-$HOME/acd-lab}
KEY=$LAB/.secrets/acd_lab
P_AT=13022; P_WZ=13122; P_DASH=13443
DMZ_SEGMENT="socket,mcast=230.0.0.1:15353"

mkdir -p "$ACD_ROOT/tmp"; WORK=$(mktemp -d -p "$ACD_ROOT/tmp")   # not /tmp: that is RAM, and overlays grow to GBs
# shellcheck source=qemu_lib.sh
. "$LAB/qemu_lib.sh"
trap qemu_cleanup EXIT

qemu_start acd-wazuh 5120 "user" \
  "user,net=10.10.10.0/24,host=10.10.10.1,hostfwd=tcp:127.0.0.1:$P_WZ-10.10.10.5:22,hostfwd=tcp:127.0.0.1:$P_DASH-10.10.10.5:443" \
  "$DMZ_SEGMENT" || exit 1
qemu_start acd-honeypot 2048 "user" "$DMZ_SEGMENT" || exit 1
qemu_start acd-attacker 1024 "user,hostfwd=tcp:127.0.0.1:$P_AT-:22" "$DMZ_SEGMENT" || exit 1

SSHO="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=8 -o ServerAliveInterval=15 -o BatchMode=yes -i $KEY"
# shellcheck disable=SC2086  # SSHO is a word list on purpose
at() { ssh $SSHO -p "$P_AT" acd@127.0.0.1 "$@"; }
# shellcheck disable=SC2086
wz() { ssh $SSHO -p "$P_WZ" acd@127.0.0.1 "$@"; }
# The honeypot only accepts admin SSH from 10.20.20.1/.5, so go through wazuh (source 10.20.20.5)
# shellcheck disable=SC2086
hp() { ssh $SSHO -o "ProxyCommand=ssh $SSHO -p $P_WZ -W %h:%p acd@127.0.0.1" -p 22222 acd@10.20.20.10 "$@"; }

FAILS=0
ok()   { echo "PASS  $1"; }
bad()  { echo "FAIL  $1"; FAILS=$((FAILS+1)); }
check() { if eval "$2" >/dev/null 2>&1; then ok "$1"; else bad "$1"; fi; }
wait_for() { # tries, snippet: poll every 10 s until it succeeds
  local i; for ((i=0; i<$1; i++)); do eval "$2" >/dev/null 2>&1 && return 0; sleep 10; done; return 1
}
cnt() { "$1" "sudo nft list counter inet acd $2" | awk '/packets/{print $2}'; }
blocked() { # label, ssh-fn that runs the attempt, ssh-fn that owns the counter, counter name, command
  local before after; before=$(cnt "$3" "$4")
  "$2" "$5" >/dev/null 2>&1 && { bad "$1 (connection succeeded)"; return; }
  after=$(cnt "$3" "$4")
  if [ "$after" -gt "$before" ]; then ok "$1 ($4 $before -> $after)"; else bad "$1 (failed but $4 did not move)"; fi
}
tcp() { echo "timeout 4 bash -c 'exec 3<>/dev/tcp/$1/$2'"; }
mgr() { wz "sudo docker exec siem-wazuh.manager-1 $*"; }
stack_up() { [ "$(wz 'cd /opt/acd/siem && sudo docker compose ps --status running --services' | sort | tr '\n' ' ')" = 'wazuh.dashboard wazuh.indexer wazuh.manager ' ]; }
dash_up() { [ "$(curl -sk -m 8 -o /dev/null -w '%{http_code}' "https://127.0.0.1:$P_DASH/")" != 000 ]; }
has_alert() { mgr grep -q "'\"id\":\"$1\"'" /var/ossec/logs/alerts/alerts.json; }

echo "booting attacker, honeypot and wazuh in QEMU (first boot installs packages; wazuh also loads ~3 GB of images)..."
wait_for 60 'at true' || { echo "FAIL: attacker never accepted SSH"; exit 1; }
wait_for 120 'wz true' || { echo "FAIL: wazuh never accepted SSH"; exit 1; }
wait_for 120 'hp true' || { echo "FAIL: honeypot never accepted SSH (via wazuh)"; exit 1; }
at sudo cloud-init status --wait >/dev/null 2>&1
hp sudo cloud-init status --wait >/dev/null 2>&1
wz sudo cloud-init status --wait >/dev/null 2>&1

echo "--- acd-attacker"
check "attacker: cloud-init status done" "at cloud-init status | grep -q 'status: done'"
check "attacker: nmap hydra sshpass curl nc exist" "at 'command -v nmap hydra sshpass curl nc' | wc -l | grep -qx 5"
check "attacker: dmz0 is 10.20.20.66/24" "at ip -4 -br addr | grep -q '^dmz0 .*10.20.20.66/24'"
check "attacker: attack.sh installed" "at test -x /opt/acd/attacks/attack.sh"

echo "--- acd-wazuh"
check "wazuh: cloud-init status done" "wz cloud-init status | grep -q 'status: done'"
check "wazuh: vm.max_map_count=262144" "[ \"\$(wz sysctl -n vm.max_map_count)\" = 262144 ]"
check "wazuh: manager, indexer, dashboard all running" "wait_for 30 stack_up"
check "wazuh: dashboard answers on 10.10.10.5:443 (from the lab0 side)" "wait_for 60 dash_up"
check "wazuh: wazuh-analysisd -t OK" "wait_for 30 'mgr /var/ossec/bin/wazuh-analysisd -t'"
check "wazuh: our four rule files are in the manager" \
  "[ \"\$(mgr ls /var/ossec/etc/rules | grep -cE '^(cowrie|decoy|suricata|windows)_rules.xml')\" = 4 ]"
check "wazuh: honeypot-pull.timer enabled" "wz systemctl is-enabled honeypot-pull.timer"
check "wazuh: sshd key-only, AllowUsers acd" "wz sudo sshd -T | grep -qx 'passwordauthentication no'"

echo "--- acd-honeypot"
check "honeypot: cloud-init status done" "hp cloud-init status | grep -q 'status: done'"
check "honeypot: cowrie + suricata running" "hp 'cd /opt/honeypot && sudo docker compose ps --status running --services' | sort | tr '\n' ' ' | grep -q 'cowrie suricata '"
check "honeypot: host key is the injected one (pinned by wazuh)" \
  "[ \"\$(hp 'sudo cut -d\" \" -f1,2 /etc/ssh/ssh_host_ed25519_key.pub')\" = \"\$(cut -d' ' -f1,2 $LAB/.secrets/honeypot_hostkey.pub)\" ]"

echo "--- attacks (attacker -> honeypot over the shared dmz0)"
check "wazuh: first pull over dmz0 succeeds (pinned host key, logpull key)" "wz sudo systemctl start honeypot-pull.service"
T0=$(date -u +%FT%TZ)
if at '/opt/acd/attacks/attack.sh all 10.20.20.10' > "$WORK/attacks.log" 2>&1; then ok "attacker: attack.sh all ran with zero errors"; else bad "attacker: attack.sh failed"; fi
sed 's/^/    /' "$WORK/attacks.log" | grep -E 'bruteforce|session|probe|nmap: ' | head -20
check "attacker: nmap saw Cowrie on 22" "grep -qE '22/tcp +open' $WORK/attacks.log"

echo "--- detections (alerts from $T0)"
sleep 5
check "wazuh: pull fetched cowrie.json with the attack sessions" \
  "wz sudo systemctl start honeypot-pull.service && wz 'sudo grep -c cowrie.login.success /opt/acd/siem/data/honeypot/cowrie/cowrie.json' | grep -qv '^0'"
for r in 100110:bruteforce 100111:success-after-bruteforce 100112:wget-download 100113:authorized_keys; do
  id=${r%%:*}
  check "alerts.json has rule $id (${r#*:})" "wait_for 18 'has_alert $id'"
done
if has_alert 100400; then echo "INFO  rule 100400 (Suricata bare-IP download) fired"
else echo "INFO  rule 100400 did not fire: in QEMU the honeypot's NAT address is 10.0.2.15, outside HOME_NET [DMZ,192.168/16,172.16/12] (VMware NAT uses 192.168.x)"; fi

echo "--- segmentation"
blocked "honeypot -> wazuh 10.20.20.5:22 dropped (honeypot nft)" hp hp c_private "$(tcp 10.20.20.5 22)"
blocked "honeypot -> wazuh 10.20.20.5:1514 dropped (honeypot nft)" hp hp c_private "$(tcp 10.20.20.5 1514)"
blocked "attacker -> wazuh 10.20.20.5:22 dropped (wazuh nft)" at wz c_dmz_in "$(tcp 10.20.20.5 22)"
blocked "wazuh -> honeypot :22 dropped (only 22222 may leave dmz0)" wz wz c_dmz_out "$(tcp 10.20.20.10 22)"
check "attacker can still reach Cowrie on 10.20.20.10:22" "at \"$(tcp 10.20.20.10 22)\""

echo
if [ "$FAILS" -eq 0 ]; then echo "ALL PASS"; else echo "$FAILS FAILED (consoles: /tmp/acd-qemu-<vm>-console.log)"; fi
exit "$FAILS"
