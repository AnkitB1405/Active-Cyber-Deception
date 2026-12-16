#!/usr/bin/env bash
# Boot the VM built by build_vm.sh in QEMU and assert it behaves as designed.
#   bash lab/test_vm_qemu.sh acd-honeypot
# Boots a qcow2 OVERLAY (the VMware disk stays pristine) with the same seed ISO and MACs, and the
# same device models (pvscsi, vmxnet3) as the .vmx. Needs /dev/kvm and Docker. Exits non-zero on any FAIL.
# shellcheck disable=SC2317  # functions are reached via trap and eval
# no pipefail on purpose: "vm ... | grep -q" gets SIGPIPE from ssh when grep exits early
set -u

LAB=$(cd "$(dirname "$0")" && pwd)
NAME=${1:?usage: test_vm_qemu.sh <name>}
# shellcheck source=/dev/null
. "$LAB/vms/$NAME/vm.env"
KEY=$LAB/.secrets/acd_lab; PULLKEY=$LAB/.secrets/acd_pull
[ -f "$LAB/local.env" ] && . "$LAB/local.env"   # machine-specific paths, gitignored (lab/install.sh writes it)
ACD_ROOT=${ACD_ROOT:-$HOME/acd-lab}
# Host ports, all on 127.0.0.1. Admin SSH reaches the guest THROUGH the dmz0 user-net, so its source
# is 10.20.20.1 (as the real host adapter would be); the nat0 forward of 22222 is the negative test.
P_COWRIE=12022; P_ADMIN_NAT=12222; P_ADMIN_DMZ=12122
DMZ_NET=${DMZ_HOST%.*}.0/24

mkdir -p "$ACD_ROOT/tmp"; WORK=$(mktemp -d -p "$ACD_ROOT/tmp")   # not /tmp: that is RAM, and overlays grow to GBs
# shellcheck source=qemu_lib.sh
. "$LAB/qemu_lib.sh"
trap qemu_cleanup EXIT
qemu_start "$NAME" "$RAM_MB" \
  "user,hostfwd=tcp:127.0.0.1:$P_COWRIE-:22,hostfwd=tcp:127.0.0.1:$P_ADMIN_NAT-:$ADMIN_PORT" \
  "user,net=$DMZ_NET,host=${DMZ_HOST%.*}.1,hostfwd=tcp:127.0.0.1:$P_ADMIN_DMZ-$DMZ_HOST:$ADMIN_PORT" || exit 1

SSHO=(-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5)
vm() { ssh -i "$KEY" -p "$P_ADMIN_DMZ" -o BatchMode=yes "${SSHO[@]}" acd@127.0.0.1 "$@"; }
pull() { rsync -a -e "ssh -i $PULLKEY -p $P_ADMIN_DMZ -o BatchMode=yes ${SSHO[*]}" "$@"; }

echo "booting $NAME in QEMU (first boot installs packages)..."
for _ in $(seq 240); do vm true 2>/dev/null && break; sleep 5; done
vm true 2>/dev/null || { echo "FAIL: VM never accepted SSH on $ADMIN_PORT; tail of console:"; tail -20 "$WORK/$NAME/console.log"; exit 1; }
vm sudo cloud-init status --wait >/dev/null 2>&1

FAILS=0
check() { # label, shell snippet (eval'd here, so it can call vm/pull); PASS when it succeeds
  if eval "$2" >/dev/null 2>&1; then echo "PASS  $1"; else echo "FAIL  $1"; FAILS=$((FAILS+1)); fi
}
counter() { vm "sudo nft list counter inet acd $1" | awk '/packets/{print $2}'; }
blocked() { # label, counter, command run on the VM (must fail AND move the counter, so we know nft did it)
  local before after; before=$(counter "$2")
  vm "$3" >/dev/null 2>&1 && { echo "FAIL  $1 (connection succeeded)"; FAILS=$((FAILS+1)); return; }
  after=$(counter "$2")
  if [ "$after" -gt "$before" ]; then echo "PASS  $1 ($2 $before -> $after)"; else echo "FAIL  $1 (failed but $2 did not move)"; FAILS=$((FAILS+1)); fi
}
tcp() { echo "timeout 4 bash -c 'exec 3<>/dev/tcp/$1/$2'"; }

check "cloud-init status: done" "vm cloud-init status | grep -q 'status: done'"
check "hostname is $HOSTNAME" "[ \"\$(vm hostname)\" = $HOSTNAME ]"
nics_ok() { local a; a=$(vm ip -4 -br addr) || return 1; grep -q "^dmz0 .*$DMZ_HOST/24" <<<"$a" && grep -qE "^nat0 +[A-Z]+ +[0-9.]+/" <<<"$a"; }
check "dmz0 has $DMZ_HOST/24 and nat0 has a DHCP lease (renamed by MAC)" nics_ok
check "sshd: port $ADMIN_PORT, key-only, no root, MaxAuthTries 3, AllowUsers acd logpull" \
  "[ \"\$(vm 'sudo sshd -T | grep -E \"^(port|passwordauthentication|permitrootlogin|maxauthtries|allowusers) \" | sort | tr \"\\n\" \" \"')\" = 'allowusers acd allowusers logpull maxauthtries 3 passwordauthentication no permitrootlogin no port $ADMIN_PORT ' ]"
# pid 1 = systemd holding ssh.socket; (systemd-resolved listens on :53 and must not count)
sshports() { vm 'sudo ss -ltnpH' | grep -E '\("sshd"|\("systemd",pid=1,' | awk '{print $4}' | sed 's/.*://' | sort -u; }
check "only :$ADMIN_PORT is held by sshd/systemd" "[ \"\$(sshports)\" = $ADMIN_PORT ]"
check "nftables table inet acd loaded, service enabled" "vm sudo nft list table inet acd | grep -q c_private && vm systemctl is-enabled nftables"
check "compose services cowrie + suricata running" "vm 'cd /opt/honeypot && sudo docker compose ps --status running --services' | sort | tr '\n' ' ' | grep -q 'cowrie suricata '"
check "suricata sniffs both nat0 and dmz0" "vm \"sudo docker inspect honeypot-suricata-1 --format '{{.Args}}'\" | grep -q 'nat0.*dmz0'"
check "acd-honeypot.service enabled at boot" "vm systemctl is-enabled acd-honeypot.service"

# Cowrie: a real login on the published port ends up in cowrie.json
printf 'whoami\nexit\n' | SSHPASS=admin123 sshpass -e ssh -tt -p "$P_COWRIE" "${SSHO[@]}" -o PubkeyAuthentication=no root@127.0.0.1 >/dev/null 2>&1
sleep 2
check "Cowrie login on :22 lands in data/logs/cowrie/cowrie.json" "vm 'sudo grep -c cowrie.login.success /opt/honeypot/data/logs/cowrie/cowrie.json' | grep -qv '^0'"

# Egress from the VM itself
check "VM: curl https://example.com works" "vm curl -fsS -m 20 -o /dev/null https://example.com"
blocked "VM: new TCP to Wazuh 10.20.20.5:22 blocked" c_private "$(tcp 10.20.20.5 22)"
blocked "VM: new TCP to 192.168.1.1:80 blocked" c_private "$(tcp 192.168.1.1 80)"
blocked "VM: tcp/25 to a public IP blocked" c_smtp "$(tcp 1.1.1.1 25)"
blocked "VM: tcp/8080 to a public IP blocked" c_other "$(tcp 1.1.1.1 8080)"

# Egress from INSIDE a container on the compose network
NET=$(vm "sudo docker network ls --format '{{.Name}}' | grep '_default\$' | head -1")
ctr() { echo "sudo docker run --rm --network $NET busybox:1.37.0 sh -c '$1'"; }
check "container: http://example.com works" "vm \"$(ctr 'wget -q -T 15 -O /dev/null http://example.com')\""
blocked "container: new TCP to 10.20.20.5:22 blocked" c_private "$(ctr 'nc -w 3 10.20.20.5 22 </dev/null')"
blocked "container: new TCP to 192.168.1.1:80 blocked" c_private "$(ctr 'nc -w 3 192.168.1.1 80 </dev/null')"
blocked "container: tcp/25 to a public IP blocked" c_smtp "$(ctr 'nc -w 3 1.1.1.1 25 </dev/null')"

# Admin SSH is accepted only from 10.20.20.1 / .5; via nat0 the source is 10.0.2.2
check "admin SSH via nat0 (source not allowed) is dropped" "! timeout 12 ssh -i $KEY -p $P_ADMIN_NAT -o BatchMode=yes ${SSHO[*]} acd@127.0.0.1 true"

# logpull: read-only rsync of data/logs only, no shell
mkdir -p "$WORK/pulled" "$WORK/ev"; echo x > "$WORK/up"
check "logpull can rsync data/logs/ (cowrie.json arrives)" "pull logpull@127.0.0.1:/ $WORK/pulled/ && [ -s $WORK/pulled/cowrie/cowrie.json ]"
check "logpull cannot fetch data/evidence" "! pull logpull@127.0.0.1:/../evidence/ $WORK/ev/ && [ -z \"\$(ls -A $WORK/ev)\" ]"
check "logpull cannot upload (rrsync -ro)" "! pull $WORK/up logpull@127.0.0.1:/up"
check "logpull gets no shell" "! ssh -i $PULLKEY -p $P_ADMIN_DMZ -o BatchMode=yes ${SSHO[*]} logpull@127.0.0.1 id 2>&1 | grep -q uid="

echo
if [ "$FAILS" -eq 0 ]; then echo "ALL PASS"; else echo "$FAILS FAILED"; fi
exit "$FAILS"
