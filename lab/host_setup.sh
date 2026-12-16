#!/usr/bin/env bash
# One-time Linux host setup for the lab (DOCUMENTATION.md, section 9). Run ONCE, with sudo:
#   sudo bash lab/host_setup.sh ["/path/to/VMware-Workstation-Full-*.bundle"]
# Safe to re-run: every step checks first.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }

[ -f "$(dirname "$0")/local.env" ] && . "$(dirname "$0")/local.env"
BUNDLE=${1:-${VMWARE_BUNDLE:-}}   # path to VMware-Workstation-Full-*.bundle (Broadcom download)
NETFILE=/etc/vmware/networking

# 1. Install. --console = no GUI, --eulas-agreed = accept the licence prompts, --required = skip optional questions
if command -v vmware-installer >/dev/null 2>&1 && command -v vmrun >/dev/null 2>&1; then
  echo "VMware already installed"
else
  [ -f "$BUNDLE" ] || { echo "bundle not found: $BUNDLE"; exit 1; }
  sh "$BUNDLE" --console --eulas-agreed --required
fi

# 2. Kernel modules vmmon + vmnet are compiled against the running kernel; that needs its headers.
if ! lsmod | grep -q '^vmmon' || ! lsmod | grep -q '^vmnet'; then
  [ -d "/lib/modules/$(uname -r)/build" ] || { echo "install headers first: apt install linux-headers-$(uname -r) build-essential"; exit 1; }
  # VMware and KVM both want VT-x. If KVM is idle, unload it (QEMU tests need it back: modprobe kvm_intel)
  for m in kvm_intel kvm_amd; do
    if lsmod | grep -q "^$m"; then
      if [ "$(lsmod | awk -v m=$m '$1==m{print $3}')" = 0 ]; then
        echo "unloading $m so VMware can use VT-x (reload later with: sudo modprobe $m)"
        modprobe -r "$m"
      else
        echo "$m is in use by a running VM; stop it and re-run"; exit 1
      fi
    fi
  done
  vmware-modconfig --console --install-all
fi

# 3. Host-only networks. The file is plain text: "answer VNET_<n>_<KEY> <value>" lines.
#    vmnet8 (NAT) is left exactly as VMware made it. DHCP off: the VMs use static IPs.
[ -f "$NETFILE" ] || { echo "$NETFILE missing: run /usr/bin/vmware-networks --postinstall vmware-player,0,1 once, then re-run"; exit 1; }
[ -f "$NETFILE.acd.bak" ] || cp "$NETFILE" "$NETFILE.acd.bak"
set_hostonly() { # n subnet
  sed -i "/^answer VNET_$1_/d" "$NETFILE"
  cat >> "$NETFILE" <<EOF
answer VNET_$1_DHCP no
answer VNET_$1_HOSTONLY_NETMASK 255.255.255.0
answer VNET_$1_HOSTONLY_SUBNET $2
answer VNET_$1_VIRTUAL_ADAPTER yes
EOF
}
set_hostonly 2 10.10.10.0   # LAB: wazuh + dc01
set_hostonly 3 10.20.20.0   # DMZ: honeypot, wazuh, attacker

# 4. Restart VMware networking so the adapters appear
if systemctl list-unit-files vmware-networks.service >/dev/null 2>&1 && systemctl cat vmware-networks.service >/dev/null 2>&1; then
  systemctl restart vmware-networks.service
else
  vmware-networks --stop || true
  vmware-networks --start
fi

# 5. Verify
rc=0
for want in vmnet2=10.10.10.1 vmnet3=10.20.20.1; do
  dev=${want%=*}; ip=${want#*=}
  if ip -4 -br addr show "$dev" 2>/dev/null | grep -q "$ip/24"; then echo "OK   $dev $ip/24"; else echo "FAIL $dev should have $ip/24"; rc=1; fi
done
ip -4 -br addr show vmnet8 2>/dev/null | sed 's/^/NAT  /' || true
grep -E 'VNET_[23]_' "$NETFILE"
lsmod | grep -E '^(vmmon|vmnet)' || true

cat <<'EOF'

Same networks on the Windows side (Virtual Network Editor, run as administrator):
  1. Change Settings; Add Network VMnet2; type Host-only; untick "Use local DHCP service";
     Subnet IP 10.10.10.0, mask 255.255.255.0; tick "Connect a host virtual adapter".
  2. Same again for VMnet3 with subnet 10.20.20.0.
  3. Leave VMnet8 as NAT. Apply.
  The host adapters get .1 automatically. VM folders on a shared drive open from either OS as they are.
EOF
exit $rc
