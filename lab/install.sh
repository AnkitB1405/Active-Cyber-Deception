#!/usr/bin/env bash
# Build the whole lab on a Linux host with VMware Workstation: honeypot, Wazuh, attacker, and (optionally) DC01.
#   bash lab/install.sh            Linux VMs only (about 20 min, ~2 GB of downloads)
#   bash lab/install.sh --with-dc  also the Windows Server 2025 DC (+6 GB ISO, +15-40 min)
# Needs: Docker, 16 GB RAM (all four VMs at once need about 15 GB for guests), ~150 GB free disk.
# Safe to re-run: finished VMs are skipped. Rebuild one with: bash lab/build_vm.sh <name> --force
set -euo pipefail
LAB=$(cd "$(dirname "$0")" && pwd)
ISO_URL='https://go.microsoft.com/fwlink/p/?LinkID=2293312&clcid=0x409&culture=en-us&country=US'

# 1. machine-specific settings, asked once and kept in lab/local.env (gitignored)
if [ ! -f "$LAB/local.env" ]; then
  read -rp "Folder for VM disks and images [$HOME/acd-lab]: " root
  read -rp "Path to VMware-Workstation-Full-*.bundle (empty if VMware is installed): " bundle
  printf 'ACD_ROOT=%q\nVMWARE_BUNDLE=%q\n' "${root:-$HOME/acd-lab}" "$bundle" > "$LAB/local.env"
fi
. "$LAB/local.env"; mkdir -p "$ACD_ROOT/images"

# 2. prerequisites
command -v docker >/dev/null && docker info >/dev/null 2>&1 || { echo "Docker missing or not usable by $USER"; exit 1; }
for t in ssh-keygen openssl curl; do command -v $t >/dev/null || { echo "missing: $t"; exit 1; }; done

# 3. VMware + the two host-only networks (vmnet2 LAB 10.10.10.0/24, vmnet3 DMZ 10.20.20.0/24); needs root
if ! command -v vmrun >/dev/null || ! ip -br addr show vmnet2 2>/dev/null | grep -q 10.10.10.1 || ! ip -br addr show vmnet3 2>/dev/null | grep -q 10.20.20.1; then
  sudo bash "$LAB/host_setup.sh"
fi

# 4. Linux VMs. Wazuh first: the DC's agent and the honeypot pull both point at it.
for vm in acd-wazuh acd-honeypot acd-attacker; do
  if [ -d "$ACD_ROOT/vms/$vm" ]; then echo "$vm exists, skipping"; vmrun -T ws start "$ACD_ROOT/vms/$vm/$vm.vmx" nogui 2>/dev/null || true
  else bash "$LAB/build_vm.sh" "$vm"; fi
done

# 5. optional DC
if [ "${1:-}" = --with-dc ]; then
  iso=$ACD_ROOT/images/WindowsServer2025_eval_x64_en-us.iso
  [ -f "$iso" ] || curl -fL --retry 5 -C - -o "$iso" "$ISO_URL"   # Microsoft's 180-day evaluation
  [ -d "$ACD_ROOT/vms/acd-dc01" ] && echo "acd-dc01 exists, skipping" || bash "$LAB/windows/build_dc.sh"
fi

cat <<EOF

Lab is up. Next:
  attack:  ssh -i $LAB/.secrets/acd_lab acd@10.20.20.66 'attack all'
  alerts:  https://10.10.10.5  (password in the Wazuh VM: sudo cat /opt/acd/siem/.env)
  prove:   bash lab/windows/test_dc.sh     (with --with-dc)
EOF
