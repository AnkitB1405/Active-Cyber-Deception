#!/usr/bin/env bash
# Build acd-dc01 (Windows Server 2025 domain controller) fully unattended, in VMware.
#   bash lab/windows/build_dc.sh [--force]
# Output: $ACD_ROOT/vms/acd-dc01/{disk.vmdk,setup.iso,acd-dc01.vmx}. Rebuildable, never repaired.
# The DC has no internet: everything it needs (Sysmon, Wazuh agent, scripts) rides on setup.iso.
set -euo pipefail
shopt -u patsub_replacement 2>/dev/null || true

WIN=$(cd "$(dirname "$0")" && pwd)
LAB=$(dirname "$WIN")
SECRETS=$LAB/.secrets
[ -f "$LAB/local.env" ] && . "$LAB/local.env"   # machine-specific paths, gitignored (lab/install.sh writes it)
ACD_ROOT=${ACD_ROOT:-$HOME/acd-lab}
IMG_DIR=$ACD_ROOT/images; DL=$IMG_DIR/win
NAME=acd-dc01; OUT=$ACD_ROOT/vms/$NAME
ISO=$IMG_DIR/WindowsServer2025_eval_x64_en-us.iso
TOOLS=acd-lab-tools:1
VCPU=2; RAM_MB=4096; DISK_GB=60; MAC=00:50:56:2A:10:10

# Pinned downloads. Sysmon.zip is an unversioned URL, so the hash is what pins it: a mismatch means
# Microsoft shipped a new build; review it, then update SYSMON_ZIP_SHA (and SYSMON_EXE_SHA below).
SYSMON_URL=https://download.sysinternals.com/files/Sysmon.zip
SYSMON_ZIP_SHA=7f9a33d68973834b02f0b37409aaf46f1d0b69e5f2ea3b1b5006b48b9da8660c
SYSMON_CFG_COMMIT=1836897f12fbd6a0a473665ef6abc34a6b497e31   # SwiftOnSecurity/sysmon-config, 2021-07-08 v74
SYSMON_CFG_URL=https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/$SYSMON_CFG_COMMIT/sysmonconfig-export.xml
SYSMON_CFG_SHA=055febc600e6d7448cdf3812307275912927a62b1f94d0d933b64b294bc87162
WAZUH_URL=https://packages.wazuh.com/4.x/windows/wazuh-agent-4.14.11-1.msi
WAZUH_SHA=6927d6579a87c8ad2de09dec99bfbfb233271260bc670fba6199555313ebbb4b

[ -f "$ISO" ] || { echo "missing $ISO"; exit 1; }
if [ -e "$OUT" ]; then
  [ "${1:-}" = --force ] || { echo "$OUT exists; use --force to rebuild it"; exit 1; }
  command -v vmrun >/dev/null && vmrun -T ws stop "$OUT/$NAME.vmx" hard 2>/dev/null || true
  rm -rf "$OUT"
fi
tools() { docker run --rm --user "$(id -u):$(id -g)" --entrypoint "$1" -v "$2:/w" -w /w "$TOOLS" "${@:3}"; }
docker image inspect "$TOOLS" >/dev/null 2>&1 || docker build -q -t "$TOOLS" -f "$LAB/tools.Dockerfile" "$LAB"

# --- secrets (gitignored). Letters+digits only so they are safe inside XML and PowerShell quotes; the suffix guarantees complexity.
mkdir -p "$SECRETS"; chmod 700 "$SECRETS"
for k in dc_admin_password dc_svc_sqlbackup_password dc_jsmith_password; do
  [ -f "$SECRETS/$k" ] || { echo "$(openssl rand -base64 24 | tr -d '/+=\n')Aa1" > "$SECRETS/$k"; chmod 600 "$SECRETS/$k"; }
done
[ -f "$SECRETS/acd_lab.pub" ] || { echo "run lab/build_vm.sh once first: no $SECRETS/acd_lab.pub"; exit 1; }

# --- downloads: resumable, retried (links can be flaky), cached, hash-checked
fetch() { # url file sha256
  mkdir -p "$DL"
  if [ ! -f "$DL/$2" ] || ! echo "$3  $DL/$2" | sha256sum -c - >/dev/null 2>&1; then
    for _ in 1 2 3 4 5 6 7 8; do curl -fL --retry 3 -C - --limit-rate 2M -o "$DL/$2" "$1" && break || sleep 10; done
    echo "$3  $DL/$2" | sha256sum -c - || { echo "hash mismatch for $2, deleting"; rm -f "$DL/$2"; exit 1; }
  fi
}
fetch "$SYSMON_URL" Sysmon.zip "$SYSMON_ZIP_SHA"
fetch "$SYSMON_CFG_URL" "sysmonconfig-$SYSMON_CFG_COMMIT.xml" "$SYSMON_CFG_SHA"
fetch "$WAZUH_URL" wazuh-agent-4.14.11-1.msi "$WAZUH_SHA"

# --- setup ISO: unattend + scripts + payloads
STAGE=$(mktemp -d); trap 'rm -rf "$STAGE"' EXIT
unzip -qj "$DL/Sysmon.zip" sysmon64.exe -d "$STAGE"
cp "$DL/sysmonconfig-$SYSMON_CFG_COMMIT.xml" "$STAGE/sysmonconfig.xml"
cp "$DL/wazuh-agent-4.14.11-1.msi" "$STAGE/wazuh-agent.msi"
cp "$WIN/setup.ps1" "$SECRETS/acd_lab.pub" "$STAGE/"
ADMIN_PW=$(<"$SECRETS/dc_admin_password")
s=$(<"$WIN/autounattend.xml"); printf '%s\n' "${s//@@ADMIN_PW@@/$ADMIN_PW}" > "$STAGE/autounattend.xml"
cat > "$STAGE/config.ps1" <<CFG
\$AdminPw = '$ADMIN_PW'
\$JsmithPw = '$(<"$SECRETS/dc_jsmith_password")'
\$SvcPw = '$(<"$SECRETS/dc_svc_sqlbackup_password")'
\$SysmonSha = '$(sha256sum "$STAGE/sysmon64.exe" | cut -d' ' -f1 | tr a-f A-F)'
\$SysmonCfgSha = '${SYSMON_CFG_SHA^^}'
\$WazuhSha = '${WAZUH_SHA^^}'
CFG
mkdir -p "$OUT"
tools xorriso "$STAGE" -as mkisofs -quiet -volid ACDSETUP -joliet -rock -o /w/setup.iso /w
mv "$STAGE/setup.iso" "$OUT/setup.iso"

# --- disk: growable single-file vmdk, not pre-allocated
tools qemu-img "$OUT" create -q -f vmdk -o subformat=monolithicSparse disk.vmdk "${DISK_GB}G"

# --- vmx. BIOS: Windows Setup then boots from the ISO with no EFI "press any key" race.
# LSI SAS + e1000e: Windows has inbox drivers for both, so Setup sees the disk and NIC with no driver disk.
# rtc.diffFromUTC=0: the virtual clock is UTC (default is host local time, which put DC01 5.5 h ahead of the host).
# guestOS windows2022srvNext-64 is the newest server id in Workstation 26H1's list (it covers 2025).
cat > "$OUT/$NAME.vmx" <<EOF
.encoding = "UTF-8"
config.version = "8"
virtualHW.version = "21"
displayName = "$NAME"
guestOS = "windows2022srvNext-64"
firmware = "bios"
bios.bootOrder = "cdrom,hdd"
numvcpus = "$VCPU"
memsize = "$RAM_MB"
pciBridge0.present = "TRUE"
pciBridge4.present = "TRUE"
pciBridge4.virtualDev = "pcieRootPort"
pciBridge4.functions = "8"
pciBridge5.present = "TRUE"
pciBridge5.virtualDev = "pcieRootPort"
pciBridge5.functions = "8"
pciBridge6.present = "TRUE"
pciBridge6.virtualDev = "pcieRootPort"
pciBridge6.functions = "8"
pciBridge7.present = "TRUE"
pciBridge7.virtualDev = "pcieRootPort"
pciBridge7.functions = "8"
scsi0.present = "TRUE"
scsi0.virtualDev = "lsisas1068"
scsi0:0.present = "TRUE"
scsi0:0.fileName = "disk.vmdk"
sata0.present = "TRUE"
sata0:0.present = "TRUE"
sata0:0.deviceType = "cdrom-image"
sata0:0.fileName = "$ISO"
sata0:0.startConnected = "TRUE"
sata0:1.present = "TRUE"
sata0:1.deviceType = "cdrom-image"
sata0:1.fileName = "setup.iso"
sata0:1.startConnected = "TRUE"
ethernet0.present = "TRUE"
ethernet0.virtualDev = "e1000e"
ethernet0.addressType = "static"
ethernet0.address = "$MAC"
ethernet0.connectionType = "custom"
ethernet0.vnet = "vmnet2"
rtc.diffFromUTC = "0"
uuid.action = "create"
EOF
echo "built $OUT; Administrator password: $SECRETS/dc_admin_password"

# --- start and wait for setup.ps1 to finish (stage A reboots into SSH, stage B reboots into the finished DC)
KEY=$SECRETS/acd_lab
SSH=(ssh -i "$KEY" -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR Administrator@10.10.10.10)
command -v vmrun >/dev/null || { echo "vmrun not found; start $OUT/$NAME.vmx by hand"; exit 0; }
# A rebuilt DC01 is a NEW agent with the same name and the manager refuses duplicates, so drop the old record first.
ssh "${SSH[@]:0:${#SSH[@]}-1}" acd@10.10.10.5 'C=$(sudo docker ps --format "{{.Names}}" | grep manager); id=$(sudo docker exec $C /var/ossec/bin/agent_control -l | sed -n "s/.*ID: \([0-9]*\), Name: DC01,.*/\1/p"); [ -n "$id" ] && sudo docker exec $C /var/ossec/bin/manage_agents -r $id' 2>/dev/null || true
vmrun -T ws start "$OUT/$NAME.vmx" nogui
echo "installing Windows (about 20-40 min); waiting for C:\\ACD\\done"
for _ in $(seq 360); do
  if "${SSH[@]}" 'if (Test-Path C:\ACD\done) { "DONE" }' 2>/dev/null | grep -q DONE; then
    echo "DC01 ready: ssh -i $KEY Administrator@10.10.10.10"; exit 0
  fi
  sleep 20
done
echo "not done after 2 h; look at C:\\ACD\\setup.log over SSH, or: vmrun captureScreen $OUT/$NAME.vmx /tmp/dc.png"; exit 1
