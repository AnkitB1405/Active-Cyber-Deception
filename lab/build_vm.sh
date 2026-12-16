#!/usr/bin/env bash
# Build a lab VM from its definition in lab/vms/<name>/ (see DOCUMENTATION.md, section 9).
#   bash lab/build_vm.sh acd-honeypot [--force]
# Output: $ACD_ROOT/vms/<name>/{disk.vmdk,seed.iso,<name>.vmx}; the VM folder is rebuildable, never repaired.
# shellcheck disable=SC2034  # template vars are read via ${!v} in render(); vm.env variables likewise
set -euo pipefail
shopt -u patsub_replacement 2>/dev/null || true   # bash 5.2: a literal '&' in a replacement must stay literal

LAB=$(cd "$(dirname "$0")" && pwd)
REPO=$(dirname "$LAB")
NAME=${1:?usage: build_vm.sh <name> [--force]}
FORCE=${2:-}
DEF=$LAB/vms/$NAME
SECRETS=$LAB/.secrets
[ -f "$LAB/local.env" ] && . "$LAB/local.env"   # machine-specific paths, gitignored (lab/install.sh writes it)
ACD_ROOT=${ACD_ROOT:-$HOME/acd-lab}
IMG_DIR=$ACD_ROOT/images
OUT=$ACD_ROOT/vms/$NAME
IMG=ubuntu-24.04-server-cloudimg-amd64.img
IMG_URL=https://cloud-images.ubuntu.com/releases/noble/release
TOOLS=acd-lab-tools:1

[ -f "$DEF/vm.env" ] || { echo "no definition at $DEF"; exit 1; }
# vm.env: VCPU RAM_MB DISK_GB HOSTNAME NICS=("name vmnetN MAC ip/dhcp"...) SSH_HOST SSH_PORT [PRELOAD_IMAGES] [payload()]
# plus whatever its templates reference
export REPO LAB
# shellcheck source=/dev/null
. "$DEF/vm.env"

if [ -e "$OUT" ]; then
  [ "$FORCE" = --force ] || { echo "$OUT exists; use --force to rebuild it"; exit 1; }
  if command -v vmrun >/dev/null; then vmrun -T ws stop "$OUT/$NAME.vmx" hard 2>/dev/null || true; fi
  rm -rf "$OUT"
fi

tools() { docker run --rm --user "$(id -u):$(id -g)" --entrypoint "$1" -v "$2:/w" -w /w "$TOOLS" "${@:3}"; }
docker image inspect "$TOOLS" >/dev/null 2>&1 || docker build -q -t "$TOOLS" -f "$LAB/tools.Dockerfile" "$LAB"

# --- secrets, generated once (gitignored) ---
mkdir -p "$SECRETS"; chmod 700 "$SECRETS"
for k in acd_lab acd_pull; do
  [ -f "$SECRETS/$k" ] || ssh-keygen -q -t ed25519 -N '' -C "$k" -f "$SECRETS/$k"
done
if [ ! -f "$SECRETS/console_password" ]; then
  openssl rand -base64 18 | tr -d '/+=\n' > "$SECRETS/console_password"
  openssl passwd -6 -stdin < "$SECRETS/console_password" > "$SECRETS/console_password.hash"
  chmod 600 "$SECRETS"/console_password*
fi

# --- (a) cloud image: cached, sha256-verified against Ubuntu's SHA256SUMS ---
mkdir -p "$IMG_DIR"
if [ ! -f "$IMG_DIR/$IMG" ]; then
  [ -f "$IMG_DIR/SHA256SUMS.noble" ] || curl -fsS -o "$IMG_DIR/SHA256SUMS.noble" "$IMG_URL/SHA256SUMS"
  curl -fL -C - -o "$IMG_DIR/$IMG.part" "$IMG_URL/$IMG"
  want=$(awk -v f="*$IMG" '$2==f{print $1}' "$IMG_DIR/SHA256SUMS.noble")
  echo "$want  $IMG_DIR/$IMG.part" | sha256sum -c - || { echo "checksum mismatch, deleting"; rm -f "$IMG_DIR/$IMG.part"; exit 1; }
  mv "$IMG_DIR/$IMG.part" "$IMG_DIR/$IMG"
else
  echo "$(awk -v f="*$IMG" '$2==f{print $1}' "$IMG_DIR/SHA256SUMS.noble")  $IMG_DIR/$IMG" | sha256sum -c -
fi

# --- (b) vmdk: resize a qcow2 copy first (qemu cannot resize vmdk), then convert.
# monolithicSparse = one growable file, native to Workstation; lsilogic is the descriptor's adapter type.
mkdir -p "$OUT"
cp "$IMG_DIR/$IMG" "$OUT/.work.qcow2"
tools qemu-img "$OUT" resize -q .work.qcow2 "${DISK_GB}G"
tools qemu-img "$OUT" convert -O vmdk -o subformat=monolithicSparse,adapter_type=lsilogic .work.qcow2 disk.vmdk
rm -f "$OUT/.work.qcow2"

# --- (c) seed ISO from rendered templates ---
LAB_PUB=$(cat "$SECRETS/acd_lab.pub"); PULL_PUB=$(cat "$SECRETS/acd_pull.pub")
PWHASH=$(cat "$SECRETS/console_password.hash")
# The honeypot's SSH host key is generated here and injected into the honeypot (as its host key)
# and into Wazuh (pinned in known_hosts), so the log pull never trusts-on-first-use.
if [ ! -f "$SECRETS/honeypot_hostkey" ]; then ssh-keygen -q -t ed25519 -N '' -C srv-db01 -f "$SECRETS/honeypot_hostkey"; fi
HOSTKEY_PRIV_YAML=$(sed 's/^/    /' "$SECRETS/honeypot_hostkey")   # pre-indented: placed at column 0 in the template
HOSTKEY_PUB=$(cut -d' ' -f1,2 "$SECRETS/honeypot_hostkey.pub")
KNOWN_HOSTS_LINE="[${HONEYPOT_IP:-}]:${HONEYPOT_PORT:-} $HOSTKEY_PUB"
PULL_KEY_YAML=$(sed 's/^/      /' "$SECRETS/acd_pull")
PAYLOAD_B64=; if declare -F payload >/dev/null; then PAYLOAD_B64=$(payload | base64 -w0); fi
render() { # file; fills every @@VAR@@ from the shell variable of the same name (unset = error)
  local s v; s=$(<"$1")
  for v in $(grep -o '@@[A-Z0-9_]*@@' "$1" | sort -u | tr -d @); do
    s=${s//@@$v@@/${!v:?$1 uses @@$v@@ but $v is not set}}
  done
  printf '%s\n' "$s"
}
NFT_B64=; if [ -f "$DEF/nftables.conf" ]; then NFT_B64=$(render "$DEF/nftables.conf" | base64 -w0); fi
SEED=$(mktemp -d); trap 'rm -rf "$SEED"' EXIT
render "$DEF/user-data.tpl" > "$SEED/user-data"
printf 'instance-id: %s-1\nlocal-hostname: %s\n' "$NAME" "$HOSTNAME" > "$SEED/meta-data"
{ # network-config v2. MACs must be lowercase (cloud-init compares case-sensitively). Static NICs get no
  # gateway (the default route stays on nat0) and are `optional` so boot does not wait for carrier.
  echo "version: 2"; echo "ethernets:"
  for n in "${NICS[@]}"; do
    read -r nic _ mac ip <<<"$n"
    printf '  %s:\n    match: {macaddress: "%s"}\n    set-name: %s\n' "$nic" "${mac,,}" "$nic"
    if [ "$ip" = dhcp ]; then echo "    dhcp4: true"; else printf '    dhcp4: false\n    addresses: ["%s"]\n    optional: true\n' "$ip"; fi
  done
} > "$SEED/network-config"
if [ -n "${PRELOAD_IMAGES:-}" ]; then
  for img in $PRELOAD_IMAGES; do docker image inspect "$img" >/dev/null 2>&1 || docker pull -q "$img" >/dev/null; done
  # shellcheck disable=SC2086  # PRELOAD_IMAGES is a space-separated list
  docker save -o "$SEED/images.tar" $PRELOAD_IMAGES
fi
tools xorriso "$SEED" -as mkisofs -quiet -volid cidata -joliet -rock -o /w/seed.iso /w
mv "$SEED/seed.iso" "$OUT/seed.iso"

# --- (d) vmx. BIOS (not EFI): the cloud image is hybrid-bootable, SeaBIOS and VMware both boot it.
# virtualHW 21 = Workstation 17.x level, accepted by 26H1 (which understands up to 23).
# pvscsi + vmxnet3 are the same device models QEMU offers, so the QEMU test exercises the same guest drivers.
nic() { # index net mac
  echo "ethernet$1.present = \"TRUE\""
  echo "ethernet$1.virtualDev = \"vmxnet3\""
  echo "ethernet$1.addressType = \"static\""
  echo "ethernet$1.address = \"$3\""
  if [ "$2" = vmnet8 ]; then echo "ethernet$1.connectionType = \"nat\""
  else echo "ethernet$1.connectionType = \"custom\""; echo "ethernet$1.vnet = \"$2\""; fi
}
{
  cat <<EOF
.encoding = "UTF-8"
config.version = "8"
virtualHW.version = "21"
displayName = "$NAME"
guestOS = "ubuntu-64"
firmware = "bios"
numvcpus = "$VCPU"
memsize = "$RAM_MB"
# PCIe bridges: VMware needs them to place pvscsi/vmxnet3 (QEMU does not); every Workstation-made VM has this block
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
scsi0.virtualDev = "pvscsi"
scsi0:0.present = "TRUE"
scsi0:0.fileName = "disk.vmdk"
ide1:0.present = "TRUE"
ide1:0.deviceType = "cdrom-image"
ide1:0.fileName = "seed.iso"
ide1:0.startConnected = "TRUE"
serial0.present = "TRUE"
serial0.fileType = "file"
serial0.fileName = "console.log"
tools.syncTime = "FALSE"
uuid.action = "create"
EOF
  i=0
  for n in "${NICS[@]}"; do read -r _ net mac _ <<<"$n"; nic "$i" "$net" "$mac"; i=$((i+1)); done
} > "$OUT/$NAME.vmx"
echo "built $OUT ($(du -sh "$OUT" | cut -f1))"
echo "console password (acd): $SECRETS/console_password"

# --- (f) start ---
KEY=$SECRETS/acd_lab
if command -v vmrun >/dev/null; then
  vmrun -T ws start "$OUT/$NAME.vmx" nogui
  echo "waiting for SSH on $SSH_HOST:$SSH_PORT (first boot installs packages, ~5-10 min)"
  for _ in $(seq 180); do
    ssh -i "$KEY" -p "$SSH_PORT" -o BatchMode=yes -o ConnectTimeout=3 -o StrictHostKeyChecking=no \
      -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR "acd@$SSH_HOST" true 2>/dev/null && { echo "up: ssh -i $KEY -p $SSH_PORT acd@$SSH_HOST"; exit 0; }
    sleep 5
  done
  echo "SSH not up after 15 min; see $OUT/console.log"; exit 1
else
  echo "vmrun not found. Once VMware is installed: vmrun -T ws start '$OUT/$NAME.vmx' nogui"
  echo "then: ssh -i $KEY -p $SSH_PORT acd@$SSH_HOST"
fi
