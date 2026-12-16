# shellcheck shell=bash
# Sourced by test_vm_qemu.sh and test_lab_qemu.sh. Boots a built VM in QEMU (inside Docker) from a
# qcow2 OVERLAY of its VMware disk (the VMware disk stays pristine), with the same seed ISO, MACs
# and device models (pvscsi, vmxnet3) as its .vmx.
# Caller sets LAB, ACD_ROOT, WORK and calls qemu_cleanup on exit.
TOOLS=acd-lab-tools:1
QEMU_NAMES=()

# qemu_start <vm> <ram_mb> <netdev>...   one -netdev spec per NIC, in vm.env order (without the id),
# e.g. "user,hostfwd=tcp:127.0.0.1:2222-:22" or "socket,mcast=230.0.0.1:15353"
qemu_start() {
  local name=$1 ram=$2; shift 2
  local vmdir=$ACD_ROOT/vms/$name
  [ -f "$vmdir/disk.vmdk" ] || { echo "build it first: bash lab/build_vm.sh $name"; return 1; }
  mkdir -p "$WORK/$name"
  docker run --rm --user "$(id -u):$(id -g)" --entrypoint qemu-img -v "$vmdir:/vm:ro" -v "$WORK/$name:/work" "$TOOLS" \
    create -q -f qcow2 -b /vm/disk.vmdk -F vmdk /work/overlay.qcow2 || return 1
  (
    # shellcheck source=/dev/null
    . "$LAB/vms/$name/vm.env"
    nets=(); i=0
    for n in "${NICS[@]}"; do
      read -r _ _ mac _ <<<"$n"
      nets+=(-netdev "$1,id=n$i" -device "vmxnet3,netdev=n$i,mac=$mac"); shift; i=$((i+1))
    done
    # --group-add: /dev/kvm is root:kvm; the container user needs that group
    docker run -d --rm --name "acd-qemu-$name" --network host --user "$(id -u):$(id -g)" \
      --group-add "$(stat -c %g /dev/kvm)" --device /dev/kvm \
      -v "$vmdir:/vm:ro" -v "$WORK/$name:/work" --entrypoint qemu-system-x86_64 "$TOOLS" \
      -machine pc,accel=kvm -cpu host -smp "$VCPU" -m "$ram" -display none -monitor none -serial file:/work/console.log \
      -drive file=/work/overlay.qcow2,if=none,id=d0 -device pvscsi,id=scsi0 -device scsi-hd,drive=d0,bus=scsi0.0 \
      -drive file=/vm/seed.iso,media=cdrom,if=ide,readonly=on "${nets[@]}" >/dev/null
  ) || return 1
  QEMU_NAMES+=("$name")
}

qemu_cleanup() {
  local n
  for n in "${QEMU_NAMES[@]}"; do
    cp "$WORK/$n/console.log" "/tmp/acd-qemu-$n-console.log" 2>/dev/null
    docker rm -f "acd-qemu-$n" >/dev/null 2>&1
  done
  rm -rf "$WORK"
}
