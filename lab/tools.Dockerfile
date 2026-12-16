# Build-time tools for lab/*.sh: qemu-img (vmdk), xorriso (seed ISO), qemu-system (boot test).
# Built once, tagged acd-lab-tools:1. seabios comes in as a qemu dependency.
FROM alpine:3.23
RUN apk add --no-cache qemu-img qemu-system-x86_64 xorriso
