#!/bin/sh
# Packs the program and the kernel drivers it needs into one Unified Kernel
# Image. Runs inside build/Dockerfile.
set -eu

readonly ROOT=/initramfs
# sev-guest talks to the secure processor over AES-GCM and fails to start
# without it; modprobe does not know that, so the cipher is listed here.
readonly MODULES="virtio_pci virtio_net ghash-generic gcm sev-guest"
kernel="$(ls /lib/modules)"

mkdir -p "${ROOT}/lib/modules"
# modprobe prints each module after the ones it depends on, so the list is
# already in load order.
modprobe -S "${kernel}" --show-depends -a ${MODULES} | awk '$1 == "insmod" { print $2 }' | awk '!seen[$0]++' |
  while read -r path; do
    name="$(basename "${path}" .xz)"
    xz -dc "${path}" > "${ROOT}/lib/modules/${name}"
    echo "${name}" >> "${ROOT}/lib/modules/load-order"
  done

# File times and order are part of the archive, and so of the measurement.
find "${ROOT}" -exec touch -h -d "@${SOURCE_DATE_EPOCH}" {} +
(cd "${ROOT}" && find . | LC_ALL=C sort | cpio --quiet -o -H newc --reproducible) > /initramfs.cpio

mkdir -p /out
ukify build \
  --linux "/boot/vmlinuz-${kernel}" \
  --initrd /initramfs.cpio \
  --cmdline "${CMDLINE}" \
  --uname "${kernel}" \
  --output /out/enclave.efi
