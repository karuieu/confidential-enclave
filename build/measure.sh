#!/bin/sh
# Prints the launch measurements of /out/enclave.efi, one per processor
# generation VPSBG may place the VM on. Runs inside build/Dockerfile.
set -eu

# CPUID signatures of the vCPU models VPSBG launches, from their support.
readonly MILAN=0x00A00F11
readonly TURIN=0x00B00F00

measure() {
  sev-snp-measure --mode snp --vmm-type QEMU --vcpus "${VCPUS}" --vcpu-sig "$1" \
    --guest-features 0x1 --ovmf /ovmf.fd --kernel /out/enclave.efi
}

printf '{"measurements": ["%s", "%s"]}\n' "$(measure "${MILAN}")" "$(measure "${TURIN}")"
