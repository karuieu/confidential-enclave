#!/usr/bin/env bash
# Builds out/enclave.efi and out/measurements.json from the commit at HEAD.
# Needs git and Docker with buildx, on Linux x86_64.
#
#   build/build.sh --ip <address> --gateway <address> --dns <address> --backend-key <hex> [--dev] [--dirty]
#
# --dns          DNS server for the names of connectors' servers
# --backend-key  Ed25519 public key the Karui backend signs requests with
# --dev    image for a VM without SEV-SNP: unsigned attestation
# --dirty  build with uncommitted changes
set -euo pipefail
cd "$(dirname "$0")/.."

ip="" gateway="" dns="" backend_key="" dev="" dirty=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --ip) ip="$2"; shift 2 ;;
    --gateway) gateway="$2"; shift 2 ;;
    --dns) dns="$2"; shift 2 ;;
    --backend-key) backend_key="$2"; shift 2 ;;
    --dev) dev=1; shift ;;
    --dirty) dirty=1; shift ;;
    *) echo "Unknown argument: $1" >&2; exit 1 ;;
  esac
done
if [[ -z "${ip}" || -z "${gateway}" || -z "${dns}" || -z "${backend_key}" ]]; then
  echo "Usage: build/build.sh --ip <address> --gateway <address> --dns <address> --backend-key <hex> [--dev] [--dirty]" >&2
  exit 1
fi
if [[ -z "${dirty}" && -n "$(git status --porcelain .)" ]]; then
  echo "Uncommitted changes: measurements would not match any commit." >&2
  echo "Commit first, or pass --dirty for a throwaway build." >&2
  exit 1
fi

# The command line is measured with the image. The program logs to the last
# console listed, the one the provider's panel shows. panic=10 restarts the VM
# if the program stops.
cmdline="console=ttyS0 console=tty0 panic=10 karui.ip=${ip} karui.gw=${gateway} karui.dns=${dns} karui.backend=${backend_key}${dev:+ karui.dev}"

# File times inside the image are measured, so they come from the commit.
SOURCE_DATE_EPOCH="$(git log -1 --format=%ct)"

docker buildx build --provenance=false --sbom=false -f build/Dockerfile \
  --build-arg "SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH}" \
  --build-arg "CMDLINE=${cmdline}" \
  --output type=local,dest=out .

cat out/measurements.json
