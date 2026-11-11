# confidential-enclave

The part of Karui that runs inside an AMD SEV-SNP confidential VM. It will act
for a user when their browser is closed (connectors first, scheduled tasks
later) without the Karui servers or the hosting provider seeing the plaintext.

Today it does one thing: it starts, creates a key that never leaves its memory,
and proves through SEV-SNP attestation which code holds that key.

## Layout

| Path | What it is |
|---|---|
| `cmd/enclave` | the program measured into the VM image |
| `cmd/verify` | checks a running enclave against the measurements of accepted builds |
| `internal/attest` | producing and verifying attestation evidence |
| `internal/boot` | mounts, drivers and network when the program is the VM's init process |
| `internal/server` | the enclave's HTTP surface |
| `build/` | the reproducible boot image build |

## Run it locally

Outside a confidential VM there is no attestation, so `-dev` serves unsigned
evidence. The verifier refuses it unless told otherwise.

```sh
go run ./cmd/enclave -dev
go run ./cmd/verify -url http://127.0.0.1:5000 -insecure-dev
```

## Build the boot image

```sh
build/build.sh --ip <address> --gateway <address>
```

It builds the commit at `HEAD` and writes `out/enclave.efi` and
`out/measurements.json`. It needs git and Docker with buildx on Linux x86_64,
and stops if the work tree has uncommitted changes (`--dirty` skips that check
for a throwaway build).

`enclave.efi` is a Unified Kernel Image: a Debian kernel, the drivers for the
network card and the attestation device, and the program as the only process.
Once its drivers are loaded the program forbids loading more, so no code from
outside the image can enter the kernel. The VM's address and gateway go into the kernel command line, so they are
measured too; the address is a /32 and the gateway may sit outside it.

Two builds of the same commit with the same arguments give the same file. The
inputs are pinned: base images by digest, Go modules by `go.sum`, Debian
packages by the archive snapshot, the firmware by hash, and file times by the
commit time.

`measurements.json` lists the launch measurements the verifier accepts, one
for each processor generation VPSBG may place a 1 vCPU VM on (Milan, Turin):

```json
{"measurements": ["<96 hex characters>", "<96 hex characters>"]}
```

The measurement covers VPSBG's firmware, the boot image and the vCPU count. A
firmware update or a different plan gives the same build a new value.

## Run it on VPSBG

In the server's settings turn on SEV-SNP, open "Advanced: Measured Boot",
upload `out/enclave.efi` and save. The server restarts with it; the disk is
not used. Then:

```sh
go run ./cmd/verify -url http://<address>:5000 -measurements out/measurements.json
```

## Try the image without SEV-SNP

`--dev` builds an image that serves unsigned evidence, for a local VM:

```sh
build/build.sh --ip 10.0.2.15 --gateway 10.0.2.2 --dev --dirty
qemu-system-x86_64 -enable-kvm -cpu host -m 2G -bios /usr/share/edk2/x64/OVMF.4m.fd \
  -kernel out/enclave.efi -display none -serial stdio \
  -netdev user,id=n,hostfwd=tcp:127.0.0.1:5001-:5000 -device virtio-net-pci,netdev=n
go run ./cmd/verify -url http://127.0.0.1:5001 -insecure-dev
```

## What the verifier checks

1. The report is signed by the chip's key, that key's certificate chain ends
   at the AMD root for the processor generation, and AMD has revoked none of it.
2. The report commits to the fresh nonce the verifier just sent and to the
   enclave's public key.
3. The guest policy forbids debugging and migration.
4. The processor firmware is not older than the minimum for its generation.
5. The launch measurement is one of the values in `measurements.json`.

Only then does it print the enclave's public key.

## Checks

```sh
go build ./... && go vet ./... && gofmt -l . && go test ./...
```

`gofmt -l` must print nothing.
