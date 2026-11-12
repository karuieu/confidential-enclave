# confidential-enclave

The part of Karui that runs inside an AMD SEV-SNP confidential VM. It will act
for a user when their browser is closed (connectors first, scheduled tasks
later) without the Karui servers or the hosting provider seeing the plaintext.

Today it starts, creates a key that never leaves its memory, proves through
SEV-SNP attestation which code holds that key, and sends connector requests
that arrive encrypted to that key.

## Layout

| Path | What it is |
|---|---|
| `cmd/enclave` | the program measured into the VM image |
| `cmd/verify` | checks a running enclave against the measurements of accepted builds |
| `internal/attest` | producing and verifying attestation evidence |
| `internal/channel` | encryption of requests to the attested key and of the replies |
| `internal/backendauth` | the backend's signature on forwarded requests |
| `internal/keys` | the users' feature keys, held in memory |
| `internal/sessions` | answering each sealed request once |
| `internal/relay` | sending a connector's request to its server |
| `internal/apps` | signing users in to the apps Karui registered: the secrets and the token exchange |
| `internal/boot` | mounts, drivers and network when the program is the VM's init process |
| `internal/server` | the enclave's HTTP surface |
| `build/` | the reproducible boot image build |

## Run it locally

Outside a confidential VM there is no attestation, so `-dev` serves unsigned
evidence. The verifier refuses it unless told otherwise.

```sh
go run ./cmd/enclave -dev -backend-key <hex>
go run ./cmd/verify -url http://127.0.0.1:5000 -insecure-dev
```

## Build the boot image

```sh
build/build.sh --ip <address> --gateway <address> --dns <address> --backend-key <hex>
```

It builds the commit at `HEAD` and writes `out/enclave.efi` and
`out/measurements.json`. It needs git and Docker with buildx on Linux x86_64,
and stops if the work tree has uncommitted changes (`--dirty` skips that check
for a throwaway build).

`enclave.efi` is a Unified Kernel Image: a Debian kernel, the drivers for the
network card and the attestation device, and the program as the only process.
Once its drivers are loaded the program forbids loading more, so no code from
outside the image can enter the kernel. The VM's address, gateway and DNS server and the backend's public key go into
the kernel command line, so they are measured too; the address is a /32 and
the gateway may sit outside it.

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
build/build.sh --ip 10.0.2.15 --gateway 10.0.2.2 --dns 10.0.2.3 --backend-key <hex> --dev --dirty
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

6. The enclave answers a ping sealed to that public key, so the address
   checked is the one that holds the key.

Only then does it print the enclave's public key.

The app makes the same checks in the browser with its own code. Both
verifiers are held to `internal/attest/testdata/vectors.json`: evidence a
fake chip signed, good and broken in every way they guard against, with the
verdict each case must get. `go test ./internal/attest -run Vectors
-update-vectors` writes it anew; the app's test reads it from here.

The evidence carries the chip's certificate (VCEK), from the host or else
fetched from AMD in the background after the first attestation, so a verifier
that cannot reach AMD, like a browser, has it. AMD signs the certificate; the
enclave passes it on and cannot forge it.

## The sealed channel

`POST /channel` takes a request encrypted to the attested public key (HPKE,
RFC 9180: X25519, HKDF-SHA256, AES-256-GCM) and answers encrypted to the
sender, so neither the host nor anything on the way reads either.

| Call | What it does |
|---|---|
| `ping` | proves the enclave holds the attested key |
| `session` | opens the session the calls below have to name and returns its ID |
| `provision` | hands the enclave one of a user's feature keys (`tasks`, `connectors`) and returns the key's ID |
| `provisioned` | says whether the enclave still holds a key |
| `relay` | sends a connector's request to its server and returns the answer |
| `token` | trades a sign-in code or a refresh token for an app's tokens, with the app's client secret |
| `apps` | hands the enclave the client secrets of Karui's registered apps |

`ping` is open to anyone. The other calls are answered only when the Karui
backend signed the request for a signed-in account (Ed25519 over the account,
the time and the body, in `X-Karui-*` headers; `internal/backendauth`). The
backend's public key is `-backend-key`. `apps` is the one call the backend
makes for itself, signed without an account under another label, so no
account can pass for it. The backend says who is asking and
nothing more: it cannot read the request, and an account holds at most one
key per feature, so a stranger cannot fill the enclave's memory.

The backend and the link to it cannot read a sealed request, but either could
send it again, and a repeated connector call sends the email a second time. So
every call but `ping` and `session` names a session, and the enclave answers
each request of a session once. A session lasts an hour or 4096 requests and
an account holds eight; after `session expired` the caller opens a new one and
sends again. An ended session is never accepted again, whatever the host does
to the clock.

`relay` is for connector servers a browser cannot call itself. The browser
seals the whole request, token included, and the enclave sends it: only to
public addresses on port 443, with the headers an MCP client or an OAuth
sign-in needs, and without following redirects. It keeps and logs nothing.
The certificate roots are compiled into the program. The DNS server and the
host see which server is called; the certificate decides who is reached.

GitHub, Google, Asana, HubSpot and Slack sign users in only through an app
Karui registered, which has a client secret. `token` makes that exchange
inside the enclave, to a token address fixed in the program, so the user's
tokens are seen by their browser and nobody else. The secrets are not in the
image, which is public: the backend verifies the enclave's attestation and
seals them to it with `apps`, again after every restart. Until then `token`
answers that the app is not set up.

A user's feature keys are made in the browser, one per feature, the first time
the feature is used; the key that protects the account never reaches the
enclave. Keys live only in memory, so after a restart each browser provisions
them again.

## Checks

```sh
go build ./... && go vet ./... && gofmt -l . && go test ./...
```

`gofmt -l` must print nothing.
