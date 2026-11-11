# Everything that ends up in the boot image is measured, so every input is
# pinned: base images by digest, Go modules by go.sum, Debian packages by the
# archive snapshot.
FROM golang:1.26.4-alpine@sha256:3ad57304ad93bbec8548a0437ad9e06a455660655d9af011d58b993f6f615648 AS program
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd cmd
COPY internal internal
# -trimpath, -buildvcs=false and an empty build ID keep the binary identical
# across machines and checkout paths.
RUN CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-s -w -buildid=" -o /enclave ./cmd/enclave

FROM debian:trixie-slim@sha256:a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2 AS debian
ARG DEBIAN_SNAPSHOT=20261101T000000Z
# Plain HTTP is enough: apt checks the archive's signatures, and the slim
# image has no CA certificates yet. A snapshot's signatures do expire.
RUN rm /etc/apt/sources.list.d/debian.sources \
 && echo "deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/${DEBIAN_SNAPSHOT} trixie main" > /etc/apt/sources.list \
 && echo "deb [check-valid-until=no] http://snapshot.debian.org/archive/debian-security/${DEBIAN_SNAPSHOT} trixie-security main" >> /etc/apt/sources.list \
 && apt-get update

FROM debian AS image
RUN apt-get install -y --no-install-recommends \
      linux-image-cloud-amd64 systemd-ukify systemd-boot-efi cpio kmod xz-utils
ARG SOURCE_DATE_EPOCH
ARG CMDLINE
COPY --from=program /enclave /initramfs/init
COPY build/assemble.sh /assemble.sh
RUN /assemble.sh

FROM debian AS measure
RUN apt-get install -y --no-install-recommends python3-pip curl ca-certificates
RUN pip install --break-system-packages sev-snp-measure==0.0.13
# The firmware VPSBG boots measured-boot guests with. It can be rebuilt from
# source: https://docs.vpsbg.eu/how-to-rebuild-the-ovmf-firmware-used-for-vpsbg-measured-boot
ARG OVMF_COMMIT=fdeebca29b367717d3003c624b51c105bc0a3441
ARG OVMF_SHA256=e4ac90be71f3b455922ebc7106c5630536bf67027de585e34319b0a42fcd716e
RUN curl -fsSL -o /ovmf.fd "https://raw.githubusercontent.com/vpsbg/ovmf-measured-boot/${OVMF_COMMIT}/OVMF_SEV_MEASUREDBOOT_4M.fd" \
 && echo "${OVMF_SHA256}  /ovmf.fd" | sha256sum -c
COPY --from=image /out/enclave.efi /out/enclave.efi
COPY build/measure.sh /measure.sh
ARG VCPUS=1
RUN /measure.sh > /out/measurements.json

FROM scratch
COPY --from=measure /out/ /
