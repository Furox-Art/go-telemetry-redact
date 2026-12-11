# syntax=docker/dockerfile:1
# go-telemetry-redact CLI (scrub and relay) for linux/amd64 and linux/arm64.
# Static, cross-compiled on the build host; no third-party Go modules (standard library only).
# Base images are pinned by multi-arch digest; update them with the toolchain.
ARG GO_IMAGE=golang:1.27.5-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f
ARG RUNTIME_IMAGE=gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab

FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS build
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY pkg ./pkg
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -buildvcs=false -ldflags="-s -w" -o /out/go-telemetry-redact ./cmd/go-telemetry-redact \
 && cp "$(go env GOROOT)/LICENSE" /out/THIRD_PARTY_LICENSE-go-standard-library.txt

FROM ${RUNTIME_IMAGE}
ARG VERSION=dev
LABEL org.opencontainers.image.title="go-telemetry-redact" \
      org.opencontainers.image.description="Redact secrets from log lines, JSON logs and span attributes, and run a small mutual-TLS TCP relay." \
      org.opencontainers.image.source="https://github.com/gchaitanyabharath9/go-telemetry-redact" \
      org.opencontainers.image.documentation="https://pkg.go.dev/github.com/gchaitanyabharath9/go-telemetry-redact" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.authors="Chaitanya Bharath Gopu" \
      org.opencontainers.image.version="${VERSION}"
COPY --from=build /out/go-telemetry-redact /usr/local/bin/go-telemetry-redact
COPY LICENSE README.md /usr/share/doc/go-telemetry-redact/
COPY --from=build /out/THIRD_PARTY_LICENSE-go-standard-library.txt /usr/share/doc/go-telemetry-redact/
USER nonroot
ENTRYPOINT ["/usr/local/bin/go-telemetry-redact"]
