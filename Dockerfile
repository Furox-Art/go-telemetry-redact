# syntax=docker/dockerfile:1
# Static build of the go-telemetry-redact CLI (scrub and relay). Base images pinned by digest.
FROM golang:1.24-bookworm@sha256:1a6d4452c65dea36aac2e2d606b01b4a029ec90cc1ae53890540ce6173ea77ac AS build
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/go-telemetry-redact ./cmd/go-telemetry-redact

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/go-telemetry-redact /usr/local/bin/go-telemetry-redact
USER nonroot
ENTRYPOINT ["/usr/local/bin/go-telemetry-redact"]
