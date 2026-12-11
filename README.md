# go-telemetry-redact

Redact secrets from log lines, JSON logs and span attributes, and run a small mutual-TLS TCP relay. A Go library and CLI.

[![ci](https://github.com/gchaitanyabharath9/go-telemetry-redact/actions/workflows/ci.yml/badge.svg)](https://github.com/gchaitanyabharath9/go-telemetry-redact/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/gchaitanyabharath9/go-telemetry-redact.svg)](https://pkg.go.dev/github.com/gchaitanyabharath9/go-telemetry-redact)
[![license](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/gchaitanyabharath9/go-telemetry-redact/badge)](https://securityscorecards.dev/viewer/?uri=github.com/gchaitanyabharath9/go-telemetry-redact)

Version 0.2.0 (changes since then are listed under Unreleased in `CHANGELOG.md`). Standard library only, no third-party dependencies. Go 1.22 or later.

## Install

Run the container image (`linux/amd64` and `linux/arm64`; static binary on distroless, non-root; published from version tags after [`docker/e2e.sh`](docker/e2e.sh) passes on both architectures and a Trivy scan; SBOM and provenance attached):

```
printf '%s\n' 'token=abc123 user=bob' | docker run --rm -i ghcr.io/gchaitanyabharath9/go-telemetry-redact scrub
```

The same image is on Docker Hub as [`gopuchaitanyabharath/go-telemetry-redact`](https://hub.docker.com/r/gopuchaitanyabharath/go-telemetry-redact).

Or install with Go:

```
go install github.com/gchaitanyabharath9/go-telemetry-redact/cmd/go-telemetry-redact@latest
```

or build from a clone:

```
git clone https://github.com/gchaitanyabharath9/go-telemetry-redact
cd go-telemetry-redact
go build -o go-telemetry-redact ./cmd/go-telemetry-redact
```

Library: `go get github.com/gchaitanyabharath9/go-telemetry-redact@latest`.

## Quick start

Real runs of the built binary:

```
$ printf '%s\n' 'AWS_SECRET_ACCESS_KEY=abc region=eu-west-1' \
    'Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.e30.sig' \
    'GET /cb?access_token=abc123&state=xyz' \
    'key AKIAIOSFODNN7EXAMPLE used by jane@example.com' \
    'secretary=bob tokenizer=bpe' | go-telemetry-redact scrub
AWS_SECRET_ACCESS_KEY=[REDACTED] region=eu-west-1
Authorization: Bearer [REDACTED]
GET /cb?access_token=[REDACTED]&state=xyz
key [REDACTED] used by [REDACTED]
secretary=bob tokenizer=bpe
```

JSON lines, keeping structure, with `token_count` allowed:

```
$ printf '%s\n' '{"user":"bob","password":"hunter2","token_count":12,"attrs":{"db.password":"pw","note":"by jane@example.com"}}' \
    '{"level":"info","msg":"ok"}' | go-telemetry-redact scrub --json --allow-key token_count
{"user":"bob","password":"[REDACTED]","token_count":12,"attrs":{"db.password":"[REDACTED]","note":"by [REDACTED]"}}
{"level":"info","msg":"ok"}
```

Library:

```go
clean := otelscrub.ScrubSpan(line)
attrs = otelscrub.ScrubAttributes(attrs)
doc, err := otelscrub.ScrubJSON(jsonLine) // err for invalid JSON

s, _ := otelscrub.New(otelscrub.DefaultConfig())
logger := slog.New(otelscrub.NewHandler(slog.NewJSONHandler(os.Stderr, nil), s))
logger.Info("login", "api_key", key, "err", err) // values scrubbed before writing
```

Runnable examples are in `pkg/*/example_test.go`.

## Features

### `pkg/otelscrub`

Replaces sensitive values with `[REDACTED]`:

| Rule | Example input | Output |
|---|---|---|
| Sensitive key, `KEY=VALUE` | `AWS_SECRET_ACCESS_KEY=abc` | `AWS_SECRET_ACCESS_KEY=[REDACTED]` |
| Sensitive key, `KEY: VALUE` | `password: hunter2` | `password: [REDACTED]` |
| Sensitive key, JSON | `{"password":"hunter2"}` | `{"password":"[REDACTED]"}` |
| Auth scheme kept | `Authorization: Basic dXNlcjpwYXNz` | `Authorization: Basic [REDACTED]` |
| Bearer token (8+ chars) | `bearer eyJhbGciOi...` | `bearer [REDACTED]` |
| AWS access key id | `AKIAIOSFODNN7EXAMPLE` | `[REDACTED]` |
| E-mail address | `jane@example.com` | `[REDACTED]` |
| PEM private-key body (also with escaped `\n`, and a truncated block to the end) | `-----BEGIN PRIVATE KEY-----\nMIIE...\n-----END PRIVATE KEY-----` | `-----BEGIN PRIVATE KEY-----\n[REDACTED]\n-----END PRIVATE KEY-----` |

- **Sensitive keys** are matched case-insensitively. A key is split on `_`, `-` and `.`; it is sensitive when a segment, or two or three adjacent segments joined, equals or ends with one of: `secret`, `token`, `password`, `passwd`, `pwd`, `apikey`, `authorization`, `credential`, `credentials`, `privatekey`. So `AWS_SECRET_ACCESS_KEY`, `clientSecret`, `x-api-key`, `csrf_token` match; `secretary`, `tokenizer`, `passwordless` do not.
- **Allow-list**: `Config.AllowKeys` (CLI `--allow-key`) names whole keys, matched exactly and case-insensitively, that are never treated as sensitive, e.g. `token_count`. Their values still go through the bearer, AWS key id and e-mail rules.
- **Values** end at whitespace, a quote, `,`, `;`, `&`, `}` or `]`. Quoted values run to the matching unescaped quote, or to the end of the line (the line ending itself is kept) if unclosed.
- **JSON mode** (`ScrubJSON`, CLI `scrub --json`): parses one JSON document and keeps objects, keys, key order, arrays, whitespace and unchanged values byte for byte. Under a sensitive key, every non-empty string and every number at any depth becomes the placeholder string; booleans, null and empty strings stay. Other strings go through the text rules. Keys are never changed. Output is valid JSON whenever the input is; invalid input returns `ErrInvalidJSON` (the CLI then scrubs that line as text and reports a count on stderr).
- **Idempotent**: scrubbing twice gives the same result as once. Text matching no rule is returned unchanged.
- `ScrubAttributes(map[string]string)` returns a new map: values of sensitive keys become `[REDACTED]`, other values go through `ScrubSpan`.
- **`log/slog` handler** (`NewHandler`): wraps another handler. The message and string values go through the text rules; errors, Stringers, structs and maps are rendered to text and scrubbed, so they reach the wrapped handler as strings; numbers under a sensitive key become the placeholder string; other numbers, booleans, times and durations pass through. Groups, including `WithAttrs` groups, are scrubbed recursively. Keys and group names are not changed.
- Rules, key words, allow-list and placeholder are configurable via `otelscrub.New(otelscrub.Config{...})`; `DefaultConfig()` enables every rule with an empty allow-list.

### `pkg/mtlsrelay`

`mtlsrelay.Listen(Config)` opens a TLS listener (minimum TLS 1.2) that requires a client certificate verified against `Config.ClientCAs`, then copies bytes in both directions between the client and one upstream TCP address. Clients without a certificate, with a certificate from another CA, an expired certificate, a certificate without client-auth usage, or offering TLS 1.1 are disconnected before any upstream connection is made.

- `MaxConns`: connections over the cap are closed right after accept (connections still in the handshake count).
- `HandshakeTimeout` (default 10 s) and `DialTimeout` (default 10 s).
- `IdleTimeout`: closes a connection when neither direction has moved bytes for the timeout, or a write stalls for it. Traffic in one direction keeps the connection open.
- `Shutdown(ctx)`: stop accepting, wait for active connections; on `ctx` expiry close them and return `ctx.Err()`. `Close()` stops at once.
- `Logger func(Event)`: one event per state change (`rejected_limit`, `handshake_failed`, `upstream_dial_failed`, `connected`, `closed` with reason and byte counts). Events hold addresses, the client certificate's common name, counts and error text, never payload bytes or key material. `LogTo(*slog.Logger)` adapts it to `log/slog`.

The tests build a CA and certificates in memory and cover each rejection case, round trips on TLS 1.2 and 1.3, each limit and timeout, both shutdown paths and random garbage input, all under `-race`.

### CLI

```
go-telemetry-redact scrub [--json] [--allow-key KEY]...  < in > out
go-telemetry-redact relay --listen ADDR --upstream ADDR --ca CLIENT_CA.pem \
    --cert RELAY.pem --key RELAY_KEY.pem \
    [--max-conns N] [--handshake-timeout 10s] [--idle-timeout 0] [--shutdown-timeout 10s]
go-telemetry-redact version
```

`scrub` processes stdin line by line and keeps line endings. `relay` runs until SIGINT or SIGTERM, then shuts down gracefully within `--shutdown-timeout`; it writes one JSON log record per connection event to stderr. Flag errors exit 2; unreadable certificate or key files exit 1. The relay command is exercised end to end (with generated certificates and an echo upstream) by `TestRelayCommandRoundTripAndShutdown`.

## Performance

Median of 5 runs of `go test -run '^$' -bench Scrub -benchmem -count 5 ./pkg/otelscrub`, on one machine (Intel Core Ultra 7 155H, Windows 11 10.0.26300, go1.27.1 windows/amd64, 2026-12-11, idle machine). Figures from other hardware will differ.

| Benchmark | ns/op | B/op | allocs/op |
| --- | --- | --- | --- |
| `BenchmarkScrub1KB` | 238,895 | 6,982 | 9 |
| `BenchmarkScrub64KB` | 17,233,586 | 394,096 | 11 |

Raw output: [upgrade-evidence/bench-otelscrub-2026-12-11.txt](upgrade-evidence/bench-otelscrub-2026-12-11.txt).

## Limitations

- Pattern-based: secrets that are not behind a recognised key, bearer scheme, AWS key-id shape or e-mail shape (for example a bare password in free text, cloud keys other than AWS access key ids, phone numbers) are not detected.
- Key matching is word-based: `token_count=5` is redacted unless allow-listed, and an unusual key such as `pin` is not redacted unless configured.
- An unquoted value containing a terminator (space, comma, `}` and so on) is only redacted up to that character.
- `KEY: VALUE` matching can redact the next word in prose such as `password: see docs`.
- Multi-line values are not followed across lines. JSON mode handles one document per line, not pretty-printed JSON spread over lines.
- In JSON mode, a redacted number becomes a string, so a strict schema for that field may no longer match.
- The relay does no certificate revocation checking (CRL/OCSP), no authorisation beyond chain verification, no rate limiting and no config file. Certificates are read once at start.

## Testing

```
gofmt -l .
go vet ./...
go test -race ./...
go test -run '^$' -fuzz '^FuzzScrubJSON$' -fuzztime 30s ./pkg/otelscrub
```

Fuzz targets: `FuzzScrubSpan` (idempotence; known secrets never survive), `FuzzScrubJSON` (valid in gives valid out with the same structure; idempotent), `FuzzScrubJSONLines` (CLI line endings and JSON validity). Seeded hostile-input tests feed 10,000 mutated inputs to the scrubber and the CLI, and 300 garbage connections to the relay. Saved gate and fuzz output is in `upgrade-evidence/`.

## Contributing

See `CONTRIBUTING.md`. Security issues: see `SECURITY.md`.

## Licence

Apache-2.0 (see `LICENSE`). © Chaitanya Bharath Gopu.
