# go-cloud-guard

A small Go library and CLI that redacts secrets from telemetry text (log lines and span attributes), plus a minimal mutual-TLS TCP relay.

Version 0.2.0. Standard library only, no third-party dependencies.

## What it does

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

- **Sensitive keys** are matched case-insensitively. A key is split on `_`, `-` and `.`; it is sensitive when a segment, or two or three adjacent segments joined, equals or ends with one of: `secret`, `token`, `password`, `passwd`, `apikey`, `authorization`, `credential`, `credentials`, `privatekey`. So `AWS_SECRET_ACCESS_KEY`, `clientSecret`, `x-api-key`, `csrf_token` match; `secretary`, `tokenizer`, `passwordless` do not.
- **Values** end at whitespace, a quote, `,`, `;`, `&`, `}` or `]`. Quoted values run to the matching unescaped quote (or the end of the line if unclosed).
- **Idempotent**: scrubbing twice gives the same result as once. Text matching no rule is returned unchanged.
- `ScrubAttributes(map[string]string)` returns a new map: values of sensitive keys become `[REDACTED]`, other values go through `ScrubSpan`. Keys are not changed.
- Rules, key words and placeholder are configurable via `otelscrub.New(otelscrub.Config{...})`; `DefaultConfig()` enables everything.

```go
clean := otelscrub.ScrubSpan(line)
attrs = otelscrub.ScrubAttributes(attrs)
```

### `pkg/mtlsrelay`

`mtlsrelay.Listen(Config)` opens a TLS listener (minimum TLS 1.2) that requires a client certificate verified against `Config.ClientCAs`, then copies bytes in both directions between the client and one upstream TCP address. Clients without a certificate, with a certificate from another CA, with an expired certificate, without the client-auth key usage, or offering TLS 1.1 are disconnected before any upstream connection is made. The tests build a CA, server and client certificates in memory with `crypto/x509` and check each of these cases plus a byte-for-byte round trip on TLS 1.2 and 1.3.

The relay is a library only; the CLI does not expose it.

### CLI

```
go build -o go-cloud-guard ./cmd/go-cloud-guard   # from a clone
./go-cloud-guard scrub < app.log > app.scrubbed.log
```

`scrub` processes stdin line by line and preserves line endings. Real run:

```
$ printf '%s\n' 'AWS_SECRET_ACCESS_KEY=abc region=eu-west-1' \
    'Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.e30.sig' \
    '{"user":"bob","password":"hunter2"}' \
    'GET /cb?access_token=abc123&state=xyz' \
    'key AKIAIOSFODNN7EXAMPLE used by jane@example.com' \
    'secretary=bob tokenizer=bpe' | go-cloud-guard scrub
AWS_SECRET_ACCESS_KEY=[REDACTED] region=eu-west-1
Authorization: Bearer [REDACTED]
{"user":"bob","password":"[REDACTED]"}
GET /cb?access_token=[REDACTED]&state=xyz
key [REDACTED] used by [REDACTED]
secretary=bob tokenizer=bpe
```

## Testing

```
gofmt -l .
go vet ./...
go test ./...
go test -fuzz=FuzzScrubSpan -fuzztime=10s ./pkg/otelscrub
```

`FuzzScrubSpan` checks idempotence and that known secrets placed in arbitrary surrounding text never survive. Saved gate and fuzz output is in `upgrade-evidence/`.

## Limitations

- Pattern-based: secrets that are not behind a recognised key, bearer scheme, AWS key-id shape or e-mail shape (for example a bare password in free text, private-key PEM blocks, cloud keys other than AWS access key ids, phone numbers) are not detected.
- Key matching is word-based, so a key such as `token_count=5` is redacted (false positive) and an unusual key such as `pwd` is not (false negative) unless configured.
- A value containing a terminator (space, comma, `}` and so on) without quotes is only redacted up to that character.
- `KEY: VALUE` matching can redact the next word in prose such as `password: see docs`.
- Multi-line values are not followed across lines.
- The relay does no certificate revocation checking (CRL/OCSP), no authorisation beyond chain verification, no limits on connection count, and no idle timeout after the handshake. It has no CLI or config file.
- No benchmarks have been run.

License: Apache-2.0 (see `LICENSE`). © Chaitanya Bharath Gopu.
