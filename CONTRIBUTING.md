# Contributing

Issues and pull requests are welcome. Keep changes small and focused, and
add a test for every behaviour change. The project uses the Go standard
library only; please discuss before adding a dependency.

## Gates

Every pull request must pass these locally and in CI:

```
gofmt -l .            # must print nothing
go vet ./...
go test -race ./...   # -race needs cgo (gcc) on Windows
```

Fuzz targets (CI runs each for 30 s):

```
go test -run '^$' -fuzz '^FuzzScrubSpan$'      -fuzztime 30s ./pkg/otelscrub
go test -run '^$' -fuzz '^FuzzScrubJSON$'      -fuzztime 30s ./pkg/otelscrub
go test -run '^$' -fuzz '^FuzzScrubJSONLines$' -fuzztime 30s ./cmd/go-telemetry-redact
```

Test fixtures must not contain real secrets: use `example.com` addresses and
the AWS documentation key id `AKIAIOSFODNN7EXAMPLE`. Tests must not use the
network beyond `127.0.0.1`.

Security issues: see `SECURITY.md`.
