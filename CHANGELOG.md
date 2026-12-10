# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.2.0] - 2026-12-10

### Changed

- Renamed from `go-cloud-guard` to `go-telemetry-redact` (repository, package, module path and command directory). GitHub redirects the old repository URL.

### Added

- `mtlsrelay`: `Config.MaxConns`, `Config.IdleTimeout`, `Relay.Shutdown(ctx)`,
  `Relay.ActiveConns()`, and a `Config.Logger` hook receiving `Event`s
  (no payload or key material), with `LogTo` for `log/slog`.
- `otelscrub`: PEM private-key blocks (RSA, EC, PKCS#8, encrypted, OpenSSH) have
  their body redacted, keeping the BEGIN/END lines; also with escaped `\n` line
  breaks and for a block cut off before its END line. `Config.PEMPrivateKeys`,
  on by default. Contributed by @kr-subh (#7).
- `otelscrub`: `ScrubJSON` scrubs values inside one JSON document while
  keeping its structure; `Config.AllowKeys` silences false-positive keys
  such as `token_count`.
- CLI: `relay` command; `scrub --json` and `scrub --allow-key`.
- Example functions, fuzz targets for JSON, seeded hostile-input tests.
- CI on Linux, Windows and macOS with Go 1.22 and stable, `-race`, and
  30-second fuzz runs; Dependabot; contributing and issue templates.

### Changed

- `mtlsrelay`: a read or write error in one direction now closes both
  sides of the connection; `Close` can be called during `Shutdown` to
  force it.

### Fixed

- `otelscrub`: an unterminated quoted value no longer swallows the `\r` of
  a CRLF line ending, and a backslash before the line ending no longer
  carries the value onto the next line (found by `FuzzScrubJSONLines`).

## [0.2.0] - 2026-12-10

Rewrite of a placeholder repository into a working library and CLI.

### Added

- `otelscrub`: redaction of sensitive `KEY=VALUE`, `KEY: VALUE` and JSON
  `"key":"value"` pairs (word-based key matching), bearer tokens, AWS
  access key ids and e-mail addresses; idempotent; configurable rules,
  key words and placeholder; `ScrubAttributes` for attribute maps.
- `mtlsrelay`: a minimal mutual-TLS relay (TLS 1.2+, client certificates
  verified against a CA pool) forwarding to one upstream TCP address, with
  tests using an in-memory PKI.
- CLI `go-telemetry-redact scrub` (stdin to stdout, line endings kept) and
  `version`.
- Fuzz target `FuzzScrubSpan`, CI running gofmt, vet and tests.

### Fixed

- The value after `AWS_SECRET_ACCESS_KEY=` survived next to the placeholder
  (`AWS_SECRET_ACCESS_KEY=[REDACTED]abc`).
