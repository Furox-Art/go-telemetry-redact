#!/usr/bin/env bash
# End-to-end checks for the container image. Usage: docker/e2e.sh IMAGE [PLATFORM]
# Needs: docker, openssl, python3 (a Linux host; the relay test uses --network host).
set -euo pipefail
img=$1
plat=${2:-linux/amd64}
pass=0
ok() { pass=$((pass + 1)); echo "ok $pass - $1"; }
fail() { echo "FAIL - $1" >&2; exit 1; }
tmp=$(mktemp -d)
cleanup() { docker rm -f gtr-e2e-relay >/dev/null 2>&1 || true; [ -n "${echo_pid:-}" ] && kill "$echo_pid" 2>/dev/null || true; rm -rf "$tmp"; }
trap cleanup EXIT

scrub() { printf '%s\n' "$2" | docker run --rm -i --platform "$plat" "$img" scrub $1; }
expect() { # DESCRIPTION FLAGS INPUT WANT
  local got; got=$(scrub "$2" "$3")
  [ "$got" = "$4" ] || fail "$1: got [$got], want [$4]"
  ok "$1"
}

want_version=$(grep -o 'Version = "[^"]*"' cmd/go-telemetry-redact/main.go | cut -d'"' -f2)
got_version=$(docker run --rm --platform "$plat" "$img" version)
grep -qF "$want_version" <<<"$got_version" || fail "version: got [$got_version], want $want_version"
ok "version reports $want_version"

expect "KEY=VALUE secret redacted, rest kept" "" 'AWS_SECRET_ACCESS_KEY=abc region=eu-west-1' 'AWS_SECRET_ACCESS_KEY=[REDACTED] region=eu-west-1'
expect "KEY: VALUE password redacted" "" 'password: hunter2' 'password: [REDACTED]'
expect "auth scheme kept" "" 'Authorization: Basic dXNlcjpwYXNz' 'Authorization: Basic [REDACTED]'
expect "AWS access key id redacted" "" 'key AKIAIOSFODNN7EXAMPLE used' 'key [REDACTED] used'
expect "e-mail redacted" "" 'login by jane@example.com' 'login by [REDACTED]'
expect "lookalike keys untouched" "" 'secretary=bob tokenizer=bpe' 'secretary=bob tokenizer=bpe'
expect "JSON sensitive key redacted, structure kept" "--json" '{"password":"hunter2","user":"alice"}' '{"password":"[REDACTED]","user":"alice"}'
expect "JSON pwd key redacted (contributed in #16)" "--json" '{"pwd":"secret","user":"alice"}' '{"pwd":"[REDACTED]","user":"alice"}'
expect "JSON number under sensitive key redacted" "--json" '{"token_count":5}' '{"token_count":"[REDACTED]"}'
expect "--allow-key keeps an allowed key" "--json --allow-key token_count" '{"token_count":5}' '{"token_count":5}'
lines=$(printf 'a=1\r\nsecret=x\r\n' | docker run --rm -i --platform "$plat" "$img" scrub | od -c | grep -c '\\r' || true)
[ "$lines" -ge 1 ] || fail "CRLF line endings not kept"; ok "line endings kept"

set +e; docker run --rm --platform "$plat" "$img" scrub --no-such-flag </dev/null >/dev/null 2>&1; code=$?; set -e
[ "$code" -eq 2 ] || fail "bad flag exit $code, want 2"; ok "bad flag exits 2"

# mutual-TLS relay: a client with a CA-signed client certificate reaches the echo upstream;
# a client without one does not; SIGTERM shuts the relay down cleanly.
cd "$tmp"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ca.key -out ca.pem -days 1 \
  -subj /CN=e2e-ca -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign 2>/dev/null
mk() {
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$1.key" -out "$1.csr" -subj "/CN=$1" 2>/dev/null
  printf 'extendedKeyUsage=%s\nsubjectAltName=%s\nkeyUsage=critical,digitalSignature\n' "$2" "$3" > "$1.ext"
  openssl x509 -req -in "$1.csr" -CA ca.pem -CAkey ca.key -CAcreateserial -out "$1.pem" -days 1 -extfile "$1.ext" 2>/dev/null
}
mk server serverAuth IP:127.0.0.1
mk client clientAuth DNS:client
chmod 755 "$tmp"; chmod 644 "$tmp"/*
python3 -c '
import socket
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(("127.0.0.1",19000)); s.listen()
while True:
    c,_=s.accept(); d=c.recv(4096); c.sendall(b"echo:"+d); c.close()
' & echo_pid=$!
docker run -d --name gtr-e2e-relay --platform "$plat" --network host -v "$tmp:/certs:ro" "$img" relay \
  --listen 127.0.0.1:18443 --upstream 127.0.0.1:19000 --ca /certs/ca.pem --cert /certs/server.pem --key /certs/server.key >/dev/null
for _ in $(seq 60); do (exec 3<>/dev/tcp/127.0.0.1/18443) 2>/dev/null && break; sleep 0.5; done
out=$(printf 'hello\n' | timeout 15 openssl s_client -connect 127.0.0.1:18443 -cert client.pem -key client.key -CAfile ca.pem -quiet 2>/dev/null || true)
grep -q 'echo:hello' <<<"$out" || { docker logs gtr-e2e-relay >&2; fail "client with certificate did not reach upstream: [$out]"; }
ok "mTLS client with a CA-signed certificate reaches the upstream"
out=$(printf 'nocert\n' | timeout 15 openssl s_client -connect 127.0.0.1:18443 -CAfile ca.pem -quiet 2>/dev/null || true)
grep -q 'echo:nocert' <<<"$out" && fail "client without certificate reached upstream"
ok "client without a certificate is refused"
docker logs gtr-e2e-relay 2>&1 | grep -q 'handshake_failed' || fail "no handshake_failed event logged"
ok "relay logs handshake_failed for the refused client"
docker stop -t 15 gtr-e2e-relay >/dev/null
[ "$(docker inspect -f '{{.State.ExitCode}}' gtr-e2e-relay)" = 0 ] || { docker logs gtr-e2e-relay >&2; fail "relay did not exit 0 on SIGTERM"; }
ok "relay exits 0 on SIGTERM"
cd - >/dev/null

[ "$(docker image inspect -f '{{.Config.User}}' "$img")" = nonroot ] || fail "image user is not nonroot"; ok "runs as nonroot"
[ "$(docker image inspect -f '{{index .Config.Labels "org.opencontainers.image.licenses"}}' "$img")" = Apache-2.0 ] || fail "license label"; ok "license label Apache-2.0"
cid=$(docker create --platform "$plat" "$img"); docker cp "$cid:/usr/share/doc/go-telemetry-redact" "$tmp/doc" >/dev/null; docker rm "$cid" >/dev/null
grep -q "Apache License" "$tmp/doc/LICENSE" || fail "LICENSE missing"
grep -q "Go Authors" "$tmp/doc/THIRD_PARTY_LICENSE-go-standard-library.txt" || fail "Go license missing"
ok "LICENSE and Go standard library license present"
echo "size: $(docker image inspect -f '{{.Size}}' "$img") bytes"
echo "all $pass checks passed on $plat"
