package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestScrubJSONMode(t *testing.T) {
	in := `{"user":"bob","password":"hunter2","token_count":12}` + "\r\n" +
		"\n" +
		`not json password=x` + "\n" +
		`[{"msg":"mail jane@example.com"}]`
	var out, errb bytes.Buffer
	if code := run([]string{"scrub", "--json", "--allow-key", "token_count"}, strings.NewReader(in), &out, &errb); code != 0 {
		t.Fatalf("exit %d, stderr %q", code, errb.String())
	}
	want := `{"user":"bob","password":"[REDACTED]","token_count":12}` + "\r\n" +
		"\n" +
		`not json password=[REDACTED]` + "\n" +
		`[{"msg":"mail [REDACTED]"}]`
	if out.String() != want {
		t.Fatalf("got  %q\nwant %q", out.String(), want)
	}
	if !strings.Contains(errb.String(), "1 line(s) were not valid JSON") {
		t.Fatalf("stderr %q", errb.String())
	}
}

func TestScrubAllowKeyListAndTextMode(t *testing.T) {
	var out, errb bytes.Buffer
	in := "token_count=5 prompt_tokens=7 api_token=x\n"
	if code := run([]string{"scrub", "--allow-key=token_count,prompt_tokens"}, strings.NewReader(in), &out, &errb); code != 0 {
		t.Fatalf("exit %d, stderr %q", code, errb.String())
	}
	if want := "token_count=5 prompt_tokens=7 api_token=[REDACTED]\n"; out.String() != want {
		t.Fatalf("got %q want %q", out.String(), want)
	}
	if errb.Len() != 0 {
		t.Fatalf("unexpected stderr %q", errb.String())
	}
}

func TestScrubFlagErrors(t *testing.T) {
	for _, args := range [][]string{{"scrub", "--bogus"}, {"scrub", "--json", "x"}, {"version", "x"}} {
		var out, errb bytes.Buffer
		if code := run(args, strings.NewReader(""), &out, &errb); code != 2 {
			t.Errorf("args %q: exit %d, want 2", args, code)
		}
		if !strings.Contains(errb.String(), "usage:") {
			t.Errorf("args %q: no usage on stderr: %q", args, errb.String())
		}
	}
	var out bytes.Buffer
	if code := run([]string{"scrub", "-h"}, nil, &out, io.Discard); code != 0 || !strings.Contains(out.String(), "--allow-key") {
		t.Fatalf("scrub -h: exit %d out %q", code, out.String())
	}
}

// pki writes a CA, a relay server certificate and returns a client
// certificate, all generated in memory.
type pki struct {
	dir                       string
	caFile, certFile, keyFile string
	client                    tls.Certificate
	serverPool                *x509.CertPool
}

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func writePEM(t *testing.T, path, typ string, der []byte) {
	t.Helper()
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
}

func newPKI(t *testing.T) *pki {
	t.Helper()
	dir := t.TempDir()
	caKey := newKey(t)
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	issue := func(serial int64, cn string, usage x509.ExtKeyUsage) ([]byte, *ecdsa.PrivateKey) {
		k := newKey(t)
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
			IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &k.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		return der, k
	}
	p := &pki{dir: dir, caFile: filepath.Join(dir, "ca.pem"), certFile: filepath.Join(dir, "relay.pem"), keyFile: filepath.Join(dir, "relay-key.pem")}
	writePEM(t, p.caFile, "CERTIFICATE", caDER)
	srvDER, srvKey := issue(2, "relay", x509.ExtKeyUsageServerAuth)
	writePEM(t, p.certFile, "CERTIFICATE", srvDER)
	keyDER, err := x509.MarshalECPrivateKey(srvKey)
	if err != nil {
		t.Fatal(err)
	}
	writePEM(t, p.keyFile, "EC PRIVATE KEY", keyDER)
	cliDER, cliKey := issue(3, "cli-client", x509.ExtKeyUsageClientAuth)
	p.client = tls.Certificate{Certificate: [][]byte{cliDER}, PrivateKey: cliKey}
	p.serverPool = x509.NewCertPool()
	p.serverPool.AddCert(caCert)
	return p
}

// syncBuffer is a bytes.Buffer safe for the relay's concurrent log writes.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func TestRelayCommandRoundTripAndShutdown(t *testing.T) {
	p := newPKI(t)
	up, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	go func() {
		for {
			c, err := up.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()

	ready := make(chan string, 1)
	relayReady = func(addr string) { ready <- addr }
	defer func() { relayReady = func(string) {} }()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var stderr syncBuffer
	exit := make(chan int, 1)
	go func() {
		exit <- runContext(ctx, []string{"relay",
			"--listen", "127.0.0.1:0", "--upstream", up.Addr().String(),
			"--ca", p.caFile, "--cert", p.certFile, "--key", p.keyFile,
			"--max-conns", "4", "--idle-timeout", "5s", "--shutdown-timeout", "2s",
		}, nil, io.Discard, &stderr)
	}()
	var addr string
	select {
	case addr = <-ready:
	case code := <-exit:
		t.Fatalf("relay exited %d early: %s", code, stderr.String())
	case <-time.After(10 * time.Second):
		t.Fatal("relay did not start")
	}

	c, err := tls.Dial("tcp", addr, &tls.Config{RootCAs: p.serverPool, Certificates: []tls.Certificate{p.client}})
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	const payload = "cli-payload-marker"
	if _, err := c.Write([]byte(payload)); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(c, got); err != nil || string(got) != payload {
		t.Fatalf("echo %q err %v", got, err)
	}
	c.Close()

	cancel()
	select {
	case code := <-exit:
		if code != 0 {
			t.Fatalf("exit %d: %s", code, stderr.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("relay did not stop after cancel")
	}

	logs := stderr.String()
	if strings.Contains(logs, payload) || strings.Contains(logs, "PRIVATE KEY") {
		t.Fatalf("log leaks payload or key:\n%s", logs)
	}
	events := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(logs), "\n") {
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("log line is not JSON: %q", line)
		}
		if ev, ok := rec["event"].(string); ok {
			events[ev] = true
		}
	}
	for _, ev := range []string{"listening", "connected", "stopped"} {
		if !events[ev] {
			t.Errorf("no %q log event in:\n%s", ev, logs)
		}
	}
}

func TestRelayCommandErrors(t *testing.T) {
	p := newPKI(t)
	notPEM := filepath.Join(p.dir, "not.pem")
	if err := os.WriteFile(notPEM, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	base := []string{"relay", "--listen", "127.0.0.1:0", "--upstream", "127.0.0.1:1"}
	cases := []struct {
		args []string
		code int
		msg  string
	}{
		{[]string{"relay"}, 2, "relay needs --listen, --upstream, --ca, --cert, --key"},
		{append(append([]string{}, base...), "--ca", p.caFile, "--cert", p.certFile), 2, "relay needs --key"},
		{append(append([]string{}, base...), "--ca", p.caFile, "--cert", p.certFile, "--key", p.keyFile, "--max-conns", "-1"), 2, "must not be negative"},
		{append(append([]string{}, base...), "--ca", p.caFile, "--cert", p.certFile, "--key", notPEM), 1, "loading --cert/--key"},
		{append(append([]string{}, base...), "--ca", notPEM, "--cert", p.certFile, "--key", p.keyFile), 1, "holds no PEM certificate"},
		{append(append([]string{}, base...), "--ca", filepath.Join(p.dir, "missing.pem"), "--cert", p.certFile, "--key", p.keyFile), 1, "reading --ca"},
		{[]string{"relay", "--listen", "256.0.0.1:0", "--upstream", "x:1", "--ca", p.caFile, "--cert", p.certFile, "--key", p.keyFile}, 1, "go-telemetry-redact:"},
	}
	for _, tc := range cases {
		var errb bytes.Buffer
		code := runContext(context.Background(), tc.args, nil, io.Discard, &errb)
		if code != tc.code || !strings.Contains(errb.String(), tc.msg) {
			t.Errorf("args %q: exit %d stderr %q; want exit %d containing %q", tc.args, code, errb.String(), tc.code, tc.msg)
		}
		if strings.Contains(errb.String(), "BEGIN") {
			t.Errorf("args %q: stderr shows file contents", tc.args)
		}
	}
}
