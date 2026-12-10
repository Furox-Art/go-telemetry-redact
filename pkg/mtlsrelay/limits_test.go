package mtlsrelay

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

type recorder struct {
	mu     sync.Mutex
	events []Event
}

func (r *recorder) log(e Event) {
	r.mu.Lock()
	r.events = append(r.events, e)
	r.mu.Unlock()
}

func (r *recorder) snapshot() []Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]Event(nil), r.events...)
}

// waitFor polls the recorder until an event of kind k is seen.
func (r *recorder) waitFor(t *testing.T, k EventKind) Event {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		for _, e := range r.snapshot() {
			if e.Kind == k {
				return e
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("no %s event; got %+v", k, r.snapshot())
	return Event{}
}

// startCfg starts a relay in front of upstream (an echo server when empty)
// with cfg modified by mod.
func startCfg(t *testing.T, upstream string, mod func(*Config)) *fixture {
	t.Helper()
	serverCA := newCA(t, "test server ca")
	clientCA := newCA(t, "test client ca")
	f := &fixture{serverCA: serverCA, clientCA: clientCA}
	if upstream == "" {
		upstream, f.accepted = echoUpstream(t)
	}
	cfg := Config{
		ListenAddr:       "127.0.0.1:0",
		Upstream:         upstream,
		Certificate:      serverCA.issue(t, "relay", x509.ExtKeyUsageServerAuth, time.Now().Add(time.Hour)),
		ClientCAs:        clientCA.pool,
		HandshakeTimeout: 5 * time.Second,
	}
	mod(&cfg)
	r, err := Listen(cfg)
	if err != nil {
		t.Fatal(err)
	}
	f.relay = r
	served := make(chan error, 1)
	go func() { served <- r.Serve() }()
	t.Cleanup(func() {
		if err := r.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
		if err := <-served; err != nil {
			t.Errorf("Serve: %v", err)
		}
	})
	return f
}

func (f *fixture) client(t *testing.T) *tls.Conn {
	t.Helper()
	cert := f.clientCA.issue(t, "client", x509.ExtKeyUsageClientAuth, time.Now().Add(time.Hour))
	c, err := f.dial(t, []tls.Certificate{cert}, 0)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func echoOnce(t *testing.T, c net.Conn, msg string) {
	t.Helper()
	if _, err := c.Write([]byte(msg)); err != nil {
		t.Fatalf("write %q: %v", msg, err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(c, buf); err != nil {
		t.Fatalf("read echo of %q: %v", msg, err)
	}
	if string(buf) != msg {
		t.Fatalf("echo %q, want %q", buf, msg)
	}
}

// expectClosedByServer reads from c and requires an error that is not a
// client-side timeout, within the deadline set by dial.
func expectClosedByServer(t *testing.T, c net.Conn) {
	t.Helper()
	n, err := c.Read(make([]byte, 1))
	if err == nil || n > 0 {
		t.Fatalf("expected closed connection, got n=%d err=%v", n, err)
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		t.Fatal("connection was not closed by the relay, read timed out")
	}
}

func waitActive(t *testing.T, r *Relay, want int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for r.ActiveConns() != want {
		if time.Now().After(deadline) {
			t.Fatalf("ActiveConns = %d, want %d", r.ActiveConns(), want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestMaxConnsRejectsOverLimit(t *testing.T) {
	rec := &recorder{}
	f := startCfg(t, "", func(c *Config) { c.MaxConns = 1; c.Logger = rec.log })
	a := f.client(t)
	echoOnce(t, a, "a")
	waitActive(t, f.relay, 1)

	cert := f.clientCA.issue(t, "client", x509.ExtKeyUsageClientAuth, time.Now().Add(time.Hour))
	if b, err := f.dial(t, []tls.Certificate{cert}, 0); err == nil {
		_, _ = b.Write([]byte("b"))
		expectClosedByServer(t, b)
		b.Close()
	}
	rec.waitFor(t, EventRejectedLimit)
	if got := f.accepted.Load(); got != 1 {
		t.Fatalf("upstream connections = %d, want 1", got)
	}

	// Freeing the slot lets the next client in.
	a.Close()
	waitActive(t, f.relay, 0)
	c := f.client(t)
	defer c.Close()
	echoOnce(t, c, "c")
	if got := f.accepted.Load(); got != 2 {
		t.Fatalf("upstream connections = %d, want 2", got)
	}
}

func TestHandshakeTimeoutClosesSilentClient(t *testing.T) {
	rec := &recorder{}
	f := startCfg(t, "", func(c *Config) { c.HandshakeTimeout = 200 * time.Millisecond; c.Logger = rec.log })
	raw, err := net.DialTimeout("tcp", f.relay.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
	start := time.Now()
	expectClosedByServer(t, raw)
	if el := time.Since(start); el > 3*time.Second {
		t.Fatalf("closed after %v, want about 200ms", el)
	}
	e := rec.waitFor(t, EventHandshakeFailed)
	if e.Err == "" || e.Remote == "" {
		t.Fatalf("handshake_failed event missing fields: %+v", e)
	}
	if got := f.accepted.Load(); got != 0 {
		t.Fatalf("upstream connections = %d, want 0", got)
	}
}

func TestIdleTimeoutClosesQuietConnection(t *testing.T) {
	rec := &recorder{}
	f := startCfg(t, "", func(c *Config) { c.IdleTimeout = 200 * time.Millisecond; c.Logger = rec.log })
	c := f.client(t)
	defer c.Close()
	echoOnce(t, c, "hello")
	start := time.Now()
	expectClosedByServer(t, c)
	if el := time.Since(start); el > 3*time.Second {
		t.Fatalf("closed after %v, want about 200ms", el)
	}
	e := rec.waitFor(t, EventClosed)
	if e.Reason != ReasonIdle {
		t.Fatalf("close reason %q, want %q", e.Reason, ReasonIdle)
	}
	waitActive(t, f.relay, 0)
}

// TestIdleTimeoutKeepsOneWayTraffic has the upstream push bytes while the
// client stays silent for several idle periods. The client-side read keeps
// timing out inside the relay; the connection must survive and still carry
// data in both directions afterwards.
func TestIdleTimeoutKeepsOneWayTraffic(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	const ticks = 10
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		for i := 0; i < ticks; i++ {
			if _, err := c.Write([]byte("t")); err != nil {
				return
			}
			time.Sleep(60 * time.Millisecond)
		}
		_, _ = io.Copy(c, c)
	}()
	f := startCfg(t, ln.Addr().String(), func(c *Config) { c.IdleTimeout = 200 * time.Millisecond })
	c := f.client(t)
	defer c.Close()
	got := make([]byte, ticks)
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatalf("reading ticks: %v", err)
	}
	if string(got) != strings.Repeat("t", ticks) {
		t.Fatalf("ticks %q", got)
	}
	echoOnce(t, c, "ping")
}

func TestShutdownWaitsForActiveConnection(t *testing.T) {
	f := startCfg(t, "", func(*Config) {})
	a := f.client(t)
	echoOnce(t, a, "a")

	result := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		result <- f.relay.Shutdown(ctx)
	}()
	time.Sleep(100 * time.Millisecond)

	// New connections are refused once the listener is closed.
	if c, err := net.DialTimeout("tcp", f.relay.Addr().String(), 3*time.Second); err == nil {
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		expectClosedByServer(t, c)
		c.Close()
	}
	select {
	case err := <-result:
		t.Fatalf("Shutdown returned %v while a connection was active", err)
	case <-time.After(200 * time.Millisecond):
	}
	// The active connection keeps working during shutdown.
	echoOnce(t, a, "b")
	a.Close()
	select {
	case err := <-result:
		if err != nil {
			t.Fatalf("Shutdown: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Shutdown did not return after the last connection closed")
	}
	if got := f.accepted.Load(); got != 1 {
		t.Fatalf("upstream connections = %d, want 1", got)
	}
}

func TestShutdownContextExpiryForcesClose(t *testing.T) {
	rec := &recorder{}
	f := startCfg(t, "", func(c *Config) { c.Logger = rec.log })
	a := f.client(t)
	defer a.Close()
	echoOnce(t, a, "a")

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	if err := f.relay.Shutdown(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Shutdown err = %v, want DeadlineExceeded", err)
	}
	if el := time.Since(start); el > 3*time.Second {
		t.Fatalf("Shutdown took %v", el)
	}
	expectClosedByServer(t, a)
	if e := rec.waitFor(t, EventClosed); e.Reason != ReasonShutdown {
		t.Fatalf("close reason %q, want %q", e.Reason, ReasonShutdown)
	}
	if n := f.relay.ActiveConns(); n != 0 {
		t.Fatalf("ActiveConns = %d after Shutdown", n)
	}
}

func TestLoggerEventsCarryNoPayload(t *testing.T) {
	rec := &recorder{}
	f := startCfg(t, "", func(c *Config) { c.Logger = rec.log })
	const payload = "payload-marker-7Qx2 password=hunter2"
	c := f.client(t)
	echoOnce(t, c, payload)
	c.Close()
	closed := rec.waitFor(t, EventClosed)
	connected := rec.waitFor(t, EventConnected)
	if connected.Peer != "client" || closed.Peer != "client" {
		t.Fatalf("peer names: connected %q closed %q", connected.Peer, closed.Peer)
	}
	if closed.BytesIn != int64(len(payload)) || closed.BytesOut != int64(len(payload)) {
		t.Fatalf("byte counts in=%d out=%d, want %d", closed.BytesIn, closed.BytesOut, len(payload))
	}
	if closed.Reason != ReasonEOF {
		t.Fatalf("close reason %q, want %q", closed.Reason, ReasonEOF)
	}
	for _, e := range rec.snapshot() {
		s := fmt.Sprintf("%+v", e)
		if strings.Contains(s, "payload-marker") || strings.Contains(s, "hunter2") || strings.Contains(s, "BEGIN") {
			t.Fatalf("event leaks payload or key material: %s", s)
		}
	}
}

func TestLogToWritesStructuredRecord(t *testing.T) {
	var buf bytes.Buffer
	log := LogTo(slog.New(slog.NewJSONHandler(&buf, nil)))
	log(Event{Kind: EventClosed, Remote: "127.0.0.1:5000", Peer: "client", Reason: ReasonEOF, BytesIn: 3, BytesOut: 4, Duration: time.Second})
	log(Event{Kind: EventHandshakeFailed, Remote: "127.0.0.1:5001", Err: "tls: bad certificate"})
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("got %d lines: %q", len(lines), buf.String())
	}
	var rec map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &rec); err != nil {
		t.Fatal(err)
	}
	if rec["event"] != "closed" || rec["peer"] != "client" || rec["reason"] != "eof" || rec["bytes_in"] != float64(3) || rec["level"] != "INFO" {
		t.Fatalf("closed record: %v", rec)
	}
	rec = nil
	if err := json.Unmarshal([]byte(lines[1]), &rec); err != nil {
		t.Fatal(err)
	}
	if rec["event"] != "handshake_failed" || rec["level"] != "WARN" || rec["err"] != "tls: bad certificate" {
		t.Fatalf("handshake record: %v", rec)
	}
	if _, ok := rec["bytes_in"]; ok {
		t.Fatalf("byte counts on a non-close record: %v", rec)
	}
}

// xorshift64 is a fixed-seed generator so hostile-input runs are repeatable.
type xorshift64 uint64

func (x *xorshift64) next() uint64 {
	v := uint64(*x)
	v ^= v << 13
	v ^= v >> 7
	v ^= v << 17
	*x = xorshift64(v)
	return v
}

// TestGarbageInputNeverReachesUpstream sends random bytes, and random bytes
// behind a TLS record header, to the relay. None of it may reach the
// upstream, and the relay must still serve a real client afterwards.
func TestGarbageInputNeverReachesUpstream(t *testing.T) {
	f := startCfg(t, "", func(c *Config) { c.HandshakeTimeout = time.Second })
	rng := xorshift64(0x9E3779B97F4A7C15)
	const conns = 300
	for i := 0; i < conns; i++ {
		raw, err := net.DialTimeout("tcp", f.relay.Addr().String(), 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, rng.next()%600)
		for j := range buf {
			buf[j] = byte(rng.next())
		}
		if i%2 == 1 && len(buf) >= 5 {
			// TLS handshake record header with a random length.
			buf[0], buf[1], buf[2] = 0x16, 0x03, 0x01
		}
		_, _ = raw.Write(buf)
		if cw, ok := raw.(*net.TCPConn); ok {
			_ = cw.CloseWrite()
		}
		_, _ = io.Copy(io.Discard, raw)
		raw.Close()
	}
	waitActive(t, f.relay, 0)
	if got := f.accepted.Load(); got != 0 {
		t.Fatalf("upstream saw %d connections from garbage input", got)
	}
	c := f.client(t)
	defer c.Close()
	echoOnce(t, c, "still serving")
}
