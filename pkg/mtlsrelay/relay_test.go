package mtlsrelay

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

type ca struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
}

var serial atomic.Int64

func newCA(t *testing.T, name string) *ca {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial.Add(1)),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &ca{cert: cert, key: key, pool: pool}
}

func (c *ca) issue(t *testing.T, cn string, usage x509.ExtKeyUsage, notAfter time.Time) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial.Add(1)),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-2 * time.Hour),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{usage},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, &key.PublicKey, c.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// echoUpstream counts connections and echoes bytes back.
func echoUpstream(t *testing.T) (string, *atomic.Int64) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var n atomic.Int64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			n.Add(1)
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	return ln.Addr().String(), &n
}

type fixture struct {
	relay    *Relay
	serverCA *ca
	clientCA *ca
	accepted *atomic.Int64
}

func start(t *testing.T) *fixture {
	t.Helper()
	serverCA := newCA(t, "test server ca")
	clientCA := newCA(t, "test client ca")
	upstream, accepted := echoUpstream(t)
	r, err := Listen(Config{
		ListenAddr:       "127.0.0.1:0",
		Upstream:         upstream,
		Certificate:      serverCA.issue(t, "relay", x509.ExtKeyUsageServerAuth, time.Now().Add(time.Hour)),
		ClientCAs:        clientCA.pool,
		HandshakeTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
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
	return &fixture{relay: r, serverCA: serverCA, clientCA: clientCA, accepted: accepted}
}

func (f *fixture) dial(t *testing.T, certs []tls.Certificate, maxVersion uint16) (*tls.Conn, error) {
	t.Helper()
	cfg := &tls.Config{
		RootCAs:      f.serverCA.pool,
		Certificates: certs,
		MaxVersion:   maxVersion,
	}
	if maxVersion != 0 && maxVersion < tls.VersionTLS12 {
		cfg.MinVersion = tls.VersionTLS10
	}
	d := &net.Dialer{Timeout: 5 * time.Second}
	c, err := tls.DialWithDialer(d, "tcp", f.relay.Addr().String(), cfg)
	if err != nil {
		return nil, err
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	return c, nil
}

// expectRejected checks that no payload is echoed back and that the
// upstream never sees a connection.
func (f *fixture) expectRejected(t *testing.T, certs []tls.Certificate, maxVersion uint16) {
	t.Helper()
	c, err := f.dial(t, certs, maxVersion)
	if err == nil {
		// With TLS 1.3 the client may finish its side of the handshake
		// before the server rejects the certificate; the failure then
		// shows up on the first read.
		defer c.Close()
		_, _ = c.Write([]byte("ping"))
		buf := make([]byte, 4)
		n, rerr := c.Read(buf)
		if rerr == nil || n > 0 {
			t.Fatalf("expected rejection, read %d bytes %q err=%v", n, buf[:n], rerr)
		}
	}
	time.Sleep(100 * time.Millisecond)
	if got := f.accepted.Load(); got != 0 {
		t.Fatalf("upstream saw %d connections from a rejected client", got)
	}
}

func TestAuthenticatedClientRoundTrips(t *testing.T) {
	f := start(t)
	cert := f.clientCA.issue(t, "client", x509.ExtKeyUsageClientAuth, time.Now().Add(time.Hour))
	for _, v := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		c, err := f.dial(t, []tls.Certificate{cert}, v)
		if err != nil {
			t.Fatalf("version %x: dial: %v", v, err)
		}
		payload := bytes.Repeat([]byte("hello relay \x00\xff"), 4096)
		go func() {
			_, _ = c.Write(payload)
			_ = c.CloseWrite()
		}()
		got, err := io.ReadAll(c)
		c.Close()
		if err != nil {
			t.Fatalf("version %x: read: %v", v, err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("version %x: echoed %d bytes, want %d", v, len(got), len(payload))
		}
		if st := c.ConnectionState(); st.Version != v {
			t.Fatalf("negotiated %x, want %x", st.Version, v)
		}
	}
	if got := f.accepted.Load(); got != 2 {
		t.Fatalf("upstream connections = %d, want 2", got)
	}
}

func TestClientWithoutCertificateRejected(t *testing.T) {
	f := start(t)
	f.expectRejected(t, nil, 0)
}

func TestClientWithoutCertificateRejectedTLS12(t *testing.T) {
	f := start(t)
	f.expectRejected(t, nil, tls.VersionTLS12)
}

func TestClientCertFromUntrustedCARejected(t *testing.T) {
	f := start(t)
	rogue := newCA(t, "rogue ca")
	cert := rogue.issue(t, "client", x509.ExtKeyUsageClientAuth, time.Now().Add(time.Hour))
	f.expectRejected(t, []tls.Certificate{cert}, 0)
}

func TestExpiredClientCertRejected(t *testing.T) {
	f := start(t)
	cert := f.clientCA.issue(t, "client", x509.ExtKeyUsageClientAuth, time.Now().Add(-time.Hour))
	f.expectRejected(t, []tls.Certificate{cert}, 0)
}

func TestServerOnlyCertRejectedAsClient(t *testing.T) {
	f := start(t)
	cert := f.clientCA.issue(t, "client", x509.ExtKeyUsageServerAuth, time.Now().Add(time.Hour))
	f.expectRejected(t, []tls.Certificate{cert}, 0)
}

func TestTLS11Rejected(t *testing.T) {
	f := start(t)
	cert := f.clientCA.issue(t, "client", x509.ExtKeyUsageClientAuth, time.Now().Add(time.Hour))
	f.expectRejected(t, []tls.Certificate{cert}, tls.VersionTLS11)
}

func TestUpstreamDownClosesClient(t *testing.T) {
	serverCA := newCA(t, "s")
	clientCA := newCA(t, "c")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := ln.Addr().String()
	ln.Close()
	r, err := Listen(Config{
		ListenAddr:  "127.0.0.1:0",
		Upstream:    dead,
		Certificate: serverCA.issue(t, "relay", x509.ExtKeyUsageServerAuth, time.Now().Add(time.Hour)),
		ClientCAs:   clientCA.pool,
		DialTimeout: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = r.Serve() }()
	defer r.Close()
	c, err := tls.Dial("tcp", r.Addr().String(), &tls.Config{
		RootCAs:      serverCA.pool,
		Certificates: []tls.Certificate{clientCA.issue(t, "client", x509.ExtKeyUsageClientAuth, time.Now().Add(time.Hour))},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	n, err := c.Read(make([]byte, 1))
	if n != 0 || err == nil {
		t.Fatalf("expected closed connection, got n=%d err=%v", n, err)
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		t.Fatal("connection was not closed, read timed out")
	}
}

func TestListenValidatesConfig(t *testing.T) {
	serverCA := newCA(t, "s")
	cert := serverCA.issue(t, "relay", x509.ExtKeyUsageServerAuth, time.Now().Add(time.Hour))
	cases := []struct {
		cfg  Config
		want error
	}{
		{Config{ListenAddr: "127.0.0.1:0", Certificate: cert, ClientCAs: serverCA.pool}, ErrNoUpstream},
		{Config{ListenAddr: "127.0.0.1:0", Upstream: "127.0.0.1:1", ClientCAs: serverCA.pool}, ErrNoCertificate},
		{Config{ListenAddr: "127.0.0.1:0", Upstream: "127.0.0.1:1", Certificate: cert}, ErrNoClientCAs},
	}
	for i, tc := range cases {
		if _, err := Listen(tc.cfg); !errors.Is(err, tc.want) {
			t.Errorf("case %d: err=%v want %v", i, err, tc.want)
		}
	}
}

func TestCloseIsIdempotent(t *testing.T) {
	f := start(t)
	if err := f.relay.Close(); err != nil {
		t.Fatal(err)
	}
	// The cleanup registered by start calls Close a second time.
}
