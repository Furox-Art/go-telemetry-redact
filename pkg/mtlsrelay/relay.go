// Package mtlsrelay is a minimal mutual-TLS relay: it accepts TLS 1.2+
// connections, requires a client certificate that verifies against a CA
// pool, and forwards the decrypted byte stream to one upstream TCP address.
//
// It does no protocol parsing, authorisation beyond certificate
// verification, rate limiting or certificate revocation checking.
package mtlsrelay

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

// Config describes one relay.
type Config struct {
	// ListenAddr is the TCP address to listen on, e.g. "127.0.0.1:8443".
	ListenAddr string
	// Upstream is the plain TCP address that verified connections are
	// forwarded to.
	Upstream string
	// Certificate is the relay's own server certificate and key.
	Certificate tls.Certificate
	// ClientCAs verifies client certificates. Required.
	ClientCAs *x509.CertPool
	// HandshakeTimeout bounds the TLS handshake. Zero means 10 seconds.
	HandshakeTimeout time.Duration
	// DialTimeout bounds the upstream dial. Zero means 10 seconds.
	DialTimeout time.Duration
}

// Relay is a running listener. Create it with Listen.
type Relay struct {
	cfg Config
	ln  net.Listener

	mu     sync.Mutex
	conns  map[net.Conn]struct{}
	closed bool
	wg     sync.WaitGroup
}

// Errors returned by Listen for an incomplete Config.
var (
	ErrNoUpstream    = errors.New("mtlsrelay: Upstream is required")
	ErrNoCertificate = errors.New("mtlsrelay: Certificate is required")
	ErrNoClientCAs   = errors.New("mtlsrelay: ClientCAs is required")
)

// Listen validates cfg and starts listening. Call Serve to accept
// connections and Close to stop.
func Listen(cfg Config) (*Relay, error) {
	if cfg.Upstream == "" {
		return nil, ErrNoUpstream
	}
	if len(cfg.Certificate.Certificate) == 0 || cfg.Certificate.PrivateKey == nil {
		return nil, ErrNoCertificate
	}
	if cfg.ClientCAs == nil {
		return nil, ErrNoClientCAs
	}
	if cfg.HandshakeTimeout <= 0 {
		cfg.HandshakeTimeout = 10 * time.Second
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 10 * time.Second
	}
	tcfg := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cfg.Certificate},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    cfg.ClientCAs,
	}
	ln, err := tls.Listen("tcp", cfg.ListenAddr, tcfg)
	if err != nil {
		return nil, err
	}
	return &Relay{cfg: cfg, ln: ln, conns: make(map[net.Conn]struct{})}, nil
}

// Addr returns the listening address.
func (r *Relay) Addr() net.Addr { return r.ln.Addr() }

// Serve accepts connections until Close is called. It returns nil after
// Close, otherwise the accept error.
func (r *Relay) Serve() error {
	for {
		c, err := r.ln.Accept()
		if err != nil {
			r.mu.Lock()
			closed := r.closed
			r.mu.Unlock()
			if closed {
				return nil
			}
			return err
		}
		if !r.track(c) {
			c.Close()
			return nil
		}
		r.wg.Add(1)
		go func() {
			defer r.wg.Done()
			defer r.untrack(c)
			r.handle(c.(*tls.Conn))
		}()
	}
}

// Close stops the listener, closes active connections and waits for their
// goroutines to finish.
func (r *Relay) Close() error {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil
	}
	r.closed = true
	err := r.ln.Close()
	for c := range r.conns {
		c.Close()
	}
	r.mu.Unlock()
	r.wg.Wait()
	return err
}

func (r *Relay) track(c net.Conn) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return false
	}
	r.conns[c] = struct{}{}
	return true
}

func (r *Relay) untrack(c net.Conn) {
	r.mu.Lock()
	delete(r.conns, c)
	r.mu.Unlock()
	c.Close()
}

func (r *Relay) handle(client *tls.Conn) {
	ctx, cancel := context.WithTimeout(context.Background(), r.cfg.HandshakeTimeout)
	err := client.HandshakeContext(ctx)
	cancel()
	if err != nil {
		// Missing, untrusted or expired client certificate, or a protocol
		// version below TLS 1.2. Nothing is forwarded.
		return
	}
	upstream, err := net.DialTimeout("tcp", r.cfg.Upstream, r.cfg.DialTimeout)
	if err != nil {
		return
	}
	if !r.track(upstream) {
		upstream.Close()
		return
	}
	defer r.untrack(upstream)

	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(upstream, client)
		if tc, ok := upstream.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(client, upstream)
		_ = client.CloseWrite()
		done <- struct{}{}
	}()
	<-done
	<-done
}
