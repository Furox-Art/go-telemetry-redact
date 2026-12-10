// Package mtlsrelay is a minimal mutual-TLS relay: it accepts TLS 1.2+
// connections, requires a client certificate that verifies against a CA
// pool, and forwards the decrypted byte stream to one upstream TCP address.
//
// Optional limits: a maximum number of concurrent client connections, a
// handshake timeout and an idle timeout. Shutdown stops accepting and waits
// for active connections to finish; Close stops at once.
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
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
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
	// MaxConns caps concurrent client connections, counted from accept
	// (so connections still in the handshake count). A connection over the
	// cap is closed straight after accept, before the handshake. Zero means
	// no cap.
	MaxConns int
	// IdleTimeout closes a relayed connection when no bytes have moved in
	// either direction for this long, or when a write makes no progress for
	// this long. Zero means no idle timeout.
	IdleTimeout time.Duration
	// Logger, if set, receives one Event per connection state change. It is
	// called from many goroutines at once and must be safe for that. Events
	// never carry payload bytes, keys or certificates.
	Logger func(Event)
}

// EventKind names a connection state change.
type EventKind string

// Event kinds passed to Config.Logger.
const (
	EventRejectedLimit   EventKind = "rejected_limit"       // over MaxConns, closed after accept
	EventHandshakeFailed EventKind = "handshake_failed"     // TLS handshake failed or timed out
	EventUpstreamFailed  EventKind = "upstream_dial_failed" // upstream dial failed
	EventConnected       EventKind = "connected"            // relaying has started
	EventClosed          EventKind = "closed"               // relaying has ended
)

// Close reasons reported in Event.Reason for EventClosed.
const (
	ReasonEOF      = "eof"          // both sides finished normally
	ReasonIdle     = "idle_timeout" // IdleTimeout expired
	ReasonShutdown = "shutdown"     // Close, or Shutdown's context expired
	ReasonError    = "error"        // a read or write failed
)

// Event describes one connection state change. It holds addresses, the
// verified client certificate's subject common name, byte counts and error
// text only.
type Event struct {
	Kind EventKind
	// Remote is the client's network address.
	Remote string
	// Peer is the subject common name of the verified client certificate
	// (empty before the handshake completes).
	Peer string
	// Reason is set for EventClosed.
	Reason string
	// BytesIn counts bytes copied client to upstream; BytesOut upstream to
	// client. Set for EventClosed.
	BytesIn, BytesOut int64
	// Duration is the connection's lifetime. Set for EventClosed.
	Duration time.Duration
	// Err is the error text for failures, if any.
	Err string
}

// LogTo returns a Config.Logger that writes each Event to l at Info level
// (Warn for failures).
func LogTo(l *slog.Logger) func(Event) {
	return func(e Event) {
		level := slog.LevelInfo
		switch e.Kind {
		case EventRejectedLimit, EventHandshakeFailed, EventUpstreamFailed:
			level = slog.LevelWarn
		}
		attrs := []slog.Attr{slog.String("event", string(e.Kind)), slog.String("remote", e.Remote)}
		if e.Peer != "" {
			attrs = append(attrs, slog.String("peer", e.Peer))
		}
		if e.Kind == EventClosed {
			attrs = append(attrs,
				slog.String("reason", e.Reason),
				slog.Int64("bytes_in", e.BytesIn),
				slog.Int64("bytes_out", e.BytesOut),
				slog.Duration("duration", e.Duration))
		}
		if e.Err != "" {
			attrs = append(attrs, slog.String("err", e.Err))
		}
		l.LogAttrs(context.Background(), level, "mtlsrelay", attrs...)
	}
}

// Relay is a running listener. Create it with Listen.
type Relay struct {
	cfg Config
	ln  net.Listener
	sem chan struct{}

	mu      sync.Mutex
	conns   map[net.Conn]struct{}
	clients int
	closed  bool
	wg      sync.WaitGroup
}

// Errors returned by Listen for an incomplete Config.
var (
	ErrNoUpstream    = errors.New("mtlsrelay: Upstream is required")
	ErrNoCertificate = errors.New("mtlsrelay: Certificate is required")
	ErrNoClientCAs   = errors.New("mtlsrelay: ClientCAs is required")
)

var errIdle = errors.New("mtlsrelay: idle timeout")

// Listen validates cfg and starts listening. Call Serve to accept
// connections and Shutdown or Close to stop.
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
	if cfg.IdleTimeout < 0 {
		cfg.IdleTimeout = 0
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
	r := &Relay{cfg: cfg, ln: ln, conns: make(map[net.Conn]struct{})}
	if cfg.MaxConns > 0 {
		r.sem = make(chan struct{}, cfg.MaxConns)
	}
	return r, nil
}

// Addr returns the listening address.
func (r *Relay) Addr() net.Addr { return r.ln.Addr() }

// ActiveConns returns the number of client connections currently being
// handled (in the handshake or relaying).
func (r *Relay) ActiveConns() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.clients
}

// Serve accepts connections until Shutdown or Close is called. It returns
// nil after either, otherwise the accept error.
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
		if r.sem != nil {
			select {
			case r.sem <- struct{}{}:
			default:
				r.log(Event{Kind: EventRejectedLimit, Remote: c.RemoteAddr().String()})
				c.Close()
				continue
			}
		}
		if !r.trackClient(c) {
			r.release()
			c.Close()
			return nil
		}
		go func() {
			defer r.wg.Done()
			defer r.release()
			defer r.untrackClient(c)
			r.handle(c.(*tls.Conn))
		}()
	}
}

// Shutdown stops accepting new connections and waits for active ones to
// finish on their own. Connections that have not started relaying yet are
// dropped. If ctx ends first, the remaining connections are closed and
// ctx.Err() is returned.
func (r *Relay) Shutdown(ctx context.Context) error {
	err := r.stopAccepting()
	done := make(chan struct{})
	go func() {
		r.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return err
	case <-ctx.Done():
		r.closeConns()
		<-done
		return ctx.Err()
	}
}

// Close stops the listener, closes active connections and waits for their
// goroutines to finish. It may be called more than once, and after or
// during Shutdown.
func (r *Relay) Close() error {
	err := r.stopAccepting()
	r.closeConns()
	r.wg.Wait()
	return err
}

func (r *Relay) stopAccepting() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil
	}
	r.closed = true
	return r.ln.Close()
}

func (r *Relay) closeConns() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for c := range r.conns {
		c.Close()
	}
}

func (r *Relay) isClosed() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.closed
}

func (r *Relay) release() {
	if r.sem != nil {
		<-r.sem
	}
}

func (r *Relay) log(e Event) {
	if r.cfg.Logger != nil {
		r.cfg.Logger(e)
	}
}

// trackClient registers c and adds it to the wait group under the lock, so
// no Add can race with the Wait in Close or Shutdown.
func (r *Relay) trackClient(c net.Conn) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return false
	}
	r.conns[c] = struct{}{}
	r.clients++
	r.wg.Add(1)
	return true
}

func (r *Relay) untrackClient(c net.Conn) {
	r.mu.Lock()
	delete(r.conns, c)
	r.clients--
	r.mu.Unlock()
	c.Close()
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
	start := time.Now()
	remote := client.RemoteAddr().String()
	ctx, cancel := context.WithTimeout(context.Background(), r.cfg.HandshakeTimeout)
	err := client.HandshakeContext(ctx)
	cancel()
	if err != nil {
		// Missing, untrusted or expired client certificate, a protocol
		// version below TLS 1.2, or the handshake timed out. Nothing is
		// forwarded.
		r.log(Event{Kind: EventHandshakeFailed, Remote: remote, Err: err.Error()})
		return
	}
	peer := ""
	if st := client.ConnectionState(); len(st.PeerCertificates) > 0 {
		peer = st.PeerCertificates[0].Subject.CommonName
	}
	upstream, err := net.DialTimeout("tcp", r.cfg.Upstream, r.cfg.DialTimeout)
	if err != nil {
		r.log(Event{Kind: EventUpstreamFailed, Remote: remote, Peer: peer, Err: err.Error()})
		return
	}
	if !r.track(upstream) {
		upstream.Close()
		return
	}
	defer r.untrack(upstream)
	r.log(Event{Kind: EventConnected, Remote: remote, Peer: peer})

	var last atomic.Int64
	last.Store(time.Now().UnixNano())
	var in, out int64
	var inErr, outErr error
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		in, inErr = r.pipe(upstream, client, &last)
		if inErr == nil {
			if tc, ok := upstream.(*net.TCPConn); ok {
				_ = tc.CloseWrite()
			}
			return
		}
		client.Close()
		upstream.Close()
	}()
	go func() {
		defer wg.Done()
		out, outErr = r.pipe(client, upstream, &last)
		if outErr == nil {
			_ = client.CloseWrite()
			return
		}
		client.Close()
		upstream.Close()
	}()
	wg.Wait()

	reason := ReasonEOF
	var errText string
	switch {
	case errors.Is(inErr, errIdle) || errors.Is(outErr, errIdle):
		reason = ReasonIdle
	case r.isClosed() && (inErr != nil || outErr != nil):
		reason = ReasonShutdown
	case inErr != nil || outErr != nil:
		reason = ReasonError
		if inErr != nil {
			errText = inErr.Error()
		} else {
			errText = outErr.Error()
		}
	}
	r.log(Event{
		Kind: EventClosed, Remote: remote, Peer: peer, Reason: reason,
		BytesIn: in, BytesOut: out, Duration: time.Since(start), Err: errText,
	})
}

// pipe copies src to dst until src reaches EOF (nil error) or something
// fails. With an IdleTimeout, a read that times out ends the copy only if
// the other direction has also been quiet for the whole timeout.
func (r *Relay) pipe(dst, src net.Conn, last *atomic.Int64) (int64, error) {
	buf := make([]byte, 32<<10)
	idle := r.cfg.IdleTimeout
	var total int64
	for {
		if idle > 0 {
			_ = src.SetReadDeadline(time.Now().Add(idle))
		}
		n, err := src.Read(buf)
		if n > 0 {
			last.Store(time.Now().UnixNano())
			if idle > 0 {
				_ = dst.SetWriteDeadline(time.Now().Add(idle))
			}
			if _, werr := dst.Write(buf[:n]); werr != nil {
				var ne net.Error
				if errors.As(werr, &ne) && ne.Timeout() {
					return total, errIdle
				}
				return total, werr
			}
			total += int64(n)
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return total, nil
			}
			var ne net.Error
			if idle > 0 && errors.As(err, &ne) && ne.Timeout() {
				if time.Since(time.Unix(0, last.Load())) < idle {
					continue
				}
				return total, errIdle
			}
			return total, err
		}
	}
}
