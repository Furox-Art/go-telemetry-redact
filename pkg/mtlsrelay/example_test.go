package mtlsrelay_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"log"
	"log/slog"
	"os"
	"time"

	"github.com/gchaitanyabharath9/go-telemetry-redact/pkg/mtlsrelay"
)

// ExampleListen shows a relay with limits and a graceful stop. It is
// compiled but not run, because it needs certificate files.
func ExampleListen() {
	cert, err := tls.LoadX509KeyPair("relay.pem", "relay-key.pem")
	if err != nil {
		log.Fatal(err)
	}
	caPEM, err := os.ReadFile("clients-ca.pem")
	if err != nil {
		log.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)

	r, err := mtlsrelay.Listen(mtlsrelay.Config{
		ListenAddr:  "127.0.0.1:8443",
		Upstream:    "127.0.0.1:8080",
		Certificate: cert,
		ClientCAs:   pool,
		MaxConns:    100,
		IdleTimeout: 5 * time.Minute,
		Logger:      mtlsrelay.LogTo(slog.Default()),
	})
	if err != nil {
		log.Fatal(err)
	}
	go func() { _ = r.Serve() }()

	// Later: stop accepting and give active connections 10 s to finish.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = r.Shutdown(ctx)
}

func ExampleLogTo() {
	h := slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
			if a.Key == slog.TimeKey {
				return slog.Attr{} // drop the timestamp so the output is stable
			}
			return a
		},
	})
	logf := mtlsrelay.LogTo(slog.New(h))
	logf(mtlsrelay.Event{
		Kind: mtlsrelay.EventClosed, Remote: "127.0.0.1:50000", Peer: "client-a",
		Reason: mtlsrelay.ReasonEOF, BytesIn: 12, BytesOut: 34, Duration: 1500 * time.Millisecond,
	})
	// Output:
	// {"level":"INFO","msg":"mtlsrelay","event":"closed","remote":"127.0.0.1:50000","peer":"client-a","reason":"eof","bytes_in":12,"bytes_out":34,"duration":1500000000}
}
