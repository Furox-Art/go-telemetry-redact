// Command go-telemetry-redact scrubs secrets from telemetry text and runs a
// mutual-TLS relay.
//
//	go-telemetry-redact scrub < in.log > out.log
//	go-telemetry-redact scrub --json --allow-key token_count < in.jsonl > out.jsonl
//	go-telemetry-redact relay --listen 127.0.0.1:8443 --upstream 127.0.0.1:8080 \
//	    --ca clients-ca.pem --cert relay.pem --key relay-key.pem
package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/gchaitanyabharath9/go-telemetry-redact/pkg/mtlsrelay"
	"github.com/gchaitanyabharath9/go-telemetry-redact/pkg/otelscrub"
)

// Version is the release version.
const Version = "0.2.0"

const usage = `usage: go-telemetry-redact <command> [flags]

commands:
  scrub     read text from stdin, write it to stdout with secrets redacted
              --json            treat each line as one JSON document and keep
                                its structure (invalid lines are scrubbed as text)
              --allow-key KEY   never treat KEY as sensitive (repeatable,
                                or comma-separated)
  relay     run a mutual-TLS relay until interrupted
              --listen ADDR --upstream ADDR --ca FILE --cert FILE --key FILE
              [--max-conns N] [--handshake-timeout D] [--idle-timeout D]
              [--shutdown-timeout D]
  version   print the version
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := runContext(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	return runContext(context.Background(), args, stdin, stdout, stderr)
}

func runContext(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "scrub":
		return runScrub(args[1:], stdin, stdout, stderr)
	case "relay":
		return runRelay(ctx, args[1:], stdout, stderr)
	case "version":
		if len(args) != 1 {
			fmt.Fprint(stderr, usage)
			return 2
		}
		fmt.Fprintln(stdout, "go-telemetry-redact", Version)
		return 0
	case "-h", "--help", "help":
		fmt.Fprint(stdout, usage)
		return 0
	default:
		fmt.Fprintf(stderr, "go-telemetry-redact: unknown command %q\n\n%s", args[0], usage)
		return 2
	}
}

// listFlag collects a repeatable, comma-separated flag.
type listFlag []string

func (l *listFlag) String() string { return strings.Join(*l, ",") }

func (l *listFlag) Set(v string) error {
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			*l = append(*l, p)
		}
	}
	return nil
}

// parseFlags parses args into fs and returns an exit code when the caller
// should stop (-1 means continue).
func parseFlags(fs *flag.FlagSet, args []string, stdout, stderr io.Writer) int {
	fs.SetOutput(io.Discard)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(stdout, usage)
			return 0
		}
		fmt.Fprintf(stderr, "go-telemetry-redact: %v\n\n%s", err, usage)
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "go-telemetry-redact: unexpected argument %q\n\n%s", fs.Arg(0), usage)
		return 2
	}
	return -1
}

func runScrub(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scrub", flag.ContinueOnError)
	jsonMode := fs.Bool("json", false, "")
	var allow listFlag
	fs.Var(&allow, "allow-key", "")
	if code := parseFlags(fs, args, stdout, stderr); code >= 0 {
		return code
	}
	cfg := otelscrub.DefaultConfig()
	cfg.AllowKeys = allow
	s, err := otelscrub.New(cfg)
	if err != nil {
		fmt.Fprintf(stderr, "go-telemetry-redact: %v\n", err)
		return 1
	}
	textLines, err := scrub(s, *jsonMode, stdin, stdout)
	if err != nil {
		fmt.Fprintf(stderr, "go-telemetry-redact: %v\n", err)
		return 1
	}
	if textLines > 0 {
		fmt.Fprintf(stderr, "go-telemetry-redact: %d line(s) were not valid JSON and were scrubbed as text\n", textLines)
	}
	return 0
}

// scrub processes input one line at a time, so memory use is bounded by the
// longest line, and preserves line endings exactly. In JSON mode it returns
// how many non-blank lines were not valid JSON (those are scrubbed as text).
func scrub(s *otelscrub.Scrubber, jsonMode bool, r io.Reader, w io.Writer) (int, error) {
	br := bufio.NewReaderSize(r, 64*1024)
	bw := bufio.NewWriter(w)
	textLines := 0
	for {
		line, err := br.ReadString('\n')
		if len(line) > 0 {
			out := s.Scrub(line)
			if jsonMode {
				body := strings.TrimRight(line, "\r\n")
				if strings.TrimSpace(body) != "" {
					if j, jerr := s.ScrubJSON([]byte(body)); jerr == nil {
						out = string(j) + line[len(body):]
					} else {
						textLines++
					}
				}
			}
			if _, werr := bw.WriteString(out); werr != nil {
				return textLines, werr
			}
		}
		if errors.Is(err, io.EOF) {
			return textLines, bw.Flush()
		}
		if err != nil {
			return textLines, err
		}
	}
}

// relayReady is called with the listening address once the relay is up.
// Tests replace it.
var relayReady = func(string) {}

func runRelay(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("relay", flag.ContinueOnError)
	listen := fs.String("listen", "", "")
	upstream := fs.String("upstream", "", "")
	caFile := fs.String("ca", "", "")
	certFile := fs.String("cert", "", "")
	keyFile := fs.String("key", "", "")
	maxConns := fs.Int("max-conns", 0, "")
	handshake := fs.Duration("handshake-timeout", 10*time.Second, "")
	idle := fs.Duration("idle-timeout", 0, "")
	shutdown := fs.Duration("shutdown-timeout", 10*time.Second, "")
	if code := parseFlags(fs, args, stdout, stderr); code >= 0 {
		return code
	}
	var missing []string
	for _, f := range []struct{ name, v string }{
		{"--listen", *listen}, {"--upstream", *upstream}, {"--ca", *caFile}, {"--cert", *certFile}, {"--key", *keyFile},
	} {
		if f.v == "" {
			missing = append(missing, f.name)
		}
	}
	if len(missing) > 0 {
		fmt.Fprintf(stderr, "go-telemetry-redact: relay needs %s\n\n%s", strings.Join(missing, ", "), usage)
		return 2
	}
	if *maxConns < 0 || *handshake < 0 || *idle < 0 || *shutdown < 0 {
		fmt.Fprintf(stderr, "go-telemetry-redact: relay limits and timeouts must not be negative\n")
		return 2
	}

	cert, err := tls.LoadX509KeyPair(*certFile, *keyFile)
	if err != nil {
		fmt.Fprintf(stderr, "go-telemetry-redact: loading --cert/--key: %v\n", err)
		return 1
	}
	caPEM, err := os.ReadFile(*caFile)
	if err != nil {
		fmt.Fprintf(stderr, "go-telemetry-redact: reading --ca: %v\n", err)
		return 1
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		fmt.Fprintf(stderr, "go-telemetry-redact: --ca %s holds no PEM certificate\n", *caFile)
		return 1
	}

	logger := slog.New(slog.NewJSONHandler(stderr, nil))
	r, err := mtlsrelay.Listen(mtlsrelay.Config{
		ListenAddr:       *listen,
		Upstream:         *upstream,
		Certificate:      cert,
		ClientCAs:        pool,
		HandshakeTimeout: *handshake,
		IdleTimeout:      *idle,
		MaxConns:         *maxConns,
		Logger:           mtlsrelay.LogTo(logger),
	})
	if err != nil {
		fmt.Fprintf(stderr, "go-telemetry-redact: %v\n", err)
		return 1
	}
	addr := r.Addr().String()
	logger.Info("mtlsrelay", slog.String("event", "listening"), slog.String("addr", addr), slog.String("upstream", *upstream))
	relayReady(addr)

	served := make(chan error, 1)
	go func() { served <- r.Serve() }()
	select {
	case err := <-served:
		_ = r.Close()
		if err != nil {
			fmt.Fprintf(stderr, "go-telemetry-redact: %v\n", err)
			return 1
		}
		return 0
	case <-ctx.Done():
	}
	sctx, cancel := context.WithTimeout(context.Background(), *shutdown)
	defer cancel()
	err = r.Shutdown(sctx)
	<-served
	if err != nil {
		logger.Warn("mtlsrelay", slog.String("event", "shutdown_forced"), slog.String("err", err.Error()))
	} else {
		logger.Info("mtlsrelay", slog.String("event", "stopped"))
	}
	return 0
}
