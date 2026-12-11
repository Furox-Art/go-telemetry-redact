package otelscrub

import (
	"bytes"
	"errors"
	"log/slog"
	"strings"
	"testing"
)

func TestNewHandlerScrubsMessageAndStringAttrs(t *testing.T) {
	var buf bytes.Buffer
	base := slog.NewTextHandler(&buf, nil)
	s, err := New(DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	h := NewHandler(base, s)
	logger := slog.New(h)

	logger.Info("token=AKIAIOSFODNN7EXAMPLE", "api_key", "secret_val", "count", 42)
	out := buf.String()
	if strings.Contains(out, "AKIAIOSFODNN7EXAMPLE") || strings.Contains(out, "secret_val") {
		t.Fatalf("secret leaked in slog output: %s", out)
	}
	if !strings.Contains(out, "count=42") {
		t.Fatalf("non-string attr lost: %s", out)
	}
}

func TestNewHandlerScrubsGroupsAndErrors(t *testing.T) {
	s, err := New(DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(*slog.Logger){
		"group attr":   func(l *slog.Logger) { l.Info("m", slog.Group("req", slog.String("api_key", "secret_val"))) },
		"nested group": func(l *slog.Logger) { l.Info("m", slog.Group("a", slog.Group("b", "api_key", "secret_val"))) },
		"error value":  func(l *slog.Logger) { l.Info("m", "err", errors.New("token=AKIAIOSFODNN7EXAMPLE")) },
		"WithAttrs group": func(l *slog.Logger) {
			l.With(slog.Group("ctx", "api_key", "secret_val")).Info("m")
		},
	}
	for name, logf := range cases {
		var buf bytes.Buffer
		logf(slog.New(NewHandler(slog.NewTextHandler(&buf, nil), s)))
		out := buf.String()
		if strings.Contains(out, "secret_val") || strings.Contains(out, "AKIAIOSFODNN7EXAMPLE") {
			t.Errorf("%s: secret leaked: %s", name, out)
		}
	}
}

func TestNewHandlerRedactsNonStringValuesUnderSensitiveKeys(t *testing.T) {
	s, err := New(DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	slog.New(NewHandler(slog.NewTextHandler(&buf, nil), s)).Info("m",
		slog.Int64("api_token", 918273645), slog.Float64("password", 4815.1623),
		slog.Uint64("db_password", 7391), slog.Bool("secret", true), slog.Int("count", 42), slog.Bool("ok", true))
	out := buf.String()
	for _, leaked := range []string{"918273645", "4815.1623", "7391"} {
		if strings.Contains(out, leaked) {
			t.Errorf("value under a sensitive key leaked (%s): %s", leaked, out)
		}
	}
	for _, kept := range []string{"count=42", "ok=true", "secret=true"} {
		if !strings.Contains(out, kept) {
			t.Errorf("attr changed, want %s (booleans stay, as in JSON mode): %s", kept, out)
		}
	}
}
