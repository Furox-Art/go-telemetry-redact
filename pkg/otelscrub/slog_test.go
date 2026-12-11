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
