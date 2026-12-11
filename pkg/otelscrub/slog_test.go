package otelscrub

import (
	"bytes"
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
