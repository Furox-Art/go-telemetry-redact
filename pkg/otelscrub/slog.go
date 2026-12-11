package otelscrub

import (
	"context"
	"log/slog"
	"strings"
)

// Handler wraps a slog.Handler and scrubs the log message and string attributes.
type Handler struct {
	next slog.Handler
	s    *Scrubber
}

// NewHandler returns a slog.Handler that scrubs messages and string attributes with s.
func NewHandler(next slog.Handler, s *Scrubber) slog.Handler {
	return &Handler{next: next, s: s}
}

func (h *Handler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.next.Enabled(ctx, level)
}

func (h *Handler) Handle(ctx context.Context, r slog.Record) error {
	nr := slog.NewRecord(r.Time, r.Level, h.s.Scrub(r.Message), r.PC)
	r.Attrs(func(a slog.Attr) bool {
		nr.AddAttrs(h.scrubAttr(a))
		return true
	})
	return h.next.Handle(ctx, nr)
}

func (h *Handler) WithAttrs(attrs []slog.Attr) slog.Handler {
	out := make([]slog.Attr, len(attrs))
	for i, a := range attrs {
		out[i] = h.scrubAttr(a)
	}
	return &Handler{next: h.next.WithAttrs(out), s: h.s}
}

func (h *Handler) WithGroup(name string) slog.Handler {
	return &Handler{next: h.next.WithGroup(name), s: h.s}
}

func (h *Handler) scrubAttr(a slog.Attr) slog.Attr {
	if a.Value.Kind() == slog.KindString {
		kv := a.Key + "=" + a.Value.String()
		scrubbed := strings.TrimPrefix(h.s.Scrub(kv), a.Key+"=")
		return slog.String(a.Key, scrubbed)
	}
	return a
}
