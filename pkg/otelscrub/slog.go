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

// scrubAttr scrubs string values, recurses into groups, and renders
// non-primitive values (errors, Stringers, structs) to text before scrubbing,
// so a secret cannot pass through as a group member or an error value.
// Bool, number, time and duration values are passed through unchanged.
func (h *Handler) scrubAttr(a slog.Attr) slog.Attr {
	a.Value = a.Value.Resolve()
	switch a.Value.Kind() {
	case slog.KindString, slog.KindAny:
		return slog.String(a.Key, h.scrubValue(a.Key, a.Value.String()))
	case slog.KindGroup:
		group := a.Value.Group()
		out := make([]slog.Attr, len(group))
		for i, ga := range group {
			out[i] = h.scrubAttr(ga)
		}
		return slog.Attr{Key: a.Key, Value: slog.GroupValue(out...)}
	}
	return a
}

// scrubValue scrubs "key=value" so key-based rules apply, then strips the key.
func (h *Handler) scrubValue(key, val string) string {
	return strings.TrimPrefix(h.s.Scrub(key+"="+val), key+"=")
}
