package otelscrub

import (
	"bytes"
	"encoding/json"
	"errors"
)

// ErrInvalidJSON is returned by ScrubJSON for input that is not one valid
// JSON value.
var ErrInvalidJSON = errors.New("otelscrub: input is not valid JSON")

// ScrubJSON scrubs one JSON document with the default configuration. See
// Scrubber.ScrubJSON.
func ScrubJSON(data []byte) ([]byte, error) { return defaultScrubber.ScrubJSON(data) }

// ScrubJSON scrubs the values inside one JSON document (for example one line
// of a JSON-lines log) and keeps its structure: the same objects, keys, key
// order, arrays and whitespace. Only string and number values change.
//
//   - Under an object key that IsSensitiveKey reports as sensitive, every
//     non-empty string and every number, at any depth below that key, is
//     replaced by the placeholder as a JSON string. Booleans, null and empty
//     strings are kept.
//   - Every other string value is decoded, passed through Scrub, and
//     re-encoded only if Scrub changed it; unchanged values keep their
//     original bytes.
//   - Object keys are never changed.
//
// The result is valid JSON whenever the input is. Input that is not valid
// JSON returns ErrInvalidJSON and no output. ScrubJSON is idempotent.
func (s *Scrubber) ScrubJSON(data []byte) ([]byte, error) {
	if !json.Valid(data) {
		return nil, ErrInvalidJSON
	}
	w := jsonWalker{s: s, in: data, out: bytes.Buffer{}}
	w.out.Grow(len(data))
	w.value(0, false)
	return w.out.Bytes(), nil
}

// jsonWalker copies already-validated JSON from in to out, replacing
// values as it goes. Because the input is known to be valid, it does not
// re-check the grammar.
type jsonWalker struct {
	s   *Scrubber
	in  []byte
	out bytes.Buffer
}

func (w *jsonWalker) ws(i int) int {
	j := i
	for j < len(w.in) {
		switch w.in[j] {
		case ' ', '\t', '\n', '\r':
			j++
			continue
		}
		break
	}
	w.out.Write(w.in[i:j])
	return j
}

// stringEnd returns the index just past the closing quote of the string
// starting at in[i] == '"'.
func (w *jsonWalker) stringEnd(i int) int {
	j := i + 1
	for w.in[j] != '"' {
		if w.in[j] == '\\' {
			j++
		}
		j++
	}
	return j + 1
}

func (w *jsonWalker) value(i int, sensitive bool) int {
	i = w.ws(i)
	if i >= len(w.in) {
		return i
	}
	switch c := w.in[i]; {
	case c == '{':
		w.out.WriteByte('{')
		i = w.ws(i + 1)
		if w.in[i] == '}' {
			w.out.WriteByte('}')
			return w.ws(i + 1)
		}
		for {
			end := w.stringEnd(i)
			raw := w.in[i:end]
			w.out.Write(raw)
			var key string
			_ = json.Unmarshal(raw, &key)
			i = w.ws(end)
			w.out.WriteByte(':') // in[i] == ':'
			i = w.value(i+1, sensitive || w.s.IsSensitiveKey(key))
			if w.in[i] == '}' {
				w.out.WriteByte('}')
				return w.ws(i + 1)
			}
			w.out.WriteByte(',') // in[i] == ','
			i = w.ws(i + 1)
		}
	case c == '[':
		w.out.WriteByte('[')
		i = w.ws(i + 1)
		if w.in[i] == ']' {
			w.out.WriteByte(']')
			return w.ws(i + 1)
		}
		for {
			i = w.value(i, sensitive)
			if w.in[i] == ']' {
				w.out.WriteByte(']')
				return w.ws(i + 1)
			}
			w.out.WriteByte(',')
			i = i + 1
		}
	case c == '"':
		end := w.stringEnd(i)
		w.writeString(w.in[i:end], sensitive)
		return w.ws(end)
	case c == '-' || (c >= '0' && c <= '9'):
		end := i
		for end < len(w.in) && bytes.IndexByte([]byte("+-.0123456789eE"), w.in[end]) >= 0 {
			end++
		}
		if sensitive {
			w.writeJSONString(w.s.placeholder)
		} else {
			w.out.Write(w.in[i:end])
		}
		return w.ws(end)
	default: // true, false, null
		end := i
		for end < len(w.in) && w.in[end] >= 'a' && w.in[end] <= 'z' {
			end++
		}
		w.out.Write(w.in[i:end])
		return w.ws(end)
	}
}

func (w *jsonWalker) writeString(raw []byte, sensitive bool) {
	var v string
	if err := json.Unmarshal(raw, &v); err != nil {
		w.out.Write(raw) // cannot happen for validated input
		return
	}
	switch {
	case v == "":
		w.out.Write(raw)
	case sensitive:
		if v == w.s.placeholder {
			w.out.Write(raw)
		} else {
			w.writeJSONString(w.s.placeholder)
		}
	default:
		if scrubbed := w.s.Scrub(v); scrubbed != v {
			w.writeJSONString(scrubbed)
		} else {
			w.out.Write(raw)
		}
	}
}

func (w *jsonWalker) writeJSONString(v string) {
	enc := json.NewEncoder(&w.out)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
	// Encode appends a newline; drop it to keep the structure byte-exact.
	w.out.Truncate(w.out.Len() - 1)
}
