// Package otelscrub redacts secrets from telemetry text such as log lines
// and span attribute values.
//
// It recognises four kinds of sensitive data:
//
//   - values of sensitive keys in KEY=VALUE, KEY: VALUE and JSON
//     "key":"value" forms (key matching is case-insensitive, see
//     DefaultSensitiveKeyWords);
//   - bearer tokens ("Bearer <token>", token of 8+ characters);
//   - AWS access key ids (AKIA/ASIA followed by 16 upper-case letters or digits);
//   - e-mail addresses (the whole address is replaced).
//
// Scrubbing is idempotent: scrubbing already-scrubbed text returns it
// unchanged. Text that matches no rule is returned byte-for-byte unchanged.
package otelscrub

import (
	"errors"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// DefaultPlaceholder replaces every redacted value.
const DefaultPlaceholder = "[REDACTED]"

// DefaultSensitiveKeyWords lists the lower-case words that mark a key as
// sensitive. A key is split into segments on '_', '-' and '.'; it is
// sensitive when one segment, or two or three adjacent segments joined
// together, equals a word or ends with it. So AWS_SECRET_ACCESS_KEY,
// clientSecret, x-api-key, csrf_token and Proxy-Authorization all match,
// while secretary, tokenizer and passwordless do not.
var DefaultSensitiveKeyWords = []string{
	"secret",
	"token",
	"password",
	"passwd",
	"pwd",
	"apikey",
	"authorization",
	"credential",
	"credentials",
	"privatekey",
}

// Config selects which rules run and how redactions look.
type Config struct {
	// Placeholder replaces redacted values. It must be non-empty and must not
	// contain whitespace, quotes, '=', ':', ',', ';', '&' or '@'.
	Placeholder string
	// SensitiveKeyWords are matched against key segments (see
	// DefaultSensitiveKeyWords). Matching is case-insensitive.
	SensitiveKeyWords []string
	// AllowKeys lists whole keys that are never treated as sensitive, to
	// silence false positives such as "token_count". Matching is exact and
	// case-insensitive. Values of allowed keys still go through the bearer,
	// AWS key id, e-mail and PEM private-key rules.
	AllowKeys []string

	KeyValues       bool // KEY=VALUE, KEY: VALUE and "key":"value"
	BearerTokens    bool // Bearer <token>
	AWSAccessKeyIDs bool // AKIA... / ASIA...
	Emails          bool // local@domain.tld
	PEMPrivateKeys  bool // body of -----BEGIN ... PRIVATE KEY----- blocks
}

// DefaultConfig enables every rule with the default key words and placeholder.
func DefaultConfig() Config {
	words := make([]string, len(DefaultSensitiveKeyWords))
	copy(words, DefaultSensitiveKeyWords)
	return Config{
		Placeholder:       DefaultPlaceholder,
		SensitiveKeyWords: words,
		KeyValues:         true,
		BearerTokens:      true,
		AWSAccessKeyIDs:   true,
		Emails:            true,
		PEMPrivateKeys:    true,
	}
}

// Scrubber applies a Config. It is safe for concurrent use.
type Scrubber struct {
	placeholder string
	words       []string
	allow       map[string]struct{}
	cfg         Config
}

// ErrBadPlaceholder is returned by New for an unusable placeholder.
var ErrBadPlaceholder = errors.New("otelscrub: placeholder must be non-empty and free of whitespace, quotes and = : , ; & @")

// New validates cfg and returns a Scrubber.
func New(cfg Config) (*Scrubber, error) {
	p := cfg.Placeholder
	if p == "" || strings.ContainsAny(p, "\"'=:,;&@`") || strings.IndexFunc(p, unicode.IsSpace) >= 0 {
		return nil, ErrBadPlaceholder
	}
	words := make([]string, 0, len(cfg.SensitiveKeyWords))
	for _, w := range cfg.SensitiveKeyWords {
		w = strings.ToLower(strings.TrimSpace(w))
		if w != "" {
			words = append(words, w)
		}
	}
	allow := make(map[string]struct{}, len(cfg.AllowKeys))
	for _, k := range cfg.AllowKeys {
		k = strings.ToLower(strings.TrimSpace(k))
		if k != "" {
			allow[k] = struct{}{}
		}
	}
	return &Scrubber{placeholder: p, words: words, allow: allow, cfg: cfg}, nil
}

var defaultScrubber = func() *Scrubber {
	s, err := New(DefaultConfig())
	if err != nil {
		panic(err)
	}
	return s
}()

// ScrubSpan scrubs text with the default configuration.
func ScrubSpan(text string) string { return defaultScrubber.Scrub(text) }

// ScrubAttributes scrubs attribute values with the default configuration.
func ScrubAttributes(attrs map[string]string) map[string]string {
	return defaultScrubber.ScrubAttributes(attrs)
}

var (
	// key, optional closing quote, separator. Leading quote is not part of
	// the key class, so "password": matches starting at the 'p'.
	keySepRe   = regexp.MustCompile(`([A-Za-z0-9_.\-]+)(["']?)[ \t]*([=:])[ \t]*`)
	bearerRe   = regexp.MustCompile(`(?i)\b(bearer)([ \t]+)([A-Za-z0-9\-._~+/]{8,}=*)`)
	awsKeyIDRe = regexp.MustCompile(`\b(?:AKIA|ASIA)[A-Z0-9]{16}\b`)
	emailRe    = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}`)
)

// authSchemes are kept visible when they prefix a sensitive value, e.g.
// "Authorization: Bearer abc" becomes "Authorization: Bearer [REDACTED]".
var authSchemes = []string{"bearer", "basic", "token"}

// Scrub returns text with every enabled rule applied.
func (s *Scrubber) Scrub(text string) string {
	out := text
	// PEM first, so the key-value rule never sees (and partly rewrites) key material.
	if s.cfg.PEMPrivateKeys {
		out = s.scrubPEMPrivateKeys(out)
	}
	if s.cfg.KeyValues {
		out = s.scrubKeyValues(out)
	}
	if s.cfg.BearerTokens {
		out = bearerRe.ReplaceAllString(out, "${1}${2}"+s.placeholder)
	}
	if s.cfg.AWSAccessKeyIDs {
		out = awsKeyIDRe.ReplaceAllString(out, s.placeholder)
	}
	if s.cfg.Emails {
		out = emailRe.ReplaceAllString(out, s.placeholder)
	}
	return out
}

// ScrubAttributes returns a new map. Values of sensitive keys are replaced
// entirely by the placeholder (empty values stay empty); other values are
// passed through Scrub. Keys are not modified. A nil map returns nil.
func (s *Scrubber) ScrubAttributes(attrs map[string]string) map[string]string {
	if attrs == nil {
		return nil
	}
	out := make(map[string]string, len(attrs))
	for k, v := range attrs {
		switch {
		case v == "":
			out[k] = v
		case s.cfg.KeyValues && s.IsSensitiveKey(k):
			out[k] = s.placeholder
		default:
			out[k] = s.Scrub(v)
		}
	}
	return out
}

// IsSensitiveKey reports whether key matches one of the configured words
// and is not in the allow-list.
func (s *Scrubber) IsSensitiveKey(key string) bool {
	lower := strings.ToLower(key)
	if _, ok := s.allow[lower]; ok {
		return false
	}
	segs := strings.FieldsFunc(lower, func(r rune) bool {
		return r == '_' || r == '-' || r == '.'
	})
	for i := range segs {
		joined := ""
		for j := i; j < len(segs) && j < i+3; j++ {
			joined += segs[j]
			for _, w := range s.words {
				if strings.HasSuffix(joined, w) {
					return true
				}
			}
		}
	}
	return false
}

func (s *Scrubber) scrubKeyValues(text string) string {
	var b strings.Builder
	pos := 0
	changed := false
	for pos < len(text) {
		loc := keySepRe.FindStringSubmatchIndex(text[pos:])
		if loc == nil {
			break
		}
		keyStart, keyEnd := pos+loc[2], pos+loc[3]
		sepEnd := pos + loc[1]
		key := text[keyStart:keyEnd]
		if !s.IsSensitiveKey(key) {
			b.WriteString(text[pos:sepEnd])
			pos = sepEnd
			continue
		}
		b.WriteString(text[pos:sepEnd])
		pos = sepEnd
		next, didChange := s.redactValue(&b, text, pos)
		changed = changed || didChange
		pos = next
	}
	if !changed {
		return text
	}
	b.WriteString(text[pos:])
	return b.String()
}

// redactValue writes the redacted form of the value starting at text[pos:]
// to b and returns the index just after the value.
func (s *Scrubber) redactValue(b *strings.Builder, text string, pos int) (int, bool) {
	if pos >= len(text) {
		return pos, false
	}
	// Quoted value: redact up to the matching unescaped quote, or to the end
	// of the line if the quote is never closed.
	if q := text[pos]; q == '"' || q == '\'' {
		end := pos + 1
		for end < len(text) && text[end] != q && !isLineEnd(text, end) {
			if text[end] == '\\' && end+1 < len(text) && !isLineEnd(text, end+1) {
				end++
			}
			end++
		}
		if end > len(text) {
			end = len(text)
		}
		content := text[pos+1 : end]
		b.WriteByte(q)
		if content == "" || content == s.placeholder {
			b.WriteString(content)
			return end, false
		}
		b.WriteString(s.placeholder)
		return end, true
	}
	// "Bearer xyz", "Basic xyz", "token xyz": keep the scheme word.
	rest := text[pos:]
	for _, scheme := range authSchemes {
		if len(rest) > len(scheme) && strings.EqualFold(rest[:len(scheme)], scheme) && (rest[len(scheme)] == ' ' || rest[len(scheme)] == '\t') {
			sp := len(scheme)
			for sp < len(rest) && (rest[sp] == ' ' || rest[sp] == '\t') {
				sp++
			}
			if valueLen(rest[sp:], s.placeholder) > 0 {
				b.WriteString(rest[:sp])
				next, changed := s.redactBare(b, text, pos+sp)
				return next, changed
			}
		}
	}
	return s.redactBare(b, text, pos)
}

func (s *Scrubber) redactBare(b *strings.Builder, text string, pos int) (int, bool) {
	n := valueLen(text[pos:], s.placeholder)
	if n == 0 {
		return pos, false
	}
	if text[pos:pos+n] == s.placeholder {
		b.WriteString(s.placeholder)
		return pos + n, false
	}
	b.WriteString(s.placeholder)
	return pos + n, true
}

// valueLen returns the length of the unquoted value at the start of v.
// Values end at whitespace, a quote, ',', ';', '&', '}' or ']'. A leading
// placeholder is treated as one unit so "[REDACTED]" is not split at ']'.
func valueLen(v, placeholder string) int {
	i := 0
	if strings.HasPrefix(v, placeholder) {
		i = len(placeholder)
	}
	for i < len(v) {
		r, size := utf8.DecodeRuneInString(v[i:])
		if isTerminator(r) {
			break
		}
		i += size
	}
	return i
}

// isLineEnd reports whether text[i] starts a line ending ("\n", "\r\n", or
// a final "\r"), so quoted values never swallow it.
func isLineEnd(text string, i int) bool {
	return text[i] == '\n' || (text[i] == '\r' && (i+1 == len(text) || text[i+1] == '\n'))
}

func isTerminator(r rune) bool {
	switch r {
	case '"', '\'', ',', ';', '&', '}', ']':
		return true
	}
	return unicode.IsSpace(r)
}

// A PEM line break: a real one, or the escaped "\n" / "\r\n" of a JSON or
// quoted log line. The header's break is optional so one-line blocks match.
var (
	pemBeginRe = regexp.MustCompile(`-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----(?:\r?\n|\\r\\n|\\n)?`)
	pemEndRe   = regexp.MustCompile(`(?:\r?\n|\\r\\n|\\n)?-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----`)
)

// scrubPEMPrivateKeys replaces the body of each PEM private-key block with
// the placeholder, keeping the BEGIN and END lines. A block with no END line
// (for example a truncated log line) is redacted to the end of the text.
func (s *Scrubber) scrubPEMPrivateKeys(text string) string {
	if !strings.Contains(text, "PRIVATE KEY-----") {
		return text
	}
	var b strings.Builder
	rest := text
	for {
		begin := pemBeginRe.FindStringIndex(rest)
		if begin == nil {
			b.WriteString(rest)
			return b.String()
		}
		b.WriteString(rest[:begin[1]])
		b.WriteString(s.placeholder)
		body := rest[begin[1]:]
		end := pemEndRe.FindStringIndex(body)
		if end == nil {
			return b.String()
		}
		b.WriteString(body[end[0]:end[1]])
		rest = body[end[1]:]
	}
}
