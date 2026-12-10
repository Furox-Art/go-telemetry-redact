package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

// checkScrubJSONLines runs `scrub --json` on in and checks the line-level
// invariants: same number of lines with the same endings, and every line
// that was valid JSON is still valid JSON.
func checkScrubJSONLines(t *testing.T, in string) {
	t.Helper()
	var out, errb bytes.Buffer
	if code := run([]string{"scrub", "--json"}, strings.NewReader(in), &out, &errb); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	inLines := strings.SplitAfter(in, "\n")
	outLines := strings.SplitAfter(out.String(), "\n")
	if len(inLines) != len(outLines) {
		t.Fatalf("line count %d -> %d", len(inLines), len(outLines))
	}
	for i := range inLines {
		body := strings.TrimRight(inLines[i], "\r\n")
		outBody := strings.TrimRight(outLines[i], "\r\n")
		if inLines[i][len(body):] != outLines[i][len(outBody):] {
			t.Fatalf("line %d ending changed: %q -> %q", i, inLines[i], outLines[i])
		}
		if strings.TrimSpace(body) != "" && json.Valid([]byte(body)) && !json.Valid([]byte(outBody)) {
			t.Fatalf("line %d: valid JSON %q became %q", i, body, outBody)
		}
	}
}

func FuzzScrubJSONLines(f *testing.F) {
	for _, s := range []string{
		"", "\n", `{"password":"x"}` + "\r\n" + `[1,2]`, "not json\n{}",
		`{"a":{"token":[1,"2"]}}` + "\n" + "AKIAIOSFODNN7EXAMPLE\n", "\xff\n{\"k\":\"\\u00e9\"}",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		checkScrubJSONLines(t, in)
	})
}

type xorshift64 uint64

func (x *xorshift64) next() uint64 {
	v := uint64(*x)
	v ^= v << 13
	v ^= v >> 7
	v ^= v << 17
	*x = xorshift64(v)
	return v
}

// TestHostileJSONLines builds 10,000 lines from a fixed-seed generator
// (random JSON-ish fragments and random bytes) and runs them through
// `scrub --json` in one stream.
func TestHostileJSONLines(t *testing.T) {
	rng := xorshift64(0xD1B54A32D192ED03)
	frags := []string{`{`, `}`, `[`, `]`, `"password"`, `"msg"`, `:`, `,`, `"a@example.com"`, `1e5`, `true`, `null`, `"x\"y"`, ` `, "\r"}
	var b strings.Builder
	for i := 0; i < 10000; i++ {
		switch rng.next() % 3 {
		case 0: // well-formed object
			b.WriteString(`{"i":` + strings.Repeat("1", int(rng.next()%3)+1) + `,"password":"p` + string(rune('a'+rng.next()%26)) + `"}`)
		case 1: // random fragments
			for n := rng.next() % 12; n > 0; n-- {
				b.WriteString(frags[rng.next()%uint64(len(frags))])
			}
		case 2: // random bytes, no newline
			for n := rng.next() % 40; n > 0; n-- {
				c := byte(rng.next())
				if c == '\n' {
					c = ' '
				}
				b.WriteByte(c)
			}
		}
		b.WriteByte('\n')
	}
	in := b.String()
	checkScrubJSONLines(t, in)
	var out bytes.Buffer
	_ = run([]string{"scrub", "--json"}, strings.NewReader(in), &out, &bytes.Buffer{})
	for _, line := range strings.Split(out.String(), "\n") {
		if strings.HasPrefix(line, `{"i":`) && !strings.Contains(line, `"password":"[REDACTED]"`) {
			t.Fatalf("password survived: %q", line)
		}
	}
}
