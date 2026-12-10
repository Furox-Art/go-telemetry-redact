package otelscrub

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestScrubJSONTable(t *testing.T) {
	cases := []struct{ in, want string }{
		{`{"user":"bob","password":"hunter2"}`, `{"user":"bob","password":"[REDACTED]"}`},
		// Structure, key order and whitespace are kept.
		{"{ \"b\" : 1 ,\n \"a\": {\"api_key\": \"k1\", \"n\": 2}}", "{ \"b\" : 1 ,\n \"a\": {\"api_key\": \"[REDACTED]\", \"n\": 2}}"},
		// Everything below a sensitive key: strings and numbers become the
		// placeholder; booleans, null and empty strings stay.
		{`{"credentials":{"user":"u","pin":1234,"ok":true,"x":null,"e":"","list":["a",5]}}`,
			`{"credentials":{"user":"[REDACTED]","pin":"[REDACTED]","ok":true,"x":null,"e":"","list":["[REDACTED]","[REDACTED]"]}}`},
		// Free-text values go through the text rules.
		{`{"msg":"login by jane@example.com with Bearer abcdefghijk"}`, `{"msg":"login by [REDACTED] with Bearer [REDACTED]"}`},
		{`{"msg":"AWS_SECRET_ACCESS_KEY=abc region=x"}`, `{"msg":"AWS_SECRET_ACCESS_KEY=[REDACTED] region=x"}`},
		// Escaped key and escaped value.
		{`{"password":"a\"b"}`, `{"password":"[REDACTED]"}`},
		// Unchanged values keep their original bytes, escapes included.
		{`{"note":"café <"}`, `{"note":"café <"}`},
		// Keys are never changed, even when they look like secrets.
		{`{"jane@example.com":1}`, `{"jane@example.com":1}`},
		// Top-level scalars and arrays.
		{`"token=abc"`, `"token=[REDACTED]"`},
		{`[1,"x",{"secret":"s"}]`, `[1,"x",{"secret":"[REDACTED]"}]`},
		{` 42 `, ` 42 `},
		{`[]`, `[]`},
		{`{}`, `{}`},
		// Non-ASCII text stays as is in unchanged values.
		{`{"name":"Grüße 東京"}`, `{"name":"Grüße 東京"}`},
	}
	for _, tc := range cases {
		got, err := ScrubJSON([]byte(tc.in))
		if err != nil {
			t.Errorf("%s: %v", tc.in, err)
			continue
		}
		if string(got) != tc.want {
			t.Errorf("ScrubJSON(%s)\n got  %s\n want %s", tc.in, got, tc.want)
		}
	}
}

func TestScrubJSONRejectsInvalid(t *testing.T) {
	for _, in := range []string{"", "{", `{"a":}`, `{"a":1}{"b":2}`, "password=x", "[1,]", "\xff"} {
		if out, err := ScrubJSON([]byte(in)); !errors.Is(err, ErrInvalidJSON) || out != nil {
			t.Errorf("%q: out=%q err=%v, want ErrInvalidJSON", in, out, err)
		}
	}
}

// sameShape reports whether b has the structure of a: the same object keys,
// array lengths and value kinds, where a string in b may stand for any
// scalar in a (a redacted number becomes a string).
func sameShape(a, b any) error {
	switch av := a.(type) {
	case map[string]any:
		bv, ok := b.(map[string]any)
		if !ok || len(av) != len(bv) {
			return fmt.Errorf("object %v became %v", a, b)
		}
		for k, x := range av {
			y, ok := bv[k]
			if !ok {
				return fmt.Errorf("key %q lost", k)
			}
			if err := sameShape(x, y); err != nil {
				return err
			}
		}
	case []any:
		bv, ok := b.([]any)
		if !ok || len(av) != len(bv) {
			return fmt.Errorf("array %v became %v", a, b)
		}
		for i := range av {
			if err := sameShape(av[i], bv[i]); err != nil {
				return err
			}
		}
	case nil, bool:
		if !reflect.DeepEqual(a, b) {
			return fmt.Errorf("%v became %v", a, b)
		}
	case string:
		if _, ok := b.(string); !ok {
			return fmt.Errorf("string %q became %v", av, b)
		}
	case json.Number:
		switch b.(type) {
		case json.Number, string:
		default:
			return fmt.Errorf("number %v became %v", a, b)
		}
	}
	return nil
}

func decode(t testing.TB, data []byte) any {
	t.Helper()
	d := json.NewDecoder(strings.NewReader(string(data)))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		t.Fatalf("output is not valid JSON: %v\n%s", err, data)
	}
	return v
}

func TestScrubJSONRoundTripKeepsStructure(t *testing.T) {
	in := `{"resource":{"service.name":"api","token_count":12},
 "spans":[{"name":"GET /x","attributes":{"http.url":"/cb?access_token=abc&s=1","db.password":"pw","retries":3}},
          {"name":"call","events":[{"msg":"user jane@example.com"},{"secret":{"nested":[1,{"k":"v"}]}}]}],
 "ok":true,"none":null}`
	out, err := ScrubJSON([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	if err := sameShape(decode(t, []byte(in)), decode(t, out)); err != nil {
		t.Fatalf("structure changed: %v\n%s", err, out)
	}
	for _, leaked := range []string{"access_token=abc", `"pw"`, "jane@example.com", `"v"`} {
		if strings.Contains(string(out), leaked) {
			t.Errorf("%s survived:\n%s", leaked, out)
		}
	}
	again, _ := ScrubJSON(out)
	if string(again) != string(out) {
		t.Fatalf("not idempotent:\n%s\n%s", out, again)
	}
}

func TestAllowKeys(t *testing.T) {
	cfg := DefaultConfig()
	cfg.AllowKeys = []string{"Token_Count", " llm.token.usage ", ""}
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if s.IsSensitiveKey("token_count") || s.IsSensitiveKey("TOKEN_COUNT") || s.IsSensitiveKey("llm.token.usage") {
		t.Fatal("allowed key reported sensitive")
	}
	// Exact match only: similar keys are still sensitive.
	if !s.IsSensitiveKey("token_counts_secret") || !s.IsSensitiveKey("token") {
		t.Fatal("allow-list matched more than the exact key")
	}
	got := s.Scrub("token_count=12 api_token=abc")
	if want := "token_count=12 api_token=[REDACTED]"; got != want {
		t.Fatalf("Scrub: got %q want %q", got, want)
	}
	j, err := s.ScrubJSON([]byte(`{"token_count":12,"token":"t","note":"token_count=5 by a@example.com"}`))
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"token_count":12,"token":"[REDACTED]","note":"token_count=5 by [REDACTED]"}`; string(j) != want {
		t.Fatalf("ScrubJSON: got %s want %s", j, want)
	}
	attrs := s.ScrubAttributes(map[string]string{"token_count": "12", "password": "x"})
	if attrs["token_count"] != "12" || attrs["password"] != DefaultPlaceholder {
		t.Fatalf("ScrubAttributes: %v", attrs)
	}
	// Without the allow-list the default behaviour is unchanged.
	if !defaultScrubber.IsSensitiveKey("token_count") {
		t.Fatal("default config should still treat token_count as sensitive")
	}
}

func TestScrubJSONCustomPlaceholderStaysValid(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Placeholder = `<x\y>`
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	out, err := s.ScrubJSON([]byte(`{"password":"p","n":{"secret":7}}`))
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"password":"<x\\y>","n":{"secret":"<x\\y>"}}`; string(out) != want {
		t.Fatalf("got %s want %s", out, want)
	}
	if !json.Valid(out) {
		t.Fatal("invalid JSON")
	}
}

func FuzzScrubJSON(f *testing.F) {
	for _, s := range []string{
		`{}`, `[]`, `""`, `0`, `{"password":"x"}`, `{"a":[1,{"token":2.5e3}]}`,
		`{"msg":"Bearer abcdefghij jane@example.com"}`, `{"k\"ey":"v\\"}`,
		`[null,true,false,-0.1E+2]`, `{"secret":{"x":["",null]}}`, "\xff", `{"a":`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		out, err := ScrubJSON(data)
		if !json.Valid(data) {
			if err == nil {
				t.Fatalf("invalid input accepted: %q", data)
			}
			return
		}
		if err != nil {
			t.Fatalf("valid input rejected: %q: %v", data, err)
		}
		if !json.Valid(out) {
			t.Fatalf("output not valid JSON:\n in  %q\n out %q", data, out)
		}
		if err := sameShape(decode(t, data), decode(t, out)); err != nil {
			t.Fatalf("structure changed: %v\n in  %q\n out %q", err, data, out)
		}
		again, err := ScrubJSON(out)
		if err != nil || string(again) != string(out) {
			t.Fatalf("not idempotent:\n once  %q\n twice %q", out, again)
		}
		// A secret placed under a sensitive key next to the fuzz value
		// never survives.
		wrapped := []byte(`{"v":` + string(data) + `,"password":"` + canary + `"}`)
		w, err := ScrubJSON(wrapped)
		if err != nil {
			t.Fatalf("wrapped input rejected: %v", err)
		}
		if strings.Count(string(w), canary) > strings.Count(string(data), canary) {
			t.Fatalf("canary survived: %q", w)
		}
	})
}
