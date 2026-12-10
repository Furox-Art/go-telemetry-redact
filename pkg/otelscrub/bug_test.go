package otelscrub

import (
	"strings"
	"testing"
)

// Regression: the value after AWS_SECRET_ACCESS_KEY= used to survive as
// "AWS_SECRET_ACCESS_KEY=[REDACTED]abc".
func TestScrubSpanRedactsAWSSecretValue(t *testing.T) {
	got := ScrubSpan("AWS_SECRET_ACCESS_KEY=abc")
	if strings.Contains(got, "abc") {
		t.Fatalf("secret value survived: %q", got)
	}
	if got != "AWS_SECRET_ACCESS_KEY=[REDACTED]" {
		t.Fatalf("got %q, want %q", got, "AWS_SECRET_ACCESS_KEY=[REDACTED]")
	}
}

// Regression (found by FuzzScrubJSONLines): an unterminated quoted value
// swallowed the '\r' of a CRLF line ending, turning CRLF into LF.
func TestUnterminatedQuoteKeepsCRLF(t *testing.T) {
	for in, want := range map[string]string{
		"secret=\"abc\r\nnext":  "secret=\"[REDACTED]\r\nnext",
		"pAsswd :\"\r":          "pAsswd :\"\r",
		"token='x y\r\nz=1\r\n": "token='[REDACTED]\r\nz=1\r\n",
	} {
		if got := ScrubSpan(in); got != want {
			t.Errorf("ScrubSpan(%q) = %q, want %q", in, got, want)
		}
	}
}

// A backslash just before the line ending must not carry an unterminated
// quoted value onto the next line.
func TestUnterminatedQuoteBackslashAtLineEnd(t *testing.T) {
	in := "secret=\"abc\\\nuser=bob"
	if got, want := ScrubSpan(in), "secret=\"[REDACTED]\nuser=bob"; got != want {
		t.Fatalf("ScrubSpan(%q) = %q, want %q", in, got, want)
	}
}
