package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestRunScrub(t *testing.T) {
	in := "AWS_SECRET_ACCESS_KEY=abc\r\nuser=bob\nlast line token=xyz"
	var out, errb bytes.Buffer
	if code := run([]string{"scrub"}, strings.NewReader(in), &out, &errb); code != 0 {
		t.Fatalf("exit %d, stderr %q", code, errb.String())
	}
	want := "AWS_SECRET_ACCESS_KEY=[REDACTED]\r\nuser=bob\nlast line token=[REDACTED]"
	if out.String() != want {
		t.Fatalf("got %q want %q", out.String(), want)
	}
}

func TestRunScrubLongLine(t *testing.T) {
	in := strings.Repeat("x", 300_000) + " password=hunter2\n"
	var out, errb bytes.Buffer
	if code := run([]string{"scrub"}, strings.NewReader(in), &out, &errb); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if strings.Contains(out.String(), "hunter2") || !strings.HasSuffix(out.String(), "password=[REDACTED]\n") {
		t.Fatalf("long line not scrubbed, tail %q", out.String()[out.Len()-40:])
	}
}

func TestRunUsageErrors(t *testing.T) {
	for _, args := range [][]string{nil, {"bogus"}, {"scrub", "extra"}} {
		var out, errb bytes.Buffer
		if code := run(args, strings.NewReader(""), &out, &errb); code != 2 {
			t.Errorf("args %q: exit %d, want 2", args, code)
		}
		if !strings.Contains(errb.String(), "usage:") {
			t.Errorf("args %q: no usage on stderr", args)
		}
	}
}

func TestRunVersion(t *testing.T) {
	var out bytes.Buffer
	if code := run([]string{"version"}, nil, &out, &out); code != 0 || out.String() != "go-telemetry-redact 0.2.0\n" {
		t.Fatalf("exit %d out %q", code, out.String())
	}
}
