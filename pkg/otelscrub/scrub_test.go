package otelscrub

import "testing"

func TestScrubSpan(t *testing.T) {
	got := ScrubSpan("AWS_SECRET_ACCESS_KEY=secret123 user@example.com")
	if got == "AWS_SECRET_ACCESS_KEY=secret123 user@example.com" {
		t.Fatal("expected PII/secret to be scrubbed")
	}
}
