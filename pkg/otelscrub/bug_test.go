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
