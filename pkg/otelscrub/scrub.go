package otelscrub

import "strings"

func ScrubSpan(span string) string {
	out := strings.ReplaceAll(span, "AWS_SECRET_ACCESS_KEY=", "AWS_SECRET_ACCESS_KEY=[REDACTED]")
	if strings.Contains(out, "@") {
		out = strings.ReplaceAll(out, "@", "[AT]")
	}
	return out
}
