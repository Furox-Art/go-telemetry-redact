package otelscrub

import (
	"strings"
	"testing"
)

const canary = "fuzzCanary9f3kQ"

func FuzzScrubSpan(f *testing.F) {
	for _, s := range []string{
		"", "AWS_SECRET_ACCESS_KEY=abc", `{"password":"a\"b"}`, "Authorization: Bearer x",
		"token=[REDACTED]abc", "a@b.co", "AKIAIOSFODNN7EXAMPLE", "secret=\"unterminated",
		"x=password=y", "пароль=秘密", "bearer abcdefghij", "key: 'v'", "\xff\xfe=token",
		"-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw\n-----END PRIVATE KEY-----",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		once := ScrubSpan(s)
		if twice := ScrubSpan(once); twice != once {
			t.Fatalf("not idempotent:\n in    %q\n once  %q\n twice %q", s, once, twice)
		}
		if strings.Contains(s, canary) {
			return
		}
		// Known secrets placed on their own lines must never survive,
		// whatever surrounds them.
		for _, secretLine := range []string{
			"AWS_SECRET_ACCESS_KEY=" + canary,
			`"password": "` + canary + `"`,
			"Authorization: Bearer " + canary,
			canary + "@example.com",
		} {
			out := ScrubSpan(s + "\n" + secretLine + "\n" + s)
			if strings.Contains(out, canary) {
				t.Fatalf("secret survived for prefix %q line %q:\n%q", s, secretLine, out)
			}
		}
		out := ScrubSpan(s + "\nAKIA" + "ABCDEFGHIJKLMNOP" + "\n" + s)
		if strings.Contains(out, "AKIAABCDEFGHIJKLMNOP") {
			t.Fatalf("AWS key id survived: %q", out)
		}
	})
}
