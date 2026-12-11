package otelscrub

import (
	"reflect"
	"strings"
	"testing"
)

func TestScrubSpanTable(t *testing.T) {
	long := strings.Repeat("a", 1<<20)
	tests := []struct {
		name string
		in   string
		want string
	}{
		// The original bug: value survived after the placeholder.
		{"bug: aws secret value", "AWS_SECRET_ACCESS_KEY=abc", "AWS_SECRET_ACCESS_KEY=[REDACTED]"},
		{"bug: buggy output is re-scrubbed", "AWS_SECRET_ACCESS_KEY=[REDACTED]abc", "AWS_SECRET_ACCESS_KEY=[REDACTED]"},
		{"lower-case key", "aws_secret_access_key=abc next", "aws_secret_access_key=[REDACTED] next"},
		{"colon form", "password: hunter2 user=bob", "password: [REDACTED] user=bob"},
		{"spaces around equals", "db_password = hunter2;x=1", "db_password = [REDACTED];x=1"},
		{"json string", `{"password":"hunter2","user":"bob"}`, `{"password":"[REDACTED]","user":"bob"}`},
		{"json with spaces and number", `{"apiKey" : 12345, "n": 1}`, `{"apiKey" : [REDACTED], "n": 1}`},
		{"json escaped quote in value", `{"client_secret":"a\"b c","k":"v"}`, `{"client_secret":"[REDACTED]","k":"v"}`},
		{"query string ends at ampersand", "GET /cb?access_token=abc123&state=xyz", "GET /cb?access_token=[REDACTED]&state=xyz"},
		{"comma terminator", "token=abc,user=bob", "token=[REDACTED],user=bob"},
		{"authorization header keeps scheme", "Authorization: Bearer abc", "Authorization: Bearer [REDACTED]"},
		{"basic auth", "authorization: Basic dXNlcjpwYXNz", "authorization: Basic [REDACTED]"},
		{"bare bearer token", "sent header bearer eyJhbGciOiJIUzI1NiJ9.e30.sig ok", "sent header bearer [REDACTED] ok"},
		{"aws access key id", "key AKIAIOSFODNN7EXAMPLE used", "key [REDACTED] used"},
		{"aws temp key id", "ASIAABCDEFGHIJKLMNOP", "[REDACTED]"},
		{"email whole address", "login by jane.doe+x@mail.example.co.uk failed", "login by [REDACTED] failed"},
		{"unicode around secret", "пароль ✓ password=秘密ключ 終わり", "пароль ✓ password=[REDACTED] 終わり"},
		{"unicode value stops at ideographic space", "token=日本\u3000rest", "token=[REDACTED]\u3000rest"},
		{"already redacted is unchanged", `password=[REDACTED] "token":"[REDACTED]" Bearer [REDACTED]`, `password=[REDACTED] "token":"[REDACTED]" Bearer [REDACTED]`},
		{"unterminated quote redacts to end of line", "secret=\"abc def\nnext=1", "secret=\"[REDACTED]\nnext=1"},
		{"empty value untouched", "password= ", "password= "},
		{"very long line", "x " + long + " api_key=" + long + " y", "x " + long + " api_key=[REDACTED] y"},
		// False-positive guards: must be byte-for-byte unchanged.
		{"guard: secretary", "secretary=bob tokenizer=bpe passwordless=true", "secretary=bob tokenizer=bpe passwordless=true"},
		{"guard: url and time", "see https://example.com/docs at 12:30, user=alice", "see https://example.com/docs at 12:30, user=alice"},
		{"guard: prose bearer", "the bearer of bad news", "the bearer of bad news"},
		{"guard: short AKIA", "AKIA123 and XAKIAIOSFODNN7EXAMPLE", "AKIA123 and XAKIAIOSFODNN7EXAMPLE"},
		{"guard: at sign without domain", "ping @channel or user@localhost", "ping @channel or user@localhost"},
		{"guard: empty", "", ""},
		{
			"pem rsa private key",
			"-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAtestfakekeybody\nline2fakekeybody\n-----END RSA PRIVATE KEY-----",
			"-----BEGIN RSA PRIVATE KEY-----\n[REDACTED]\n-----END RSA PRIVATE KEY-----",
		},
		{
			"pem ec private key",
			"-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEIFakeECKeyBodyLine1\nLine2\n-----END EC PRIVATE KEY-----",
			"-----BEGIN EC PRIVATE KEY-----\n[REDACTED]\n-----END EC PRIVATE KEY-----",
		},
		{
			"pem pkcs8 private key",
			"-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw\n-----END PRIVATE KEY-----",
			"-----BEGIN PRIVATE KEY-----\n[REDACTED]\n-----END PRIVATE KEY-----",
		},
		{
			"pem encrypted private key",
			"-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIFHDBOBgkqhkiG9w0BBQ0wQTApBgkqhkiG9w0BBQwwHAQ\n-----END ENCRYPTED PRIVATE KEY-----",
			"-----BEGIN ENCRYPTED PRIVATE KEY-----\n[REDACTED]\n-----END ENCRYPTED PRIVATE KEY-----",
		},
		{
			"pem openssh crlf",
			"-----BEGIN OPENSSH PRIVATE KEY-----\r\nb3BlbnNzaC1rZXk\r\n-----END OPENSSH PRIVATE KEY-----",
			"-----BEGIN OPENSSH PRIVATE KEY-----\r\n[REDACTED]\r\n-----END OPENSSH PRIVATE KEY-----",
		},
		{
			"pem escaped newlines in a JSON log line",
			`{"msg":"-----BEGIN PRIVATE KEY-----\nMIIEvQIBADAN\n-----END PRIVATE KEY-----"}`,
			`{"msg":"-----BEGIN PRIVATE KEY-----\n[REDACTED]\n-----END PRIVATE KEY-----"}`,
		},
		{
			"pem truncated block (no END line)",
			"key -----BEGIN PRIVATE KEY-----\nMIIEvQIBADAN\nMIIEvQ...",
			"key -----BEGIN PRIVATE KEY-----\n[REDACTED]",
		},
		{
			"pem one-line block",
			"-----BEGIN RSA PRIVATE KEY-----MIIEowIBAAKC-----END RSA PRIVATE KEY----- tail",
			"-----BEGIN RSA PRIVATE KEY-----[REDACTED]-----END RSA PRIVATE KEY----- tail",
		},
		{
			"pem two blocks",
			"a -----BEGIN PRIVATE KEY-----\nAAA\n-----END PRIVATE KEY----- b -----BEGIN EC PRIVATE KEY-----\nBBB\n-----END EC PRIVATE KEY----- c",
			"a -----BEGIN PRIVATE KEY-----\n[REDACTED]\n-----END PRIVATE KEY----- b -----BEGIN EC PRIVATE KEY-----\n[REDACTED]\n-----END EC PRIVATE KEY----- c",
		},
		{"guard: public key untouched", "-----BEGIN PUBLIC KEY-----\nMFkw\n-----END PUBLIC KEY-----", "-----BEGIN PUBLIC KEY-----\nMFkw\n-----END PUBLIC KEY-----"},
		{"guard: certificate untouched", "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----", "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"},
		// pwd key tests (issue #6).
		{"pwd key redacted", "db_pwd=hunter2 user=bob", "db_pwd=[REDACTED] user=bob"},
		{"PWD uppercase redacted", "PWD=secret123 next=1", "PWD=[REDACTED] next=1"},
		{"user_pwd with underscore", "user_pwd=mypass auth=ok", "user_pwd=[REDACTED] auth=ok"},
		{"json pwd field", `{"pwd":"secret","user":"alice"}`, `{"pwd":"[REDACTED]","user":"alice"}`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := ScrubSpan(tc.in)
			if got != tc.want {
				if len(got) > 200 || len(tc.want) > 200 {
					t.Fatalf("mismatch (len got=%d want=%d)", len(got), len(tc.want))
				}
				t.Fatalf("ScrubSpan(%q)\n got  %q\n want %q", tc.in, got, tc.want)
			}
			if again := ScrubSpan(got); again != got {
				t.Fatalf("not idempotent: %q -> %q", got, again)
			}
		})
	}
}

func TestIsSensitiveKey(t *testing.T) {
	s := defaultScrubber
	for _, k := range []string{"AWS_SECRET_ACCESS_KEY", "clientSecret", "x-api-key", "API_KEY", "csrf_token", "Proxy-Authorization", "PASSWORD", "my.private_key", "GITHUB_TOKEN", "db_pwd", "PWD", "user_pwd"} {
		if !s.IsSensitiveKey(k) {
			t.Errorf("%q should be sensitive", k)
		}
	}
	for _, k := range []string{"secretary", "tokenizer", "passwordless", "user", "AWS_ACCESS_KEY_ID", "author", ""} {
		if s.IsSensitiveKey(k) {
			t.Errorf("%q should not be sensitive", k)
		}
	}
}

func TestScrubAttributes(t *testing.T) {
	in := map[string]string{
		"http.request.header.authorization": "Bearer abc",
		"db.password":                       "hunter2",
		"empty_token":                       "",
		"http.url":                          "https://x.test/?token=abc&q=1",
		"user":                              "bob@example.com",
		"service.name":                      "checkout",
	}
	want := map[string]string{
		"http.request.header.authorization": "[REDACTED]",
		"db.password":                       "[REDACTED]",
		"empty_token":                       "",
		"http.url":                          "https://x.test/?token=[REDACTED]&q=1",
		"user":                              "[REDACTED]",
		"service.name":                      "checkout",
	}
	got := ScrubAttributes(in)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v\nwant %v", got, want)
	}
	if in["db.password"] != "hunter2" {
		t.Fatal("input map was modified")
	}
	if ScrubAttributes(nil) != nil {
		t.Fatal("nil map should return nil")
	}
}

func TestConfig(t *testing.T) {
	for _, p := range []string{"", "a b", "x=y", "@", `"q"`} {
		cfg := DefaultConfig()
		cfg.Placeholder = p
		if _, err := New(cfg); err == nil {
			t.Errorf("placeholder %q should be rejected", p)
		}
	}

	cfg := DefaultConfig()
	cfg.Placeholder = "***"
	cfg.Emails = false
	cfg.SensitiveKeyWords = []string{"PIN"}
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	got := s.Scrub("card_pin=1234 password=x a@b.example")
	want := "card_pin=*** password=x a@b.example"
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}

	// DefaultConfig must return an independent copy of the key words.
	c := DefaultConfig()
	c.SensitiveKeyWords[0] = "changed"
	if DefaultSensitiveKeyWords[0] == "changed" {
		t.Fatal("DefaultConfig shares the package slice")
	}
}

func TestPEMPrivateKeysCanBeDisabled(t *testing.T) {
	cfg := DefaultConfig()
	cfg.PEMPrivateKeys = false
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	in := "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADAN\n-----END PRIVATE KEY-----"
	if got := s.Scrub(in); got != in {
		t.Fatalf("PEMPrivateKeys=false still redacted: %q", got)
	}
}
