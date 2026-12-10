package otelscrub_test

import (
	"fmt"

	"github.com/gchaitanyabharath9/go-telemetry-redact/pkg/otelscrub"
)

func ExampleScrubSpan() {
	fmt.Println(otelscrub.ScrubSpan("AWS_SECRET_ACCESS_KEY=abc region=eu-west-1"))
	fmt.Println(otelscrub.ScrubSpan("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.e30.sig"))
	fmt.Println(otelscrub.ScrubSpan("key AKIAIOSFODNN7EXAMPLE used by jane@example.com"))
	// Output:
	// AWS_SECRET_ACCESS_KEY=[REDACTED] region=eu-west-1
	// Authorization: Bearer [REDACTED]
	// key [REDACTED] used by [REDACTED]
}

func ExampleScrubJSON() {
	out, err := otelscrub.ScrubJSON([]byte(`{"user":"bob","auth":{"password":"hunter2","pin":1234},"msg":"by jane@example.com"}`))
	if err != nil {
		panic(err)
	}
	fmt.Println(string(out))
	// Output:
	// {"user":"bob","auth":{"password":"[REDACTED]","pin":1234},"msg":"by [REDACTED]"}
}

func ExampleScrubAttributes() {
	attrs := otelscrub.ScrubAttributes(map[string]string{
		"db.password": "hunter2",
		"http.url":    "/cb?access_token=abc&state=xyz",
	})
	fmt.Println(attrs["db.password"])
	fmt.Println(attrs["http.url"])
	// Output:
	// [REDACTED]
	// /cb?access_token=[REDACTED]&state=xyz
}

func ExampleNew() {
	cfg := otelscrub.DefaultConfig()
	cfg.AllowKeys = []string{"token_count"}
	cfg.Placeholder = "***"
	s, err := otelscrub.New(cfg)
	if err != nil {
		panic(err)
	}
	fmt.Println(s.Scrub("token_count=12 api_token=abc"))
	// Output:
	// token_count=12 api_token=***
}
