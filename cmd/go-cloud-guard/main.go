package main

import (
	"fmt"
	"github.com/gchaitanyabharath9/go-cloud-guard/pkg/otelscrub"
)

func main() {
	fmt.Println(otelscrub.ScrubSpan("otel_span ok"))
}
