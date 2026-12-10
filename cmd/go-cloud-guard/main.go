// Command go-cloud-guard scrubs secrets from telemetry text.
//
//	go-cloud-guard scrub < in.log > out.log
package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/gchaitanyabharath9/go-cloud-guard/pkg/otelscrub"
)

// Version is the release version.
const Version = "0.2.0"

const usage = `usage: go-cloud-guard <command>

commands:
  scrub     read text from stdin, write it to stdout with secrets redacted
  version   print the version
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) != 1 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "scrub":
		if err := scrub(stdin, stdout); err != nil {
			fmt.Fprintf(stderr, "go-cloud-guard: %v\n", err)
			return 1
		}
		return 0
	case "version":
		fmt.Fprintln(stdout, "go-cloud-guard", Version)
		return 0
	case "-h", "--help", "help":
		fmt.Fprint(stdout, usage)
		return 0
	default:
		fmt.Fprintf(stderr, "go-cloud-guard: unknown command %q\n\n%s", args[0], usage)
		return 2
	}
}

// scrub processes input one line at a time, so memory use is bounded by the
// longest line, and preserves line endings exactly.
func scrub(r io.Reader, w io.Writer) error {
	br := bufio.NewReaderSize(r, 64*1024)
	bw := bufio.NewWriter(w)
	for {
		line, err := br.ReadString('\n')
		if len(line) > 0 {
			if _, werr := bw.WriteString(otelscrub.ScrubSpan(line)); werr != nil {
				return werr
			}
		}
		if errors.Is(err, io.EOF) {
			return bw.Flush()
		}
		if err != nil {
			return err
		}
	}
}
