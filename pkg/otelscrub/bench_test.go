package otelscrub

import (
	"strings"
	"testing"
)

func BenchmarkScrub1KB(b *testing.B) {
	s, err := New(DefaultConfig())
	if err != nil {
		b.Fatal(err)
	}
	input := strings.Repeat("normal telemetry line without secrets\n", 27)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = s.Scrub(input)
	}
}

func BenchmarkScrub64KB(b *testing.B) {
	s, err := New(DefaultConfig())
	if err != nil {
		b.Fatal(err)
	}
	input := strings.Repeat("normal telemetry line without secrets\n", 1720)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = s.Scrub(input)
	}
}
