package otelscrub

import (
	"encoding/json"
	"testing"
)

// xorshift64 is a fixed-seed generator so the hostile-input run is the same
// on every machine.
type xorshift64 uint64

func (x *xorshift64) next() uint64 {
	v := uint64(*x)
	v ^= v << 13
	v ^= v >> 7
	v ^= v << 17
	*x = xorshift64(v)
	return v
}

var hostileSeeds = []string{
	`{"user":"bob","password":"hunter2","n":[1,2.5e-3,{"api_key":"k"}],"ok":true}`,
	`AWS_SECRET_ACCESS_KEY=abc Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.e30.sig`,
	`{"msg":"jane@example.com AKIAIOSFODNN7EXAMPLE token=\"q\\\"x\""}`,
	`[null,false,"",{"secret":{"x":[-0.0,"é"]}}]`,
	"password: 'unterminated\nkey=value; token=[REDACTED]x",
	"Grüße 東京 secret=値",
}

const hostileAlphabet = "{}[]\":,\\ \t\n=;&@.-_0123456789eEtrufalsn" + "AKIABearer" + "\xff\xc3"

func mutate(rng *xorshift64, seed string) []byte {
	b := []byte(seed)
	for n := int(rng.next()%6) + 1; n > 0; n-- {
		pos := 0
		if len(b) > 0 {
			pos = int(rng.next() % uint64(len(b)))
		}
		ch := hostileAlphabet[rng.next()%uint64(len(hostileAlphabet))]
		switch rng.next() % 4 {
		case 0: // insert
			b = append(b[:pos], append([]byte{ch}, b[pos:]...)...)
		case 1: // delete
			if len(b) > 0 {
				b = append(b[:pos], b[pos+1:]...)
			}
		case 2: // replace
			if len(b) > 0 {
				b[pos] = ch
			}
		case 3: // random byte
			if len(b) > 0 {
				b[pos] = byte(rng.next())
			}
		}
	}
	return b
}

// TestHostileInputs feeds 10,000 mutated inputs to every entry point and
// checks: no panic, text scrubbing is idempotent, valid JSON stays valid
// JSON with the same structure, invalid JSON is rejected, and sensitive
// attribute values are always replaced.
func TestHostileInputs(t *testing.T) {
	rng := xorshift64(0x2545F4914F6CDD1D)
	validJSON := 0
	for i := 0; i < 10000; i++ {
		in := mutate(&rng, hostileSeeds[i%len(hostileSeeds)])
		s := string(in)

		once := ScrubSpan(s)
		if ScrubSpan(once) != once {
			t.Fatalf("input %d: ScrubSpan not idempotent for %q", i, s)
		}

		out, err := ScrubJSON(in)
		if json.Valid(in) {
			validJSON++
			if err != nil || !json.Valid(out) {
				t.Fatalf("input %d: valid JSON %q gave %q, %v", i, in, out, err)
			}
			if err := sameShape(decode(t, in), decode(t, out)); err != nil {
				t.Fatalf("input %d: %v\n in  %q\n out %q", i, err, in, out)
			}
			if again, _ := ScrubJSON(out); string(again) != string(out) {
				t.Fatalf("input %d: ScrubJSON not idempotent", i)
			}
		} else if err == nil {
			t.Fatalf("input %d: invalid JSON %q accepted", i, in)
		}

		attrs := ScrubAttributes(map[string]string{s: "v", "password": s, "note": s})
		if s != "" && attrs["password"] != DefaultPlaceholder {
			t.Fatalf("input %d: password attribute became %q", i, attrs["password"])
		}
		_ = defaultScrubber.IsSensitiveKey(s)
	}
	// The mutator must still produce a fair share of valid JSON, or the
	// structural checks above are not being exercised.
	if validJSON < 500 {
		t.Fatalf("only %d of 10000 mutated inputs were valid JSON", validJSON)
	}
	t.Logf("%d of 10000 mutated inputs were valid JSON", validJSON)
}
