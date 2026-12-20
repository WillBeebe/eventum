package contract

import (
	"bytes"
	"strings"
	"testing"
)

func TestCanonicalizeJSON_RFC8785UTF16Order(t *testing.T) {
	// RFC 8785 §3.2.3 sorting test vector:
	// UTF-16 code-unit order places U+1F600 (0xD83D 0xDE00) BEFORE U+FB33 (0xFB33),
	// whereas UTF-8 byte order would place U+FB33 before U+1F600.
	input := `{
		"\ufb33": "hebrew",
		"\ud83d\ude00": "emoji",
		"\u20ac": "euro",
		"\u00f6": "umlaut",
		"\u0080": "ctrl",
		"a": "alpha",
		"1": "one",
		"\r": "cr"
	}`
	got, err := CanonicalizeJSON([]byte(input))
	if err != nil {
		t.Fatalf("CanonicalizeJSON failed: %v", err)
	}
	want := `{"\r":"cr","1":"one","a":"alpha","` + "\u0080" + `":"ctrl","ö":"umlaut","€":"euro","😀":"emoji","דּ":"hebrew"}`
	if string(got) != want {
		t.Fatalf("RFC 8785 UTF-16 sort mismatch:\n got: %s\nwant: %s", string(got), want)
	}
}

func TestCanonicalizeJSON_EscapesAndLiterals(t *testing.T) {
	// RFC 8785 §3.2.2.2: '/' and '<', '>', '&' are NOT escaped; control chars
	// U+0000..U+001F use short escapes or lowercase \u00xx; -0 normalizes to 0.
	input := `{"z":"a/b<c>&d","ctrl":"\u0000\u0001\b\f\n\r\t\u001f","negzero":-0,"safe_max":9007199254740991,"safe_min":-9007199254740991,"arr":[3,1,2]}`
	got, err := CanonicalizeJSON([]byte(input))
	if err != nil {
		t.Fatalf("CanonicalizeJSON failed: %v", err)
	}
	want := `{"arr":[3,1,2],"ctrl":"\u0000\u0001\b\f\n\r\t\u001f","negzero":0,"safe_max":9007199254740991,"safe_min":-9007199254740991,"z":"a/b<c>&d"}`
	if string(got) != want {
		t.Fatalf("escape/literal canonicalization mismatch:\n got: %s\nwant: %s", string(got), want)
	}
}

func TestCanonicalizeJSON_StrictRejections(t *testing.T) {
	// Build depth 16 (allowed) and depth 17 (rejected).
	depth16 := strings.Repeat("[", 16) + strings.Repeat("]", 16)
	depth17 := strings.Repeat("[", 17) + strings.Repeat("]", 17)

	if _, err := CanonicalizeJSON([]byte(depth16)); err != nil {
		t.Fatalf("depth 16 should succeed, got: %v", err)
	}

	// Build exact 64 KiB payload (allowed) and 64 KiB + 1 byte (rejected).
	exact64K := `{"k":"` + strings.Repeat("a", MaxEnvelopeBytes-8) + `"}`
	if len(exact64K) != MaxEnvelopeBytes {
		t.Fatalf("setup bug: len=%d, want %d", len(exact64K), MaxEnvelopeBytes)
	}
	if _, err := CanonicalizeJSON([]byte(exact64K)); err != nil {
		t.Fatalf("exact 64 KiB payload should succeed, got: %v", err)
	}
	over64K := `{"k":"` + strings.Repeat("a", MaxEnvelopeBytes-7) + `"}`

	cases := []struct {
		name   string
		raw    []byte
		reason ReasonCode
	}{
		{"empty", []byte("   "), ReasonInvalidJSON},
		{"duplicate_top_key", []byte(`{"a":1,"a":2}`), ReasonDuplicateKey},
		{"duplicate_nested_key", []byte(`{"a":{"x":1,"x":1}}`), ReasonDuplicateKey},
		{"duplicate_escaped_key", []byte(`{"a":1,"\u0061":2}`), ReasonDuplicateKey},
		{"float_fraction", []byte(`{"n":1.5}`), ReasonFloatNotAllowed},
		{"float_dot_zero", []byte(`{"n":1.0}`), ReasonFloatNotAllowed},
		{"float_exponent", []byte(`{"n":1e2}`), ReasonFloatNotAllowed},
		{"int_above_safe", []byte(`{"n":9007199254740992}`), ReasonIntOutOfRange},
		{"int_below_safe", []byte(`{"n":-9007199254740992}`), ReasonIntOutOfRange},
		{"leading_zero", []byte(`{"n":01}`), ReasonInvalidJSON},
		{"invalid_utf8", []byte{'"', 0xff, 0xfe, '"'}, ReasonInvalidUTF8},
		{"lone_high_surrogate", []byte(`{"s":"\ud800"}`), ReasonInvalidUTF8},
		{"lone_low_surrogate", []byte(`{"s":"\udc00"}`), ReasonInvalidUTF8},
		{"bad_surrogate_pair", []byte(`{"s":"\ud800\u0041"}`), ReasonInvalidUTF8},
		{"trailing_data", []byte(`{"a":1}{"b":2}`), ReasonTrailingData},
		{"trailing_garbage", []byte(`{"a":1} junk`), ReasonTrailingData},
		{"nesting_17", []byte(depth17), ReasonNestingTooDeep},
		{"over_64kib", []byte(over64K), ReasonEnvelopeTooLarge},
		{"unescaped_control", []byte("{\"s\":\"a\nb\"}"), ReasonInvalidJSON},
		{"trailing_comma", []byte(`{"a":1,}`), ReasonInvalidJSON},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := CanonicalizeJSON(tc.raw)
			if err == nil {
				t.Fatalf("expected error (%s), got nil", tc.reason)
			}
			if !IsKind(err, ErrKindInvalid) {
				t.Fatalf("expected ErrKindInvalid, got %q (%v)", ErrorKindOf(err), err)
			}
			if !IsReason(err, tc.reason) {
				t.Fatalf("expected reason %q, got %q (%v)", tc.reason, ReasonOf(err), err)
			}
		})
	}
}

func TestCanonicalizeValue_RejectsFloatAndInvalidUTF8(t *testing.T) {
	if _, err := CanonicalizeValue(map[string]any{"x": 1.25}); !IsReason(err, ReasonFloatNotAllowed) {
		t.Fatalf("expected float rejection, got %v", err)
	}
	if _, err := CanonicalizeValue(string([]byte{0xff, 0xfe})); !IsReason(err, ReasonInvalidUTF8) {
		t.Fatalf("expected utf8 rejection, got %v", err)
	}
	if _, err := CanonicalizeValue(int64(MaxSafeInt + 1)); !IsReason(err, ReasonIntOutOfRange) {
		t.Fatalf("expected int out of range rejection, got %v", err)
	}
}

func FuzzCanonicalizeJSON(f *testing.F) {
	seeds := [][]byte{
		[]byte(`{"b":1,"a":2}`),
		[]byte(`["event","demo","builds","b42"]`),
		[]byte(`{"€":"café","😀":true,"דּ":null}`),
		[]byte(`{"a":1,"a":2}`),
		[]byte(`{"n":1.0}`),
		[]byte(`{"s":"\ud83d\ude00"}`),
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		out1, err := CanonicalizeJSON(data)
		if err != nil {
			return
		}
		// Canonicalization must be strictly idempotent.
		out2, err := CanonicalizeJSON(out1)
		if err != nil {
			t.Fatalf("canonical output failed re-parse: %v (canon=%q)", err, string(out1))
		}
		if !bytes.Equal(out1, out2) {
			t.Fatalf("canonicalization not idempotent:\nout1=%q\nout2=%q", string(out1), string(out2))
		}
	})
}
