package canon

import (
	"bufio"
	"os"
	"strconv"
	"strings"
	"testing"
)

// All non-ASCII text in this file is written with Go escapes, so the exact
// code points are visible in the source.

func rs(cps ...rune) string { return string(cps) }

func decodeHexSeq(t *testing.T, s string) string {
	t.Helper()
	var sb strings.Builder
	for _, f := range strings.Fields(s) {
		n, err := strconv.ParseUint(f, 16, 32)
		if err != nil {
			t.Fatalf("bad hex %q: %v", f, err)
		}
		sb.WriteRune(rune(n))
	}
	return sb.String()
}

// The oracle file holds input and expected NFC pairs generated from the
// Unicode Character Database (see tools/gen-nfc).
func TestNFCOracle(t *testing.T) {
	f, err := os.Open("testdata/nfc-oracle.tsv")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	n := 0
	for sc.Scan() {
		parts := strings.Split(sc.Text(), "\t")
		if len(parts) != 2 {
			t.Fatalf("bad line %q", sc.Text())
		}
		in, want := decodeHexSeq(t, parts[0]), decodeHexSeq(t, parts[1])
		if got := NFC(in); got != want {
			t.Fatalf("NFC(%q) = %q, want %q", parts[0], got, want)
		}
		if !IsNFC(want) {
			t.Fatalf("IsNFC(%q) false for NFC output", parts[1])
		}
		n++
	}
	if n < 1000 {
		t.Fatalf("oracle too small: %d lines", n)
	}
}

func TestNFCKnownCases(t *testing.T) {
	cases := []struct{ name, in, want string }{
		{"ascii", "plain", "plain"},
		{"e plus acute", "é", "é"},
		{"already composed", "é", "é"},
		{"angstrom sign", "Å", "Å"},
		{"ohm sign", "Ω", "Ω"},
		{"hangul L plus V", "가", "가"},
		{"hangul LV plus T", "각", "각"},
		{"hangul L V T", "각", "각"},
		{"hangul syllable stays", "각", "각"},
		{"mark order dot below acute", "ạ́", "ạ́"},
		{"mark order already sorted", "ạ́", "ạ́"},
		{"excluded devanagari qa", "क़", "क़"},
		{"excluded decomposed form", "क़", "क़"},
		{"singleton han compat", "豈", "豈"},
		{"two marks reorder then compose", rs(0x61, 0x323, 0x300, 0x323), rs(0x1EA1, 0x323, 0x300)},
		{"empty", "", ""},
	}
	for _, c := range cases {
		if got := NFC(c.in); got != c.want {
			t.Errorf("%s: NFC = %+q, want %+q", c.name, got, c.want)
		}
	}
	if IsNFC("é") {
		t.Error("decomposed e acute must not be NFC")
	}
	if !IsNFC("é") {
		t.Error("composed e acute must be NFC")
	}
}

func canonStr(t *testing.T, in string) string {
	t.Helper()
	out, err := CanonicalizeJSON([]byte(in))
	if err != nil {
		t.Fatalf("canonicalize %s: %v", in, err)
	}
	return string(out)
}

func canonCode(t *testing.T, in string) string {
	t.Helper()
	_, err := CanonicalizeJSON([]byte(in))
	if err == nil {
		t.Fatalf("expected failure for %q", in)
	}
	e, ok := err.(*Error)
	if !ok {
		t.Fatalf("unexpected error type %T", err)
	}
	return e.Code
}

func TestCanonicalOutput(t *testing.T) {
	cases := []struct{ in, want string }{
		{`{"b":1,"a":2}`, `{"a":2,"b":1}`},
		{` { "z" : { "b" : 2 , "a" : 1 } } `, `{"z":{"a":1,"b":2}}`},
		{`["b","a"]`, `["b","a"]`},
		{"{\"text\":\"é\"}", "{\"text\":\"é\"}"},
		{"{\"text\":\"é\"}", "{\"text\":\"é\"}"},
		{`{"text":"é"}`, "{\"text\":\"é\"}"},
		{`{"value":9007199254740991}`, `{"value":9007199254740991}`},
		{`{"value":-9007199254740991}`, `{"value":-9007199254740991}`},
		{`{"a":true,"b":false,"c":null}`, `{"a":true,"b":false,"c":null}`},
		{`{"s":"a\"b\\c\/d\n\u0001\u007f"}`, "{\"s\":\"a\\\"b\\\\c/d\\n\\u0001\x7f\"}"},
		{`{"k":"😀"}`, "{\"k\":\"\U0001F600\"}"},
		{"{\"b\":1,\"é\":2,\"a\":3}", "{\"a\":3,\"b\":1,\"é\":2}"},
		{`{"ts":1712448000}`, `{"ts":1712448000}`},
		{`{"s":"\b\f\n\r\t"}`, `{"s":"\b\f\n\r\t"}`},
		{`{"s":"\u001f\u0000"}`, `{"s":"\u001f\u0000"}`},
		{`[]`, `[]`},
		{`{}`, `{}`},
	}
	for _, c := range cases {
		if got := canonStr(t, c.in); got != c.want {
			t.Errorf("canonicalize %q = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestKeyOrderIsByteWise(t *testing.T) {
	// U+FF5E is three bytes starting 0xEF, U+10000 is four bytes starting
	// 0xF0, so byte order puts the BMP key first even though UTF-16 order
	// would put it last.
	got := canonStr(t, "{\"\U00010000\":1,\"～\":2}")
	want := "{\"～\":2,\"\U00010000\":1}"
	if got != want {
		t.Errorf("got %q want %q", got, want)
	}
}

func TestCanonicalErrors(t *testing.T) {
	cases := []struct{ in, code string }{
		{`{"value":1.5}`, CodeFloatNotAllowed},
		{`{"value":1.0}`, CodeFloatNotAllowed},
		{`{"value":1e2}`, CodeFloatNotAllowed},
		{`{"value":-0}`, CodeFloatNotAllowed},
		{`{"value":9007199254740992}`, CodeUnsafeInteger},
		{`{"count":9007199254740993}`, CodeUnsafeInteger},
		{`{"count":-9007199254740992}`, CodeUnsafeInteger},
		{`{"count":123456789012345678901234567890}`, CodeUnsafeInteger},
		{`{"ts":"2026-04-03T12:00:00Z"}`, CodeInvalidTimestamp},
		{`{"ts":1712448000.5}`, CodeInvalidTimestamp},
		{`{"ts":9007199254740993}`, CodeInvalidTimestamp},
		{`{"ts":null}`, CodeInvalidTimestamp},
		{`{"ts":true}`, CodeInvalidTimestamp},
		{`{"a":{"ts":[1]}}`, CodeInvalidTimestamp},
		{`[{"ts":"x"}]`, CodeInvalidTimestamp},
		{`{"x":1.5,"ts":"x"}`, CodeFloatNotAllowed},
		{`{"a":1,"a":2}`, CodeDuplicateKey},
		{"{\"é\":1,\"é\":2}", CodeDuplicateKey},
		{`{"é":1,"é":2}`, CodeDuplicateKey},
		{`{"o":{"a":1,"a":1}}`, CodeDuplicateKey},
		{`{"a":1,`, CodeParseError},
		{`{"a":01}`, CodeParseError},
		{`{"a":+1}`, CodeParseError},
		{`{"a":.5}`, CodeParseError},
		{`{"a":1.}`, CodeParseError},
		{`{'a':1}`, CodeParseError},
		{`{"a":1} x`, CodeParseError},
		{`{"a":"\ud800"}`, CodeInvalidUnicodeText},
		{`{"a":"\udc00"}`, CodeInvalidUnicodeText},
		{`{"a":"\ud800A"}`, CodeInvalidUnicodeText},
		{"{\"a\":\"tab\tinside\"}", CodeParseError},
		{`{"a":"\x"}`, CodeParseError},
		{rs(0xFEFF) + "{}", CodeParseError},
		{"{\"a\":\"\xff\"}", CodeInvalidUTF8},
		{``, CodeParseError},
		{`NaN`, CodeParseError},
		{`Infinity`, CodeParseError},
		{strings.Repeat("[", MaxDepth+2) + strings.Repeat("]", MaxDepth+2), CodeDepthExceeded},
	}
	for _, c := range cases {
		name := c.in
		if len(name) > 40 {
			name = name[:40]
		}
		got := canonCode(t, c.in)
		want := strings.Split(c.code, "|")
		ok := false
		for _, w := range want {
			if got == w {
				ok = true
			}
		}
		if !ok {
			t.Errorf("%q: code %s, want %s", name, got, c.code)
		}
	}
}

func TestTimestampRuleOnlyForExactKey(t *testing.T) {
	if got := canonStr(t, `{"tsx":"a","TS":"b","ts_":"c"}`); got != `{"TS":"b","ts_":"c","tsx":"a"}` {
		t.Errorf("unexpected output %s", got)
	}
}

func TestSHA256Hex(t *testing.T) {
	// SHA-256 of the canonical bytes of {"b":1,"a":2}, from the locked vectors.
	got := SHA256Hex([]byte(canonStr(t, `{"b":1,"a":2}`)))
	if got != "d3626ac30a87e6f7a6428233b3c68299976865fa5508e4267c5415c76af7a772" {
		t.Errorf("hash %s", got)
	}
}

func TestClassifyAndSafeInt(t *testing.T) {
	if n, ok := (Value{Kind: Number, Num: "42"}).SafeInt(); !ok || n != 42 {
		t.Error("42 must be a safe integer")
	}
	if _, ok := (Value{Kind: Number, Num: "42.0"}).SafeInt(); ok {
		t.Error("42.0 must not be a safe integer")
	}
	if _, ok := (Value{Kind: String, Str: "42"}).SafeInt(); ok {
		t.Error("a string is not a safe integer")
	}
	if n, ok := (Value{Kind: Number, Num: "-9007199254740991"}).SafeInt(); !ok || n != -MaxSafeInteger {
		t.Error("lowest safe integer must be accepted")
	}
}
