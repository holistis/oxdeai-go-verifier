// Package canon implements canonicalization-v1: a deterministic, minified,
// UTF-8 JSON serialization used for hashes and signature preimages.
package canon

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"
)

// Canonicalize applies the serialization rules of canonicalization-v1
// section 6 to v and returns the canonical bytes.
func Canonicalize(v Value) ([]byte, error) {
	if err := validate(v, 0); err != nil {
		return nil, err
	}
	var sb strings.Builder
	if err := write(&sb, v, 0); err != nil {
		return nil, err
	}
	return []byte(sb.String()), nil
}

// validate walks v in document order and reports the first violation of the
// input rules: duplicate keys (also after NFC), the integer-only timestamp
// rule for the key "ts", floats and unsafe integers.
func validate(v Value, depth int) error {
	if depth > MaxDepth {
		return fail(CodeDepthExceeded)
	}
	switch v.Kind {
	case Number:
		switch class, _ := Classify(v.Num); class {
		case NumFloat:
			return fail(CodeFloatNotAllowed)
		case NumUnsafeInteger:
			return fail(CodeUnsafeInteger)
		}
	case Array:
		for _, el := range v.Arr {
			if err := validate(el, depth+1); err != nil {
				return err
			}
		}
	case Object:
		seen := make(map[string]bool, len(v.Members))
		for _, m := range v.Members {
			k := NFC(m.Key)
			if seen[k] {
				return fail(CodeDuplicateKey)
			}
			seen[k] = true
		}
		for _, m := range v.Members {
			if NFC(m.Key) == "ts" {
				if _, ok := m.Val.SafeInt(); !ok {
					return fail(CodeInvalidTimestamp)
				}
			}
			if err := validate(m.Val, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

// CanonicalizeJSON parses data strictly and canonicalizes it.
func CanonicalizeJSON(data []byte) ([]byte, error) {
	v, err := Parse(data)
	if err != nil {
		return nil, err
	}
	return Canonicalize(v)
}

// SHA256Hex returns the lowercase hex SHA-256 of b.
func SHA256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func write(sb *strings.Builder, v Value, depth int) error {
	if depth > MaxDepth {
		return fail(CodeDepthExceeded)
	}
	switch v.Kind {
	case Null:
		sb.WriteString("null")
	case Bool:
		if v.Bool {
			sb.WriteString("true")
		} else {
			sb.WriteString("false")
		}
	case Number:
		class, n := Classify(v.Num)
		switch class {
		case NumFloat:
			return fail(CodeFloatNotAllowed)
		case NumUnsafeInteger:
			return fail(CodeUnsafeInteger)
		}
		sb.WriteString(itoa(n))
	case String:
		writeString(sb, NFC(v.Str))
	case Array:
		sb.WriteByte('[')
		for i, el := range v.Arr {
			if i > 0 {
				sb.WriteByte(',')
			}
			if err := write(sb, el, depth+1); err != nil {
				return err
			}
		}
		sb.WriteByte(']')
	case Object:
		return writeObject(sb, v, depth)
	default:
		return fail(CodeUnsupportedType)
	}
	return nil
}

type keyed struct {
	key string
	val Value
}

func writeObject(sb *strings.Builder, v Value, depth int) error {
	// Keys are normalized and sorted by byte order. validate has already
	// rejected duplicates, so the order is total.
	items := make([]keyed, 0, len(v.Members))
	for _, m := range v.Members {
		items = append(items, keyed{NFC(m.Key), m.Val})
	}
	sort.Slice(items, func(a, b int) bool { return items[a].key < items[b].key })
	sb.WriteByte('{')
	for i, it := range items {
		if i > 0 {
			sb.WriteByte(',')
		}
		writeString(sb, it.key)
		sb.WriteByte(':')
		if err := write(sb, it.val, depth+1); err != nil {
			return err
		}
	}
	sb.WriteByte('}')
	return nil
}

func itoa(n int64) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	var buf [24]byte
	i := len(buf)
	u := uint64(n)
	if neg {
		u = uint64(-n)
	}
	for u > 0 {
		i--
		buf[i] = byte('0' + u%10)
		u /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

const hexDigits = "0123456789abcdef"

// writeString emits a JSON string with the minimal escapes of RFC 8259:
// quote, backslash and control characters. Everything else is raw UTF-8.
func writeString(sb *strings.Builder, s string) {
	sb.WriteByte('"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '"':
			sb.WriteString(`\"`)
		case '\\':
			sb.WriteString(`\\`)
		case '\b':
			sb.WriteString(`\b`)
		case '\f':
			sb.WriteString(`\f`)
		case '\n':
			sb.WriteString(`\n`)
		case '\r':
			sb.WriteString(`\r`)
		case '\t':
			sb.WriteString(`\t`)
		default:
			if c < 0x20 {
				sb.WriteString(`\u00`)
				sb.WriteByte(hexDigits[c>>4])
				sb.WriteByte(hexDigits[c&0xF])
			} else {
				sb.WriteByte(c)
			}
		}
	}
	sb.WriteByte('"')
}
