package canon

import (
	"strconv"
	"unicode/utf8"
)

// Kind is the JSON type of a Value.
type Kind int

const (
	Null Kind = iota
	Bool
	Number
	String
	Array
	Object
)

// Member is one key and value of a JSON object, in document order.
type Member struct {
	Key string
	Val Value
}

// Value is a parsed JSON value. Numbers keep their literal text so that no
// precision is lost before the integer rules of the spec are applied.
type Value struct {
	Kind    Kind
	Bool    bool
	Num     string
	Str     string
	Arr     []Value
	Members []Member
}

// Error codes. The first six are registered by canonicalization-v1.md
// section 7. The others are local codes for inputs that cannot be parsed.
const (
	CodeFloatNotAllowed    = "FLOAT_NOT_ALLOWED"
	CodeUnsafeInteger      = "UNSAFE_INTEGER_NUMBER"
	CodeDuplicateKey       = "DUPLICATE_KEY"
	CodeInvalidTimestamp   = "INVALID_TIMESTAMP"
	CodeUnsupportedType    = "UNSUPPORTED_TYPE"
	CodeKeyResolution      = "KEY_RESOLUTION_FAILED"
	CodeInvalidUTF8        = "INVALID_UTF8"
	CodeParseError         = "PARSE_ERROR"
	CodeDepthExceeded      = "DEPTH_EXCEEDED"
	CodeInvalidUnicodeText = "INVALID_UNICODE"
)

// Error is a canonicalization or parsing failure with a stable code.
type Error struct {
	Code string
}

func (e *Error) Error() string { return "canonicalization failed: " + e.Code }

func fail(code string) error { return &Error{Code: code} }

// MaxDepth bounds nesting so hostile input cannot exhaust the stack.
const MaxDepth = 256

type parser struct {
	b   []byte
	pos int
}

// Parse reads exactly one JSON text (RFC 8259). It is strict: invalid UTF-8,
// a byte order mark, trailing data, control characters in strings, lone
// surrogate escapes and duplicate keys all fail.
func Parse(data []byte) (Value, error) {
	if !utf8.Valid(data) {
		return Value{}, fail(CodeInvalidUTF8)
	}
	p := &parser{b: data}
	p.skipWS()
	v, err := p.value(0)
	if err != nil {
		return Value{}, err
	}
	p.skipWS()
	if p.pos != len(p.b) {
		return Value{}, fail(CodeParseError)
	}
	return v, nil
}

func (p *parser) skipWS() {
	for p.pos < len(p.b) {
		switch p.b[p.pos] {
		case ' ', '\t', '\n', '\r':
			p.pos++
		default:
			return
		}
	}
}

func (p *parser) value(depth int) (Value, error) {
	if depth > MaxDepth {
		return Value{}, fail(CodeDepthExceeded)
	}
	if p.pos >= len(p.b) {
		return Value{}, fail(CodeParseError)
	}
	switch c := p.b[p.pos]; {
	case c == '{':
		return p.object(depth)
	case c == '[':
		return p.array(depth)
	case c == '"':
		s, err := p.str()
		if err != nil {
			return Value{}, err
		}
		return Value{Kind: String, Str: s}, nil
	case c == 't':
		return p.literal("true", Value{Kind: Bool, Bool: true})
	case c == 'f':
		return p.literal("false", Value{Kind: Bool})
	case c == 'n':
		return p.literal("null", Value{Kind: Null})
	case c == '-' || (c >= '0' && c <= '9'):
		return p.number()
	}
	return Value{}, fail(CodeParseError)
}

func (p *parser) literal(word string, v Value) (Value, error) {
	if len(p.b)-p.pos >= len(word) && string(p.b[p.pos:p.pos+len(word)]) == word {
		p.pos += len(word)
		return v, nil
	}
	return Value{}, fail(CodeParseError)
}

func (p *parser) object(depth int) (Value, error) {
	p.pos++ // {
	v := Value{Kind: Object}
	seen := map[string]bool{}
	p.skipWS()
	if p.pos < len(p.b) && p.b[p.pos] == '}' {
		p.pos++
		return v, nil
	}
	for {
		p.skipWS()
		if p.pos >= len(p.b) || p.b[p.pos] != '"' {
			return Value{}, fail(CodeParseError)
		}
		k, err := p.str()
		if err != nil {
			return Value{}, err
		}
		if seen[k] {
			return Value{}, fail(CodeDuplicateKey)
		}
		seen[k] = true
		p.skipWS()
		if p.pos >= len(p.b) || p.b[p.pos] != ':' {
			return Value{}, fail(CodeParseError)
		}
		p.pos++
		p.skipWS()
		val, err := p.value(depth + 1)
		if err != nil {
			return Value{}, err
		}
		v.Members = append(v.Members, Member{Key: k, Val: val})
		p.skipWS()
		if p.pos >= len(p.b) {
			return Value{}, fail(CodeParseError)
		}
		switch p.b[p.pos] {
		case ',':
			p.pos++
		case '}':
			p.pos++
			return v, nil
		default:
			return Value{}, fail(CodeParseError)
		}
	}
}

func (p *parser) array(depth int) (Value, error) {
	p.pos++ // [
	v := Value{Kind: Array}
	p.skipWS()
	if p.pos < len(p.b) && p.b[p.pos] == ']' {
		p.pos++
		return v, nil
	}
	for {
		p.skipWS()
		el, err := p.value(depth + 1)
		if err != nil {
			return Value{}, err
		}
		v.Arr = append(v.Arr, el)
		p.skipWS()
		if p.pos >= len(p.b) {
			return Value{}, fail(CodeParseError)
		}
		switch p.b[p.pos] {
		case ',':
			p.pos++
		case ']':
			p.pos++
			return v, nil
		default:
			return Value{}, fail(CodeParseError)
		}
	}
}

func hexVal(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	}
	return -1
}

func (p *parser) hex4() (rune, bool) {
	if len(p.b)-p.pos < 4 {
		return 0, false
	}
	var r rune
	for i := 0; i < 4; i++ {
		h := hexVal(p.b[p.pos+i])
		if h < 0 {
			return 0, false
		}
		r = r<<4 | rune(h)
	}
	p.pos += 4
	return r, true
}

func (p *parser) str() (string, error) {
	p.pos++ // opening quote
	var out []byte
	for {
		if p.pos >= len(p.b) {
			return "", fail(CodeParseError)
		}
		c := p.b[p.pos]
		switch {
		case c == '"':
			p.pos++
			return string(out), nil
		case c < 0x20:
			return "", fail(CodeParseError)
		case c == '\\':
			p.pos++
			if p.pos >= len(p.b) {
				return "", fail(CodeParseError)
			}
			e := p.b[p.pos]
			p.pos++
			switch e {
			case '"', '\\', '/':
				out = append(out, e)
			case 'b':
				out = append(out, '\b')
			case 'f':
				out = append(out, '\f')
			case 'n':
				out = append(out, '\n')
			case 'r':
				out = append(out, '\r')
			case 't':
				out = append(out, '\t')
			case 'u':
				r, ok := p.hex4()
				if !ok {
					return "", fail(CodeParseError)
				}
				if r >= 0xD800 && r <= 0xDBFF {
					if len(p.b)-p.pos < 6 || p.b[p.pos] != '\\' || p.b[p.pos+1] != 'u' {
						return "", fail(CodeInvalidUnicodeText)
					}
					p.pos += 2
					lo, ok := p.hex4()
					if !ok || lo < 0xDC00 || lo > 0xDFFF {
						return "", fail(CodeInvalidUnicodeText)
					}
					r = 0x10000 + (r-0xD800)<<10 + (lo - 0xDC00)
				} else if r >= 0xDC00 && r <= 0xDFFF {
					return "", fail(CodeInvalidUnicodeText)
				}
				out = utf8.AppendRune(out, r)
			default:
				return "", fail(CodeParseError)
			}
		default:
			out = append(out, c)
			p.pos++
		}
	}
}

func (p *parser) number() (Value, error) {
	start := p.pos
	if p.b[p.pos] == '-' {
		p.pos++
	}
	if p.pos >= len(p.b) {
		return Value{}, fail(CodeParseError)
	}
	if p.b[p.pos] == '0' {
		p.pos++
	} else if p.b[p.pos] >= '1' && p.b[p.pos] <= '9' {
		for p.pos < len(p.b) && p.b[p.pos] >= '0' && p.b[p.pos] <= '9' {
			p.pos++
		}
	} else {
		return Value{}, fail(CodeParseError)
	}
	if p.pos < len(p.b) && p.b[p.pos] == '.' {
		p.pos++
		n := 0
		for p.pos < len(p.b) && p.b[p.pos] >= '0' && p.b[p.pos] <= '9' {
			p.pos++
			n++
		}
		if n == 0 {
			return Value{}, fail(CodeParseError)
		}
	}
	if p.pos < len(p.b) && (p.b[p.pos] == 'e' || p.b[p.pos] == 'E') {
		p.pos++
		if p.pos < len(p.b) && (p.b[p.pos] == '+' || p.b[p.pos] == '-') {
			p.pos++
		}
		n := 0
		for p.pos < len(p.b) && p.b[p.pos] >= '0' && p.b[p.pos] <= '9' {
			p.pos++
			n++
		}
		if n == 0 {
			return Value{}, fail(CodeParseError)
		}
	}
	return Value{Kind: Number, Num: string(p.b[start:p.pos])}, nil
}

// MaxSafeInteger is 2^53 - 1, the largest integer allowed as a JSON number.
const MaxSafeInteger = 9007199254740991

// NumberClass says what a number literal is under canonicalization-v1.
type NumberClass int

const (
	NumSafeInteger NumberClass = iota
	NumUnsafeInteger
	NumFloat
)

// Classify applies the integer rules of canonicalization-v1 section 10 to a
// number literal. Any literal with a fraction or exponent is a float, and so
// is negative zero. An integer literal outside the safe range is unsafe.
func Classify(lit string) (NumberClass, int64) {
	for i := 0; i < len(lit); i++ {
		if lit[i] == '.' || lit[i] == 'e' || lit[i] == 'E' {
			return NumFloat, 0
		}
	}
	if lit == "-0" {
		return NumFloat, 0
	}
	n, err := strconv.ParseInt(lit, 10, 64)
	if err != nil || n > MaxSafeInteger || n < -MaxSafeInteger {
		return NumUnsafeInteger, 0
	}
	return NumSafeInteger, n
}

// SafeInt returns the value of v when v is a number literal that is a safe
// integer.
func (v Value) SafeInt() (int64, bool) {
	if v.Kind != Number {
		return 0, false
	}
	c, n := Classify(v.Num)
	return n, c == NumSafeInteger
}

// Get returns the member with exactly this key.
func (v Value) Get(key string) (Value, bool) {
	for _, m := range v.Members {
		if m.Key == key {
			return m.Val, true
		}
	}
	return Value{}, false
}
