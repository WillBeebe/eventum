package contract

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"reflect"
	"slices"
	"strconv"
	"time"
	"unicode/utf16"
	"unicode/utf8"
)

// StrictJSONOptions controls strict JSON parsing and validation rules.
type StrictJSONOptions struct {
	MaxBytes            int
	MaxDepth            int
	RejectFloats        bool
	RequireSafeInt      bool
	RejectDuplicateKeys bool
}

// DefaultEventJSONOptions enforces docs/runtime.md ingress limits:
// 64 KiB max size, nesting depth 16, no floats, safe signed 53-bit integers,
// no duplicate keys, strict UTF-8, and no trailing data.
func DefaultEventJSONOptions() StrictJSONOptions {
	return StrictJSONOptions{
		MaxBytes:            MaxEnvelopeBytes,
		MaxDepth:            MaxNestingDepth,
		RejectFloats:        true,
		RequireSafeInt:      true,
		RejectDuplicateKeys: true,
	}
}

// DefaultDocumentJSONOptions applies strict JSON validation with a 4 MiB
// document cap for registry, scenario, and trace files.
func DefaultDocumentJSONOptions() StrictJSONOptions {
	return StrictJSONOptions{
		MaxBytes:            MaxDocumentBytes,
		MaxDepth:            MaxNestingDepth,
		RejectFloats:        true,
		RequireSafeInt:      true,
		RejectDuplicateKeys: true,
	}
}

// jcsKind identifies a parsed strict JSON AST node.
type jcsKind uint8

const (
	jcsNull jcsKind = iota
	jcsBool
	jcsInt
	jcsString
	jcsArray
	jcsObject
)

type jcsMember struct {
	Key   string
	Value jcsValue
}

type jcsValue struct {
	Kind    jcsKind
	Bool    bool
	Int     int64
	Str     string
	Array   []jcsValue
	Members []jcsMember
}

// ValidateStrictJSON validates raw JSON bytes against opts without allocating
// canonical output.
func ValidateStrictJSON(raw []byte, opts StrictJSONOptions) error {
	_, err := parseStrictJSON(raw, opts)
	return err
}

// CanonicalizeJSON strictly validates raw JSON under DefaultEventJSONOptions
// and emits RFC 8785 (JCS) canonical UTF-8 JSON bytes.
func CanonicalizeJSON(raw []byte) ([]byte, error) {
	return CanonicalizeJSONWithOptions(raw, DefaultEventJSONOptions())
}

// CanonicalizeJSONWithOptions strictly validates raw JSON under opts and emits
// RFC 8785 (JCS) canonical UTF-8 JSON bytes.
func CanonicalizeJSONWithOptions(raw []byte, opts StrictJSONOptions) ([]byte, error) {
	val, err := parseStrictJSON(raw, opts)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	writeJCS(&buf, val)
	return buf.Bytes(), nil
}

// CanonicalizeValue converts any JSON-compatible Go value (structs, maps,
// slices, strings, booleans, nil, and exact integers) into RFC 8785 (JCS)
// canonical UTF-8 JSON bytes. Floats (float32/float64) and invalid UTF-8 are
// rejected.
func CanonicalizeValue(v any) ([]byte, error) {
	val, err := reflectToJCS(reflect.ValueOf(v), 0, MaxNestingDepth)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	writeJCS(&buf, val)
	return buf.Bytes(), nil
}

// CanonicalDigest returns the lowercase hex SHA-256 digest of the RFC 8785 JCS
// representation of v.
func CanonicalDigest(v any) (Digest, error) {
	canon, err := CanonicalizeValue(v)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canon)
	return Digest(hex.EncodeToString(sum[:])), nil
}

// CanonicalJSONDigest strictly validates raw JSON bytes, canonicalizes them per
// RFC 8785, and returns the lowercase hex SHA-256 digest.
func CanonicalJSONDigest(raw []byte) (Digest, error) {
	canon, err := CanonicalizeJSON(raw)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canon)
	return Digest(hex.EncodeToString(sum[:])), nil
}

// parseStrictJSON implements an RFC 8259 strict parser with exact byte/depth
// enforcement, UTF-8 validity, surrogate pair checking, duplicate key rejection,
// no floats, safe int53 bounds, and trailing-token rejection.
func parseStrictJSON(raw []byte, opts StrictJSONOptions) (jcsValue, error) {
	if opts.MaxBytes > 0 && len(raw) > opts.MaxBytes {
		return jcsValue{}, NewError(ErrKindInvalid, ReasonEnvelopeTooLarge, fmt.Sprintf("JSON payload size %d exceeds max %d bytes", len(raw), opts.MaxBytes))
	}
	if !utf8.Valid(raw) {
		return jcsValue{}, NewError(ErrKindInvalid, ReasonInvalidUTF8, "JSON payload contains invalid UTF-8")
	}
	p := &jsonParser{
		data: raw,
		opts: opts,
	}
	p.skipWS()
	if p.pos >= len(p.data) {
		return jcsValue{}, NewError(ErrKindInvalid, ReasonInvalidJSON, "empty JSON payload")
	}
	val, err := p.parseValue(0)
	if err != nil {
		return jcsValue{}, err
	}
	p.skipWS()
	if p.pos != len(p.data) {
		return jcsValue{}, NewError(ErrKindInvalid, ReasonTrailingData, fmt.Sprintf("unexpected trailing data at byte offset %d", p.pos))
	}
	return val, nil
}

type jsonParser struct {
	data []byte
	pos  int
	opts StrictJSONOptions
}

func (p *jsonParser) skipWS() {
	for p.pos < len(p.data) {
		switch p.data[p.pos] {
		case ' ', '\t', '\r', '\n':
			p.pos++
		default:
			return
		}
	}
}

func (p *jsonParser) parseValue(depth int) (jcsValue, error) {
	p.skipWS()
	if p.pos >= len(p.data) {
		return jcsValue{}, NewError(ErrKindInvalid, ReasonInvalidJSON, "unexpected end of JSON input")
	}
	switch p.data[p.pos] {
	case '{':
		return p.parseObject(depth + 1)
	case '[':
		return p.parseArray(depth + 1)
	case '"':
		s, err := p.parseString()
		if err != nil {
			return jcsValue{}, err
		}
		return jcsValue{Kind: jcsString, Str: s}, nil
	case 't':
		if bytes.HasPrefix(p.data[p.pos:], []byte("true")) {
			p.pos += 4
			return jcsValue{Kind: jcsBool, Bool: true}, nil
		}
		return jcsValue{}, NewError(ErrKindInvalid, ReasonInvalidJSON, fmt.Sprintf("invalid literal at offset %d", p.pos))
	case 'f':
		if bytes.HasPrefix(p.data[p.pos:], []byte("false")) {
			p.pos += 5
			return jcsValue{Kind: jcsBool, Bool: false}, nil
		}
		return jcsValue{}, NewError(ErrKindInvalid, ReasonInvalidJSON, fmt.Sprintf("invalid literal at offset %d", p.pos))
	case 'n':
		if bytes.HasPrefix(p.data[p.pos:], []byte("null")) {
			p.pos += 4
			return jcsValue{Kind: jcsNull}, nil
		}
		return jcsValue{}, NewError(ErrKindInvalid, ReasonInvalidJSON, fmt.Sprintf("invalid literal at offset %d", p.pos))
	default:
		if p.data[p.pos] == '-' || (p.data[p.pos] >= '0' && p.data[p.pos] <= '9') {
			return p.parseNumber()
		}
		return jcsValue{}, NewError(ErrKindInvalid, ReasonInvalidJSON, fmt.Sprintf("unexpected character %q at offset %d", p.data[p.pos], p.pos))
	}
}

func (p *jsonParser) parseObject(depth int) (jcsValue, error) {
	if p.opts.MaxDepth > 0 && depth > p.opts.MaxDepth {
		return jcsValue{}, NewError(ErrKindInvalid, ReasonNestingTooDeep, fmt.Sprintf("JSON nesting depth %d exceeds max %d", depth, p.opts.MaxDepth))
	}
	p.pos++ // consume '{'
	p.skipWS()
	if p.pos >= len(p.data) {
		return jcsValue{}, NewError(ErrKindInvalid, ReasonInvalidJSON, "unterminated JSON object")
	}
	if p.data[p.pos] == '}' {
		p.pos++
		return jcsValue{Kind: jcsObject}, nil
	}

	var seen map[string]struct{}
	if p.opts.RejectDuplicateKeys {
		seen = make(map[string]struct{})
	}
	var members []jcsMember
	for {
		p.skipWS()
		if p.pos >= len(p.data) || p.data[p.pos] != '"' {
			return jcsValue{}, NewError(ErrKindInvalid, ReasonInvalidJSON, fmt.Sprintf("expected object key string at offset %d", p.pos))
		}
		key, err := p.parseString()
		if err != nil {
			return jcsValue{}, err
		}
		if p.opts.RejectDuplicateKeys {
			if _, dup := seen[key]; dup {
				return jcsValue{}, NewError(ErrKindInvalid, ReasonDuplicateKey, fmt.Sprintf("duplicate JSON object key %q", key))
			}
			seen[key] = struct{}{}
		}
		p.skipWS()
		if p.pos >= len(p.data) || p.data[p.pos] != ':' {
			return jcsValue{}, NewError(ErrKindInvalid, ReasonInvalidJSON, fmt.Sprintf("expected ':' after key %q at offset %d", key, p.pos))
		}
		p.pos++
		val, err := p.parseValue(depth)
		if err != nil {
			return jcsValue{}, err
		}
		members = append(members, jcsMember{Key: key, Value: val})

		p.skipWS()
		if p.pos >= len(p.data) {
			return jcsValue{}, NewError(ErrKindInvalid, ReasonInvalidJSON, "unterminated JSON object")
		}
		if p.data[p.pos] == '}' {
			p.pos++
			return jcsValue{Kind: jcsObject, Members: members}, nil
		}
		if p.data[p.pos] != ',' {
			return jcsValue{}, NewError(ErrKindInvalid, ReasonInvalidJSON, fmt.Sprintf("expected ',' or '}' at offset %d", p.pos))
		}
		p.pos++
	}
}

func (p *jsonParser) parseArray(depth int) (jcsValue, error) {
	if p.opts.MaxDepth > 0 && depth > p.opts.MaxDepth {
		return jcsValue{}, NewError(ErrKindInvalid, ReasonNestingTooDeep, fmt.Sprintf("JSON nesting depth %d exceeds max %d", depth, p.opts.MaxDepth))
	}
	p.pos++ // consume '['
	p.skipWS()
	if p.pos >= len(p.data) {
		return jcsValue{}, NewError(ErrKindInvalid, ReasonInvalidJSON, "unterminated JSON array")
	}
	if p.data[p.pos] == ']' {
		p.pos++
		return jcsValue{Kind: jcsArray}, nil
	}

	var elems []jcsValue
	for {
		val, err := p.parseValue(depth)
		if err != nil {
			return jcsValue{}, err
		}
		elems = append(elems, val)
		p.skipWS()
		if p.pos >= len(p.data) {
			return jcsValue{}, NewError(ErrKindInvalid, ReasonInvalidJSON, "unterminated JSON array")
		}
		if p.data[p.pos] == ']' {
			p.pos++
			return jcsValue{Kind: jcsArray, Array: elems}, nil
		}
		if p.data[p.pos] != ',' {
			return jcsValue{}, NewError(ErrKindInvalid, ReasonInvalidJSON, fmt.Sprintf("expected ',' or ']' at offset %d", p.pos))
		}
		p.pos++
	}
}

func (p *jsonParser) parseString() (string, error) {
	p.pos++ // consume opening '"'
	var out bytes.Buffer
	for p.pos < len(p.data) {
		c := p.data[p.pos]
		if c == '"' {
			p.pos++
			return out.String(), nil
		}
		if c < 0x20 {
			return "", NewError(ErrKindInvalid, ReasonInvalidJSON, fmt.Sprintf("unescaped control character 0x%02x in string", c))
		}
		if c == '\\' {
			p.pos++
			if p.pos >= len(p.data) {
				return "", NewError(ErrKindInvalid, ReasonInvalidJSON, "unterminated escape sequence in string")
			}
			esc := p.data[p.pos]
			p.pos++
			switch esc {
			case '"', '\\', '/':
				out.WriteByte(esc)
			case 'b':
				out.WriteByte('\b')
			case 'f':
				out.WriteByte('\f')
			case 'n':
				out.WriteByte('\n')
			case 'r':
				out.WriteByte('\r')
			case 't':
				out.WriteByte('\t')
			case 'u':
				r, err := p.parseUnicodeEscape()
				if err != nil {
					return "", err
				}
				out.WriteRune(r)
			default:
				return "", NewError(ErrKindInvalid, ReasonInvalidJSON, fmt.Sprintf("invalid escape sequence \\%c", esc))
			}
			continue
		}
		r, size := utf8.DecodeRune(p.data[p.pos:])
		if r == utf8.RuneError && size == 1 {
			return "", NewError(ErrKindInvalid, ReasonInvalidUTF8, "invalid UTF-8 rune in string")
		}
		out.Write(p.data[p.pos : p.pos+size])
		p.pos += size
	}
	return "", NewError(ErrKindInvalid, ReasonInvalidJSON, "unterminated JSON string")
}

func (p *jsonParser) parseUnicodeEscape() (rune, error) {
	u1, err := p.readHex4()
	if err != nil {
		return 0, err
	}
	if utf16.IsSurrogate(rune(u1)) {
		// High surrogate must be immediately followed by \u<low surrogate>.
		if u1 < 0xD800 || u1 > 0xDBFF {
			return 0, NewError(ErrKindInvalid, ReasonInvalidUTF8, fmt.Sprintf("unpaired low UTF-16 surrogate \\u%04x", u1))
		}
		if p.pos+6 > len(p.data) || p.data[p.pos] != '\\' || p.data[p.pos+1] != 'u' {
			return 0, NewError(ErrKindInvalid, ReasonInvalidUTF8, fmt.Sprintf("unpaired high UTF-16 surrogate \\u%04x", u1))
		}
		p.pos += 2
		u2, err := p.readHex4()
		if err != nil {
			return 0, err
		}
		if u2 < 0xDC00 || u2 > 0xDFFF {
			return 0, NewError(ErrKindInvalid, ReasonInvalidUTF8, fmt.Sprintf("invalid low UTF-16 surrogate \\u%04x", u2))
		}
		return utf16.DecodeRune(rune(u1), rune(u2)), nil
	}
	return rune(u1), nil
}

func (p *jsonParser) readHex4() (uint16, error) {
	if p.pos+4 > len(p.data) {
		return 0, NewError(ErrKindInvalid, ReasonInvalidJSON, "truncated \\uXXXX escape")
	}
	var val uint16
	for i := 0; i < 4; i++ {
		c := p.data[p.pos+i]
		var nib uint16
		switch {
		case c >= '0' && c <= '9':
			nib = uint16(c - '0')
		case c >= 'a' && c <= 'f':
			nib = uint16(c-'a') + 10
		case c >= 'A' && c <= 'F':
			nib = uint16(c-'A') + 10
		default:
			return 0, NewError(ErrKindInvalid, ReasonInvalidJSON, fmt.Sprintf("invalid hex digit %q in \\uXXXX escape", c))
		}
		val = (val << 4) | nib
	}
	p.pos += 4
	return val, nil
}

func (p *jsonParser) parseNumber() (jcsValue, error) {
	start := p.pos
	if p.data[p.pos] == '-' {
		p.pos++
		if p.pos >= len(p.data) {
			return jcsValue{}, NewError(ErrKindInvalid, ReasonInvalidJSON, "dangling '-' in number")
		}
	}
	if p.data[p.pos] == '0' {
		p.pos++
		if p.pos < len(p.data) && p.data[p.pos] >= '0' && p.data[p.pos] <= '9' {
			return jcsValue{}, NewError(ErrKindInvalid, ReasonInvalidJSON, "leading zeros are forbidden in JSON numbers")
		}
	} else if p.data[p.pos] >= '1' && p.data[p.pos] <= '9' {
		for p.pos < len(p.data) && p.data[p.pos] >= '0' && p.data[p.pos] <= '9' {
			p.pos++
		}
	} else {
		return jcsValue{}, NewError(ErrKindInvalid, ReasonInvalidJSON, fmt.Sprintf("invalid number at offset %d", start))
	}

	isFloat := false
	if p.pos < len(p.data) && p.data[p.pos] == '.' {
		isFloat = true
		p.pos++
		fracStart := p.pos
		for p.pos < len(p.data) && p.data[p.pos] >= '0' && p.data[p.pos] <= '9' {
			p.pos++
		}
		if p.pos == fracStart {
			return jcsValue{}, NewError(ErrKindInvalid, ReasonInvalidJSON, "missing fractional digits after '.'")
		}
	}
	if p.pos < len(p.data) && (p.data[p.pos] == 'e' || p.data[p.pos] == 'E') {
		isFloat = true
		p.pos++
		if p.pos < len(p.data) && (p.data[p.pos] == '+' || p.data[p.pos] == '-') {
			p.pos++
		}
		expStart := p.pos
		for p.pos < len(p.data) && p.data[p.pos] >= '0' && p.data[p.pos] <= '9' {
			p.pos++
		}
		if p.pos == expStart {
			return jcsValue{}, NewError(ErrKindInvalid, ReasonInvalidJSON, "missing exponent digits")
		}
	}

	raw := string(p.data[start:p.pos])
	if isFloat {
		if p.opts.RejectFloats {
			return jcsValue{}, NewError(ErrKindInvalid, ReasonFloatNotAllowed, fmt.Sprintf("floating-point number %q is not permitted", raw))
		}
		return jcsValue{}, NewError(ErrKindInvalid, ReasonFloatNotAllowed, fmt.Sprintf("floating-point number %q is unsupported in v1 contract", raw))
	}

	if raw == "-0" {
		return jcsValue{Kind: jcsInt, Int: 0}, nil
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return jcsValue{}, WrapError(ErrKindInvalid, ReasonIntOutOfRange, fmt.Sprintf("integer %q out of int64 range", raw), err)
	}
	if p.opts.RequireSafeInt && (n < MinSafeInt || n > MaxSafeInt) {
		return jcsValue{}, NewError(ErrKindInvalid, ReasonIntOutOfRange, fmt.Sprintf("integer %d outside exact JSON interoperable range [%d, %d]", n, MinSafeInt, MaxSafeInt))
	}
	return jcsValue{Kind: jcsInt, Int: n}, nil
}

// writeJCS emits val in strict RFC 8785 (JSON Canonicalization Scheme) form.
func writeJCS(buf *bytes.Buffer, val jcsValue) {
	switch val.Kind {
	case jcsNull:
		buf.WriteString("null")
	case jcsBool:
		if val.Bool {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case jcsInt:
		buf.WriteString(strconv.FormatInt(val.Int, 10))
	case jcsString:
		writeJCSString(buf, val.Str)
	case jcsArray:
		buf.WriteByte('[')
		for i, elem := range val.Array {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeJCS(buf, elem)
		}
		buf.WriteByte(']')
	case jcsObject:
		sorted := slices.Clone(val.Members)
		slices.SortFunc(sorted, func(a, b jcsMember) int {
			return compareUTF16(a.Key, b.Key)
		})
		buf.WriteByte('{')
		for i, m := range sorted {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeJCSString(buf, m.Key)
			buf.WriteByte(':')
			writeJCS(buf, m.Value)
		}
		buf.WriteByte('}')
	}
}

// writeJCSString formats s according to RFC 8785 §3.2.2.2:
// only control characters U+0000..U+001F, '"' and '\\' are escaped;
// '/' and all Unicode characters >= U+0020 (including '<', '>', '&', U+2028,
// U+2029, and non-ASCII UTF-8) are emitted directly as UTF-8.
func writeJCSString(buf *bytes.Buffer, s string) {
	buf.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		case '\b':
			buf.WriteString(`\b`)
		case '\f':
			buf.WriteString(`\f`)
		case '\n':
			buf.WriteString(`\n`)
		case '\r':
			buf.WriteString(`\r`)
		case '\t':
			buf.WriteString(`\t`)
		default:
			if r >= 0 && r < 0x20 {
				fmt.Fprintf(buf, `\u%04x`, r)
			} else {
				buf.WriteRune(r)
			}
		}
	}
	buf.WriteByte('"')
}

// compareUTF16 compares two valid UTF-8 strings by their UTF-16 code unit
// sequence as mandated by RFC 8785 §3.2.3.
func compareUTF16(a, b string) int {
	if a == b {
		return 0
	}
	ia, ib := 0, 0
	var qa, qb [2]uint16
	na, nb := 0, 0
	pa, pb := 0, 0

	nextUnit := func(s string, idx *int, q *[2]uint16, n *int, pos *int) (uint16, bool) {
		if *pos < *n {
			u := q[*pos]
			*pos++
			return u, true
		}
		if *idx >= len(s) {
			return 0, false
		}
		r, size := utf8.DecodeRuneInString(s[*idx:])
		*idx += size
		if r <= 0xFFFF {
			return uint16(r), true
		}
		r1, r2 := utf16.EncodeRune(r)
		q[0] = uint16(r1)
		q[1] = uint16(r2)
		*n = 2
		*pos = 1
		return q[0], true
	}

	for {
		ua, oka := nextUnit(a, &ia, &qa, &na, &pa)
		ub, okb := nextUnit(b, &ib, &qb, &nb, &pb)
		if !oka && !okb {
			return 0
		}
		if !oka {
			return -1
		}
		if !okb {
			return 1
		}
		if ua < ub {
			return -1
		}
		if ua > ub {
			return 1
		}
	}
}

// reflectToJCS converts an arbitrary Go value into a strict jcsValue AST.
func reflectToJCS(rv reflect.Value, depth, maxDepth int) (jcsValue, error) {
	if !rv.IsValid() {
		return jcsValue{Kind: jcsNull}, nil
	}
	for rv.Kind() == reflect.Interface || rv.Kind() == reflect.Pointer {
		if rv.IsNil() {
			return jcsValue{Kind: jcsNull}, nil
		}
		rv = rv.Elem()
	}

	// Support json.Number explicitly without permitting floats.
	if rv.Type() == reflect.TypeOf(json.Number("")) {
		raw := rv.String()
		return parseStrictJSON([]byte(raw), DefaultEventJSONOptions())
	}

	// Normalize time.Time directly to canonical UTC RFC3339Nano.
	if rv.CanInterface() {
		if t, ok := rv.Interface().(time.Time); ok {
			return jcsValue{Kind: jcsString, Str: FormatUTC(t)}, nil
		}
		if tm, ok := rv.Interface().(json.Marshaler); ok {
			b, err := tm.MarshalJSON()
			if err != nil {
				return jcsValue{}, WrapError(ErrKindInvalid, ReasonInvalidJSON, "MarshalJSON failed", err)
			}
			opts := DefaultDocumentJSONOptions()
			opts.MaxDepth = maxDepth - depth
			if opts.MaxDepth < 1 {
				opts.MaxDepth = 1
			}
			return parseStrictJSON(b, opts)
		}
	}

	switch rv.Kind() {
	case reflect.Bool:
		return jcsValue{Kind: jcsBool, Bool: rv.Bool()}, nil
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		n := rv.Int()
		if n < MinSafeInt || n > MaxSafeInt {
			return jcsValue{}, NewError(ErrKindInvalid, ReasonIntOutOfRange, fmt.Sprintf("integer %d outside exact JSON interoperable range", n))
		}
		return jcsValue{Kind: jcsInt, Int: n}, nil
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		u := rv.Uint()
		if u > uint64(MaxSafeInt) {
			return jcsValue{}, NewError(ErrKindInvalid, ReasonIntOutOfRange, fmt.Sprintf("unsigned integer %d exceeds exact JSON interoperable max %d", u, MaxSafeInt))
		}
		return jcsValue{Kind: jcsInt, Int: int64(u)}, nil
	case reflect.Float32, reflect.Float64:
		f := rv.Float()
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return jcsValue{}, NewError(ErrKindInvalid, ReasonFloatNotAllowed, "non-finite float is not permitted")
		}
		return jcsValue{}, NewError(ErrKindInvalid, ReasonFloatNotAllowed, fmt.Sprintf("floating-point value %v is not permitted in canonical v1 data", f))
	case reflect.String:
		s := rv.String()
		if !utf8.ValidString(s) {
			return jcsValue{}, NewError(ErrKindInvalid, ReasonInvalidUTF8, "string contains invalid UTF-8")
		}
		return jcsValue{Kind: jcsString, Str: s}, nil
	case reflect.Slice:
		if rv.IsNil() {
			return jcsValue{Kind: jcsNull}, nil
		}
		if depth+1 > maxDepth {
			return jcsValue{}, NewError(ErrKindInvalid, ReasonNestingTooDeep, fmt.Sprintf("nesting depth exceeds max %d", maxDepth))
		}
		elems := make([]jcsValue, rv.Len())
		for i := 0; i < rv.Len(); i++ {
			elem, err := reflectToJCS(rv.Index(i), depth+1, maxDepth)
			if err != nil {
				return jcsValue{}, err
			}
			elems[i] = elem
		}
		return jcsValue{Kind: jcsArray, Array: elems}, nil
	case reflect.Array:
		if depth+1 > maxDepth {
			return jcsValue{}, NewError(ErrKindInvalid, ReasonNestingTooDeep, fmt.Sprintf("nesting depth exceeds max %d", maxDepth))
		}
		elems := make([]jcsValue, rv.Len())
		for i := 0; i < rv.Len(); i++ {
			elem, err := reflectToJCS(rv.Index(i), depth+1, maxDepth)
			if err != nil {
				return jcsValue{}, err
			}
			elems[i] = elem
		}
		return jcsValue{Kind: jcsArray, Array: elems}, nil
	case reflect.Map:
		if rv.IsNil() {
			return jcsValue{Kind: jcsNull}, nil
		}
		if rv.Type().Key().Kind() != reflect.String {
			return jcsValue{}, NewError(ErrKindInvalid, ReasonInvalidJSON, "map keys must be strings")
		}
		if depth+1 > maxDepth {
			return jcsValue{}, NewError(ErrKindInvalid, ReasonNestingTooDeep, fmt.Sprintf("nesting depth exceeds max %d", maxDepth))
		}
		members := make([]jcsMember, 0, rv.Len())
		iter := rv.MapRange()
		for iter.Next() {
			k := iter.Key().String()
			if !utf8.ValidString(k) {
				return jcsValue{}, NewError(ErrKindInvalid, ReasonInvalidUTF8, "map key contains invalid UTF-8")
			}
			val, err := reflectToJCS(iter.Value(), depth+1, maxDepth)
			if err != nil {
				return jcsValue{}, err
			}
			members = append(members, jcsMember{Key: k, Value: val})
		}
		return jcsValue{Kind: jcsObject, Members: members}, nil
	case reflect.Struct:
		if depth+1 > maxDepth {
			return jcsValue{}, NewError(ErrKindInvalid, ReasonNestingTooDeep, fmt.Sprintf("nesting depth exceeds max %d", maxDepth))
		}
		rt := rv.Type()
		members := make([]jcsMember, 0, rt.NumField())
		for i := 0; i < rt.NumField(); i++ {
			sf := rt.Field(i)
			if !sf.IsExported() {
				continue
			}
			name, omitEmpty, skip := parseJSONTag(sf)
			if skip {
				continue
			}
			fv := rv.Field(i)
			if omitEmpty && isEmptyValue(fv) {
				continue
			}
			val, err := reflectToJCS(fv, depth+1, maxDepth)
			if err != nil {
				return jcsValue{}, err
			}
			members = append(members, jcsMember{Key: name, Value: val})
		}
		return jcsValue{Kind: jcsObject, Members: members}, nil
	default:
		return jcsValue{}, NewError(ErrKindInvalid, ReasonInvalidJSON, fmt.Sprintf("unsupported type %s for canonical JSON", rv.Type()))
	}
}

func parseJSONTag(sf reflect.StructField) (name string, omitEmpty bool, skip bool) {
	tag := sf.Tag.Get("json")
	if tag == "-" {
		return "", false, true
	}
	if tag == "" {
		return sf.Name, false, false
	}
	parts := bytes.Split([]byte(tag), []byte(","))
	name = string(parts[0])
	if name == "" {
		name = sf.Name
	}
	for _, opt := range parts[1:] {
		if string(opt) == "omitempty" {
			omitEmpty = true
		}
	}
	return name, omitEmpty, false
}

func isEmptyValue(v reflect.Value) bool {
	switch v.Kind() {
	case reflect.Array, reflect.Map, reflect.Slice, reflect.String:
		return v.Len() == 0
	case reflect.Bool:
		return !v.Bool()
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return v.Int() == 0
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		return v.Uint() == 0
	case reflect.Interface, reflect.Pointer:
		return v.IsNil()
	default:
		return v.IsZero()
	}
}

// toNativeValue converts a jcsValue into plain Go values (nil, bool, int64,
// string, []any, map[string]any) suitable for validated event data maps.
func toNativeValue(v jcsValue) any {
	switch v.Kind {
	case jcsNull:
		return nil
	case jcsBool:
		return v.Bool
	case jcsInt:
		return v.Int
	case jcsString:
		return v.Str
	case jcsArray:
		out := make([]any, len(v.Array))
		for i, elem := range v.Array {
			out[i] = toNativeValue(elem)
		}
		return out
	case jcsObject:
		out := make(map[string]any, len(v.Members))
		for _, m := range v.Members {
			out[m.Key] = toNativeValue(m.Value)
		}
		return out
	default:
		return nil
	}
}
