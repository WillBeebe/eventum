package contract

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"reflect"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/WillBeebe/eventum/contract/internal/farijcs"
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

// ValidateStrictJSON validates raw JSON bytes against opts without allocating
// canonical output.
func ValidateStrictJSON(raw []byte, opts StrictJSONOptions) error {
	_, err := canonicalizeStrictJSON(raw, opts, "", false)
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
	return canonicalizeStrictJSON(raw, opts, "", true)
}

// CanonicalizeValue converts any JSON-compatible Go value (structs, maps,
// slices, strings, booleans, nil, and exact integers) into RFC 8785 (JCS)
// canonical UTF-8 JSON bytes. Floats (float32/float64) and invalid UTF-8 are
// rejected.
func CanonicalizeValue(v any) ([]byte, error) {
	var buf bytes.Buffer
	if err := reflectToRawJSON(&buf, reflect.ValueOf(v), 0, MaxNestingDepth); err != nil {
		return nil, err
	}
	opts := DefaultDocumentJSONOptions()
	return canonicalizeStrictJSON(buf.Bytes(), opts, "", true)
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

func canonicalizeStrictJSON(raw []byte, opts StrictJSONOptions, astSchema string, emitCanon bool) ([]byte, error) {
	if opts.MaxBytes > 0 && len(raw) > opts.MaxBytes {
		return nil, NewError(ErrKindInvalid, ReasonEnvelopeTooLarge, fmt.Sprintf("JSON payload size %d exceeds max %d bytes", len(raw), opts.MaxBytes))
	}
	if len(raw) > MaxDocumentBytes {
		return nil, NewError(ErrKindInvalid, ReasonEnvelopeTooLarge, fmt.Sprintf("JSON payload size %d exceeds document max %d bytes", len(raw), MaxDocumentBytes))
	}
	if !utf8.Valid(raw) {
		return nil, NewError(ErrKindInvalid, ReasonInvalidUTF8, "JSON payload contains invalid UTF-8")
	}
	res, err := farijcs.TryParseAndCanonicalizeJson(string(raw), farijcs.JcsOptions{
		MaxBytes:            int64(opts.MaxBytes),
		MaxDepth:            int64(opts.MaxDepth),
		RejectFloats:        opts.RejectFloats,
		RequireSafeInt:      opts.RequireSafeInt,
		RejectDuplicateKeys: opts.RejectDuplicateKeys,
		AstSchema:           astSchema,
	}, emitCanon)
	if err != nil {
		return nil, WrapError(ErrKindInvalid, ReasonInvalidJSON, "strict JSON parser failed", err)
	}
	if !res.Ok {
		reason := ReasonCode(res.Reason)
		if reason == "" {
			reason = ReasonInvalidJSON
		}
		return nil, NewError(ErrKindInvalid, reason, res.Message)
	}
	if !emitCanon {
		return nil, nil
	}
	return []byte(res.Canonical), nil
}

// decodeStrictJSON parses raw with the verified Fari 5 RFC 8259/8785 codec,
// verifies exact case-sensitive struct field keys (rejecting unknown or
// wrong-case keys and disallowed nulls), enforces AST-level schema constraints
// via astSchema, and unmarshals into dst.
func decodeStrictJSON(raw []byte, opts StrictJSONOptions, astSchema string, dst any) (map[string]any, error) {
	canon, err := canonicalizeStrictJSON(raw, opts, "", true)
	if err != nil {
		return nil, err
	}
	rt := reflect.TypeOf(dst)
	if rt == nil || rt.Kind() != reflect.Pointer {
		return nil, NewError(ErrKindInvalid, ReasonInvalidJSON, "decode destination must be a non-nil pointer")
	}
	root, err := unmarshalExactAny(canon)
	if err != nil {
		return nil, WrapError(ErrKindInvalid, ReasonInvalidJSON, "strict JSON decode failed", err)
	}
	if err := verifyStrictKeysAny(root, rt.Elem()); err != nil {
		return nil, err
	}
	if astSchema != "" {
		astOpts := opts
		astOpts.MaxBytes = 0
		if _, err := canonicalizeStrictJSON(canon, astOpts, astSchema, false); err != nil {
			return nil, err
		}
	}
	if err := json.Unmarshal(canon, dst); err != nil {
		return nil, WrapError(ErrKindInvalid, ReasonInvalidJSON, "strict JSON decode failed", err)
	}
	rootMap, _ := root.(map[string]any)
	return rootMap, nil
}

func unmarshalExactAny(canon []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(canon))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	return normalizeDecodedAny(v)
}

func normalizeDecodedAny(v any) (any, error) {
	switch tv := v.(type) {
	case json.Number:
		n, err := strconv.ParseInt(tv.String(), 10, 64)
		if err != nil {
			return nil, err
		}
		return n, nil
	case []any:
		out := make([]any, len(tv))
		for i, elem := range tv {
			nv, err := normalizeDecodedAny(elem)
			if err != nil {
				return nil, err
			}
			out[i] = nv
		}
		return out, nil
	case map[string]any:
		out := make(map[string]any, len(tv))
		for k, val := range tv {
			nv, err := normalizeDecodedAny(val)
			if err != nil {
				return nil, err
			}
			out[k] = nv
		}
		return out, nil
	default:
		return v, nil
	}
}

// verifyStrictKeysAny ensures every JSON object mapped to a Go struct contains
// only exact-case declared JSON tag names (preventing encoding/json's
// case-insensitive field matching and rejecting unknown fields and nulls).
func verifyStrictKeysAny(val any, rt reflect.Type) error {
	for rt.Kind() == reflect.Pointer {
		if val == nil {
			return NewError(ErrKindInvalid, ReasonInvalidJSON, fmt.Sprintf("null is not allowed for %s", rt.Elem().String()))
		}
		rt = rt.Elem()
	}
	switch rt.Kind() {
	case reflect.Interface:
		return nil
	case reflect.Struct:
		obj, ok := val.(map[string]any)
		if !ok || val == nil {
			return NewError(ErrKindInvalid, ReasonInvalidJSON, fmt.Sprintf("expected JSON object for %s", rt.Name()))
		}
		allowed := make(map[string]reflect.Type, rt.NumField())
		for i := 0; i < rt.NumField(); i++ {
			sf := rt.Field(i)
			if !sf.IsExported() {
				continue
			}
			name, _, skip := parseJSONTag(sf)
			if skip {
				continue
			}
			allowed[name] = sf.Type
		}
		for k, mv := range obj {
			ft, exists := allowed[k]
			if !exists {
				return NewError(ErrKindInvalid, ReasonUnknownField, fmt.Sprintf("unknown or non-canonical JSON field %q in %s", k, rt.Name()))
			}
			if err := verifyStrictKeysAny(mv, ft); err != nil {
				return err
			}
		}
		return nil
	case reflect.Slice, reflect.Array:
		arr, ok := val.([]any)
		if !ok || val == nil {
			return NewError(ErrKindInvalid, ReasonInvalidJSON, fmt.Sprintf("expected JSON array for %s", rt.String()))
		}
		for _, elem := range arr {
			if err := verifyStrictKeysAny(elem, rt.Elem()); err != nil {
				return err
			}
		}
		return nil
	case reflect.Map:
		obj, ok := val.(map[string]any)
		if !ok || val == nil {
			return NewError(ErrKindInvalid, ReasonInvalidJSON, fmt.Sprintf("expected JSON object for %s", rt.String()))
		}
		for _, mv := range obj {
			if err := verifyStrictKeysAny(mv, rt.Elem()); err != nil {
				return err
			}
		}
		return nil
	default:
		if val == nil {
			return NewError(ErrKindInvalid, ReasonInvalidJSON, fmt.Sprintf("null is not allowed for scalar type %s", rt.String()))
		}
		return nil
	}
}

func reflectToRawJSON(buf *bytes.Buffer, rv reflect.Value, depth, maxDepth int) error {
	if !rv.IsValid() {
		buf.WriteString("null")
		return nil
	}
	for rv.Kind() == reflect.Interface || rv.Kind() == reflect.Pointer {
		if rv.IsNil() {
			buf.WriteString("null")
			return nil
		}
		rv = rv.Elem()
	}

	if rv.Type() == reflect.TypeOf(json.Number("")) {
		canon, err := canonicalizeStrictJSON([]byte(rv.String()), DefaultEventJSONOptions(), "", true)
		if err != nil {
			return err
		}
		buf.Write(canon)
		return nil
	}

	if rv.CanInterface() {
		if t, ok := rv.Interface().(time.Time); ok {
			b, _ := json.Marshal(FormatUTC(t))
			buf.Write(b)
			return nil
		}
		if tm, ok := rv.Interface().(json.Marshaler); ok {
			b, err := tm.MarshalJSON()
			if err != nil {
				return WrapError(ErrKindInvalid, ReasonInvalidJSON, "MarshalJSON failed", err)
			}
			opts := DefaultDocumentJSONOptions()
			opts.MaxDepth = maxDepth - depth
			if opts.MaxDepth < 1 {
				opts.MaxDepth = 1
			}
			canon, err := canonicalizeStrictJSON(b, opts, "", true)
			if err != nil {
				return err
			}
			buf.Write(canon)
			return nil
		}
	}

	switch rv.Kind() {
	case reflect.Bool:
		if rv.Bool() {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
		return nil
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		n := rv.Int()
		if n < MinSafeInt || n > MaxSafeInt {
			return NewError(ErrKindInvalid, ReasonIntOutOfRange, fmt.Sprintf("integer %d outside exact JSON interoperable range", n))
		}
		buf.WriteString(strconv.FormatInt(n, 10))
		return nil
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		u := rv.Uint()
		if u > uint64(MaxSafeInt) {
			return NewError(ErrKindInvalid, ReasonIntOutOfRange, fmt.Sprintf("unsigned integer %d exceeds exact JSON interoperable max %d", u, MaxSafeInt))
		}
		buf.WriteString(strconv.FormatUint(u, 10))
		return nil
	case reflect.Float32, reflect.Float64:
		f := rv.Float()
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return NewError(ErrKindInvalid, ReasonFloatNotAllowed, "non-finite float is not permitted")
		}
		return NewError(ErrKindInvalid, ReasonFloatNotAllowed, fmt.Sprintf("floating-point value %v is not permitted in canonical v1 data", f))
	case reflect.String:
		s := rv.String()
		if !utf8.ValidString(s) {
			return NewError(ErrKindInvalid, ReasonInvalidUTF8, "string contains invalid UTF-8")
		}
		b, _ := json.Marshal(s)
		buf.Write(b)
		return nil
	case reflect.Slice:
		if rv.IsNil() {
			buf.WriteString("null")
			return nil
		}
		if depth+1 > maxDepth {
			return NewError(ErrKindInvalid, ReasonNestingTooDeep, fmt.Sprintf("nesting depth exceeds max %d", maxDepth))
		}
		buf.WriteByte('[')
		for i := 0; i < rv.Len(); i++ {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := reflectToRawJSON(buf, rv.Index(i), depth+1, maxDepth); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
		return nil
	case reflect.Array:
		if depth+1 > maxDepth {
			return NewError(ErrKindInvalid, ReasonNestingTooDeep, fmt.Sprintf("nesting depth exceeds max %d", maxDepth))
		}
		buf.WriteByte('[')
		for i := 0; i < rv.Len(); i++ {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := reflectToRawJSON(buf, rv.Index(i), depth+1, maxDepth); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
		return nil
	case reflect.Map:
		if rv.IsNil() {
			buf.WriteString("null")
			return nil
		}
		if rv.Type().Key().Kind() != reflect.String {
			return NewError(ErrKindInvalid, ReasonInvalidJSON, "map keys must be strings")
		}
		if depth+1 > maxDepth {
			return NewError(ErrKindInvalid, ReasonNestingTooDeep, fmt.Sprintf("nesting depth exceeds max %d", maxDepth))
		}
		buf.WriteByte('{')
		iter := rv.MapRange()
		first := true
		for iter.Next() {
			k := iter.Key().String()
			if !utf8.ValidString(k) {
				return NewError(ErrKindInvalid, ReasonInvalidUTF8, "map key contains invalid UTF-8")
			}
			if !first {
				buf.WriteByte(',')
			}
			first = false
			kb, _ := json.Marshal(k)
			buf.Write(kb)
			buf.WriteByte(':')
			if err := reflectToRawJSON(buf, iter.Value(), depth+1, maxDepth); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
		return nil
	case reflect.Struct:
		if depth+1 > maxDepth {
			return NewError(ErrKindInvalid, ReasonNestingTooDeep, fmt.Sprintf("nesting depth exceeds max %d", maxDepth))
		}
		rt := rv.Type()
		buf.WriteByte('{')
		first := true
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
			if !first {
				buf.WriteByte(',')
			}
			first = false
			kb, _ := json.Marshal(name)
			buf.Write(kb)
			buf.WriteByte(':')
			if err := reflectToRawJSON(buf, fv, depth+1, maxDepth); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
		return nil
	default:
		return NewError(ErrKindInvalid, ReasonInvalidJSON, fmt.Sprintf("unsupported type %s for canonical JSON", rv.Type()))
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
