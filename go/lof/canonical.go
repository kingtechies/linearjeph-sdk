package lof

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"unicode/utf8"
)

// Canonical returns the canonical JSON of v used by the audit chain (CONTRACT-v2 §D) and the policy bundle
// signature (§R): object keys sorted recursively, separators "," and ":" without spaces, UTF-8 with no escaping of
// non-ASCII (only ", \ and control characters are escaped, like Python json.dumps(ensure_ascii=False,
// sort_keys=True, separators=(",", ":"))). v may be the result of json.Unmarshal (use UseNumber to keep large
// integers exact), a map, slice, string, bool, nil, json.Number or any Go integer. Floats that hold a whole number
// are written as integers; other floats are written in shortest form.
func Canonical(v any) ([]byte, error) { return canonical(v, false) }

// CanonicalStrict is Canonical for the policy bundle: any non-integer number is an error ("integers only").
func CanonicalStrict(v any) ([]byte, error) { return canonical(v, true) }

func canonical(v any, strict bool) ([]byte, error) {
	var b bytes.Buffer
	if err := writeCanon(&b, v, strict, 0); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

const canonMaxDepth = 64

func writeCanon(b *bytes.Buffer, v any, strict bool, depth int) error {
	if depth > canonMaxDepth {
		return errors.New("lof: canonical json too deep")
	}
	switch x := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		if x {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
	case string:
		return writeCanonString(b, x)
	case json.Number:
		s := string(x)
		if _, err := strconv.ParseInt(s, 10, 64); err != nil {
			if strict {
				return fmt.Errorf("lof: non-integer number %q not allowed", s)
			}
			if _, err := strconv.ParseFloat(s, 64); err != nil {
				return fmt.Errorf("lof: bad number %q", s)
			}
		}
		b.WriteString(s)
	case float64:
		return writeCanonFloat(b, x, strict)
	case float32:
		return writeCanonFloat(b, float64(x), strict)
	case int:
		b.WriteString(strconv.FormatInt(int64(x), 10))
	case int8:
		b.WriteString(strconv.FormatInt(int64(x), 10))
	case int16:
		b.WriteString(strconv.FormatInt(int64(x), 10))
	case int32:
		b.WriteString(strconv.FormatInt(int64(x), 10))
	case int64:
		b.WriteString(strconv.FormatInt(x, 10))
	case uint:
		b.WriteString(strconv.FormatUint(uint64(x), 10))
	case uint8:
		b.WriteString(strconv.FormatUint(uint64(x), 10))
	case uint16:
		b.WriteString(strconv.FormatUint(uint64(x), 10))
	case uint32:
		b.WriteString(strconv.FormatUint(uint64(x), 10))
	case uint64:
		b.WriteString(strconv.FormatUint(x, 10))
	case []any:
		b.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := writeCanon(b, e, strict, depth+1); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	case []string:
		b.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := writeCanonString(b, e); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := writeCanonString(b, k); err != nil {
				return err
			}
			b.WriteByte(':')
			if err := writeCanon(b, x[k], strict, depth+1); err != nil {
				return err
			}
		}
		b.WriteByte('}')
	default:
		// Anything else (structs, typed maps and slices): round trip through encoding/json.
		raw, err := json.Marshal(v)
		if err != nil {
			return err
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		var generic any
		if err := dec.Decode(&generic); err != nil {
			return err
		}
		return writeCanon(b, generic, strict, depth+1)
	}
	return nil
}

func writeCanonFloat(b *bytes.Buffer, f float64, strict bool) error {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return errors.New("lof: NaN or Inf in canonical json")
	}
	if f == math.Trunc(f) && math.Abs(f) < 1<<53 {
		b.WriteString(strconv.FormatInt(int64(f), 10))
		return nil
	}
	if strict {
		return fmt.Errorf("lof: non-integer number %v not allowed", f)
	}
	b.WriteString(strconv.FormatFloat(f, 'g', -1, 64))
	return nil
}

func writeCanonString(b *bytes.Buffer, s string) error {
	if !utf8.ValidString(s) {
		return errors.New("lof: invalid UTF-8 in canonical json")
	}
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		default:
			if r < 0x20 {
				fmt.Fprintf(b, `\u%04x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
	return nil
}
