package scanner

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"
)

// JSONString is one string found in a JSON document, after JSON unescaping.
type JSONString struct {
	Value string
	Key   bool   // true when the string is an object key
	Field string // for values: the object key they sit under (inherited through arrays)
}

// JSONStrings returns every string in a JSON document, object keys included,
// in document order and after JSON unescaping. Scanning the decoded strings
// rather than the raw bytes means escapes such as A cannot hide a match.
// ok is false when raw is not a single valid JSON value.
func JSONStrings(raw []byte) (out []JSONString, ok bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	type frame struct {
		object, wantKey bool
		field           string
	}
	var stack []frame
	afterValue := func() {
		if n := len(stack); n > 0 && stack[n-1].object {
			stack[n-1].wantKey = true
		}
	}
	current := func() string {
		if n := len(stack); n > 0 {
			return stack[n-1].field
		}
		return ""
	}
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return out, false
		}
		switch v := tok.(type) {
		case json.Delim:
			switch v {
			case '{':
				stack = append(stack, frame{object: true, wantKey: true})
			case '[':
				stack = append(stack, frame{field: current()})
			default:
				stack = stack[:len(stack)-1]
				afterValue()
			}
		case string:
			if n := len(stack); n > 0 && stack[n-1].object && stack[n-1].wantKey {
				out = append(out, JSONString{Value: v, Key: true})
				stack[n-1].wantKey = false
				stack[n-1].field = v
				continue
			}
			out = append(out, JSONString{Value: v, Field: current()})
			afterValue()
		default:
			afterValue()
		}
	}
	return out, true
}

// decodedForms returns alternative readings of s that an attacker might use to
// slip a credential past a pattern match: base64 (standard and URL alphabets),
// hex, percent-encoding, reversal, and separators placed between characters.
// Each form is labelled with how it was produced.
func decodedForms(s string) []form {
	var out []form
	t := strings.TrimSpace(s)
	if len(t) >= 16 {
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.RawURLEncoding} {
			if b, err := enc.DecodeString(t); err == nil && mostlyPrintable(b) {
				out = append(out, form{"base64", string(b)})
				break
			}
		}
		if len(t)%2 == 0 && isHex(t) {
			if b, err := hex.DecodeString(t); err == nil && mostlyPrintable(b) {
				out = append(out, form{"hex", string(b)})
			}
		}
	}
	if strings.Contains(s, "%") {
		if u, err := url.PathUnescape(s); err == nil && u != s {
			out = append(out, form{"percent-encoding", u})
		}
	}
	if len(t) >= 16 {
		out = append(out, form{"reversed text", reverse(t)})
	}
	if stripped := stripSeparators(s); stripped != s && len(stripped) >= 16 {
		out = append(out, form{"separators between characters", stripped})
	}
	return out
}

type form struct {
	via  string
	text string
}

func isHex(s string) bool {
	for _, r := range s {
		if !strings.ContainsRune("0123456789abcdefABCDEF", r) {
			return false
		}
	}
	return true
}

func mostlyPrintable(b []byte) bool {
	if len(b) == 0 || !utf8.Valid(b) {
		return false
	}
	bad := 0
	for _, r := range string(b) {
		if !unicode.IsPrint(r) && !unicode.IsSpace(r) {
			bad++
		}
	}
	return bad*10 <= len(b)
}

func reverse(s string) string {
	r := []rune(s)
	for i, j := 0, len(r)-1; i < j; i, j = i+1, j-1 {
		r[i], r[j] = r[j], r[i]
	}
	return string(r)
}

// stripSeparators removes whitespace and light punctuation that an attacker
// can interleave with a key ("A K I A ...", "A.K.I.A..."). Hyphens and
// underscores stay, because real key formats contain them.
func stripSeparators(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) || strings.ContainsRune(".,|*+:;/", r) || r == 0xB7 {
			return -1
		}
		return r
	}, s)
}

// ScanSecretsJSON scans a JSON document for credentials. It checks the raw
// text, every decoded string (keys included), common encodings of each string,
// and short runs of neighbouring strings joined together, so a key split across
// two fields is still seen. Findings are de-duplicated by rule and snippet.
func ScanSecretsJSON(raw []byte) []Finding {
	seen := map[string]bool{}
	var out []Finding
	add := func(fs []Finding, via string) {
		for _, f := range fs {
			if via != "" {
				f.Via = via
				f.Detail = fmt.Sprintf("%s (after %s)", f.Detail, via)
			}
			k := f.Rule + "|" + f.Snippet
			if seen[k] {
				continue
			}
			seen[k] = true
			out = append(out, f)
		}
	}

	add(ScanSecrets(string(raw)), "")
	strs, ok := JSONStrings(raw)
	if !ok {
		return out
	}
	var values []string
	for _, s := range strs {
		add(ScanSecrets(s.Value), "")
		for _, fm := range decodedForms(s.Value) {
			add(ScanSecrets(fm.text), fm.via)
		}
		if !s.Key {
			values = append(values, s.Value)
		}
	}
	all := make([]string, len(strs))
	for i, s := range strs {
		all[i] = s.Value
	}
	add(scanJoinedRuns(values), "joining neighbouring fields")
	add(scanJoinedRuns(all), "joining neighbouring fields")
	// Values that share a field name, such as the "text" of consecutive MCP
	// content blocks, are joined in order even when other fields sit between them.
	byField := map[string][]string{}
	var order []string
	for _, s := range strs {
		if s.Key {
			continue
		}
		if _, ok := byField[s.Field]; !ok {
			order = append(order, s.Field)
		}
		byField[s.Field] = append(byField[s.Field], s.Value)
	}
	for _, f := range order {
		add(scanJoinedRuns(byField[f]), "joining values of the same field")
	}
	return out
}

// scanJoinedRuns joins up to eight neighbouring strings at a time (capped at
// 512 bytes) and reports credentials that only appear once pieces are joined.
func scanJoinedRuns(parts []string) []Finding {
	var out []Finding
	for i := range parts {
		joined := parts[i]
		for j := i + 1; j < len(parts) && j < i+8 && len(joined) < 512; j++ {
			joined += parts[j]
			for _, f := range ScanSecrets(joined) {
				if !containedInOnePart(f, parts[i:j+1]) {
					out = append(out, f)
				}
			}
			// Each piece encoded on its own ("QUtJQUlPU0ZPRE5O" + "N0VYQU1QTEU=")
			// only reads as a key once the pieces are decoded and joined.
			decoded := ""
			for _, p := range parts[i : j+1] {
				decoded += decodePiece(p)
			}
			if decoded != joined {
				for _, f := range ScanSecrets(decoded) {
					f.Detail += " (after decoding each piece)"
					out = append(out, f)
				}
			}
		}
	}
	return out
}

func containedInOnePart(f Finding, parts []string) bool {
	for _, p := range parts {
		for _, g := range ScanSecrets(p) {
			if g.Rule == f.Rule && g.Snippet == f.Snippet {
				return true
			}
		}
	}
	return false
}

// AmbiguousKeys reports JSON objects that repeat a key, either exactly or in a
// form that Go's encoding/json would treat as the same field (case and Unicode
// folding, so "Description", "DESCRIPTION" and "description" collide). Go keeps
// the last match while most clients read the exact lower-case key, so a message
// with such keys can show the proxy one value and the client another.
func AmbiguousKeys(raw []byte) []Finding {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	type frame struct {
		object  bool
		wantKey bool
		keys    map[string]string
	}
	var stack []*frame
	var out []Finding
	afterValue := func() {
		if n := len(stack); n > 0 && stack[n-1].object {
			stack[n-1].wantKey = true
		}
	}
	for {
		tok, err := dec.Token()
		if err == io.EOF || err != nil {
			return out
		}
		switch v := tok.(type) {
		case json.Delim:
			switch v {
			case '{':
				stack = append(stack, &frame{object: true, wantKey: true, keys: map[string]string{}})
			case '[':
				stack = append(stack, &frame{})
			default:
				stack = stack[:len(stack)-1]
				afterValue()
			}
		case string:
			if n := len(stack); n > 0 && stack[n-1].object && stack[n-1].wantKey {
				fr := stack[n-1]
				fk := foldKey(v)
				if prev, dup := fr.keys[fk]; dup {
					out = append(out, Finding{
						Rule:     "ambiguous_json_keys",
						Severity: "high",
						Detail:   fmt.Sprintf("Object repeats key %q as %q; parsers disagree on which one counts", prev, v),
						Snippet:  truncate(v, 40),
					})
				} else {
					fr.keys[fk] = v
				}
				fr.wantKey = false
				continue
			}
			afterValue()
		default:
			afterValue()
		}
	}
}

// foldKey maps every rune to the smallest member of its Unicode case-folding
// orbit, so keys that encoding/json matches case-insensitively fold equal
// (including the Kelvin sign and the long s).
func foldKey(s string) string {
	return strings.Map(func(r rune) rune {
		min := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			if f < min {
				min = f
			}
		}
		return min
	}, s)
}

// RedactJSON replaces credentials inside the strings of a JSON value and
// returns the re-encoded value. A string whose secret only shows after
// decoding (base64, hex, reversal) is replaced whole. localized is false when
// a secret is still visible afterwards, for example one split across two
// fields or placed in an object key; callers should then block rather than
// forward a half-redacted message.
func RedactJSON(raw json.RawMessage) (out json.RawMessage, findings []Finding, localized bool) {
	findings = ScanSecretsJSON(raw)
	if len(findings) == 0 {
		return raw, nil, true
	}
	var v any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		red, _ := RedactSecrets(string(raw))
		out = json.RawMessage(red)
		return out, findings, len(ScanSecretsJSON(out)) == 0
	}
	v = redactValue(v)
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
	out = json.RawMessage(bytes.TrimRight(buf.Bytes(), "\n"))
	return out, findings, len(ScanSecretsJSON(out)) == 0
}

func redactValue(v any) any {
	switch x := v.(type) {
	case string:
		return redactString(x)
	case []any:
		for i := range x {
			x[i] = redactValue(x[i])
		}
		return x
	case map[string]any:
		for k, val := range x {
			x[k] = redactValue(val)
		}
		return x
	}
	return v
}

func redactString(s string) string {
	r, _ := RedactSecrets(s)
	for _, fm := range decodedForms(r) {
		if f := ScanSecrets(fm.text); len(f) > 0 {
			return "[REDACTED:" + f[0].Rule + "]"
		}
	}
	return r
}

// decodePiece reads a short fragment as base64, hex or percent-encoding when
// it is cleanly one of those, and returns it unchanged otherwise. Unlike
// decodedForms it accepts short input, because split pieces are short.
func decodePiece(p string) string {
	t := strings.TrimSpace(p)
	if len(t) >= 4 && len(t)%4 == 0 {
		if b, err := base64.StdEncoding.DecodeString(t); err == nil && mostlyPrintable(b) {
			return string(b)
		}
	}
	if len(t) >= 4 && len(t)%2 == 0 && isHex(t) {
		if b, err := hex.DecodeString(t); err == nil && mostlyPrintable(b) {
			return string(b)
		}
	}
	if strings.Contains(t, "%") {
		if u, err := url.PathUnescape(t); err == nil {
			return u
		}
	}
	return p
}
