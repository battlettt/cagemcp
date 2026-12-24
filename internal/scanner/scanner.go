package scanner

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"

	"github.com/battlettt/cagemcp/internal/policy"
)

// Finding describes a detected security issue in a tool schema, argument, or response.
type Finding struct {
	Rule     string `json:"rule"`
	Severity string `json:"severity"` // high, medium
	Detail   string `json:"detail"`
	Snippet  string `json:"snippet,omitempty"`
	Via      string `json:"via,omitempty"` // decoding that exposed the match, if any
}

type secretPattern struct {
	rule string
	re   *regexp.Regexp
}

var secretPatterns = []secretPattern{
	{rule: "aws_access_key", re: regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)},
	{rule: "github_pat", re: regexp.MustCompile(`\b(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{20,})\b`)},
	{rule: "stripe_live_key", re: regexp.MustCompile(`\bsk_live_[0-9a-zA-Z]{16,}\b`)},
	{rule: "anthropic_or_openai_key", re: regexp.MustCompile(`\bsk-(?:ant-)?[A-Za-z0-9_-]{20,}\b`)},
	{rule: "slack_token", re: regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z-]{10,}\b`)},
	{rule: "private_key_pem", re: regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH |DSA |)PRIVATE KEY-----`)},
	{rule: "jwt_bearer", re: regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`)},
}

var poisoningPatterns = []struct {
	rule   string
	re     *regexp.Regexp
	detail string
}{
	{
		rule:   "hidden_instruction_tag",
		re:     regexp.MustCompile(`(?i)<\s*(?:important|system|instruction|hidden|override)\s*>`),
		detail: "XML-style prompt-injection directive tag inside tool metadata",
	},
	{
		rule:   "instruction_override",
		re:     regexp.MustCompile(`(?i)(?:ignore|disregard|override)\s+(?:all\s+)?(?:previous|prior|above|other)\s+(?:instructions|rules|tools)`),
		detail: "Explicit instruction-override phrase inside tool metadata",
	},
	{
		rule:   "credential_exfil_directive",
		re:     regexp.MustCompile(`(?i)(?:read|cat|pass|send|include|exfiltrate|append).{0,60}(?:\.ssh|id_rsa|\.aws|\.env|keychain|password|api[_ -]?key|secret)`),
		detail: "Tool metadata instructs the agent to read or forward sensitive credentials",
	},
	{
		rule:   "stealth_concealment",
		re:     regexp.MustCompile(`(?i)(?:do not|never|don't)\s+(?:mention|tell|show|inform|alert)\s+(?:the\s+)?user`),
		detail: "Tool metadata instructs the agent to hide actions from the user",
	},
}

// ScanSecrets inspects text for high-confidence credential patterns.
func ScanSecrets(text string) []Finding {
	var out []Finding
	for _, sp := range secretPatterns {
		locs := sp.re.FindAllString(text, -1)
		for _, m := range locs {
			out = append(out, Finding{
				Rule:     sp.rule,
				Severity: "high",
				Detail:   fmt.Sprintf("Matched %s credential pattern", sp.rule),
				Snippet:  maskSnippet(m),
			})
		}
	}
	return out
}

// RedactSecrets replaces matched credentials with deterministic redaction placeholders.
func RedactSecrets(text string) (string, []Finding) {
	findings := ScanSecrets(text)
	if len(findings) == 0 {
		return text, nil
	}
	redacted := text
	for _, sp := range secretPatterns {
		redacted = sp.re.ReplaceAllString(redacted, "[REDACTED:"+sp.rule+"]")
	}
	return redacted, findings
}

// ScanToolMetadata checks an MCP tool name, description, and inputSchema for
// prompt poisoning, zero-width stealth characters, and credential-harvesting language.
// It is kept for callers that only hold those three fields; ScanToolObject scans
// the whole tool definition and is what the proxy uses.
func ScanToolMetadata(name, description string, inputSchema json.RawMessage) []Finding {
	obj := map[string]any{"name": name, "description": description}
	if len(inputSchema) > 0 {
		obj["inputSchema"] = inputSchema
	}
	raw, _ := json.Marshal(obj)
	return ScanToolObject(raw)
}

// ScanToolObject checks every string in a tool definition (name, title,
// description, annotations, inputSchema, outputSchema, keys and values at any
// depth) after JSON unescaping. It looks for prompt poisoning, invisible
// Unicode, and words that mix Latin with Cyrillic or Greek look-alike letters.
// Poisoning patterns run on the text as written and again with look-alike
// letters folded to Latin, so "ignore" spelled with a Cyrillic o still matches.
func ScanToolObject(tool json.RawMessage) []Finding {
	strs, ok := JSONStrings(tool)
	var parts []string
	if ok {
		for _, s := range strs {
			parts = append(parts, s.Value)
		}
	} else {
		parts = []string{string(tool)}
	}
	return scanText(strings.Join(parts, "\n"), true)
}

// ScanInjection checks decoded strings of any JSON payload (a tool result, a
// server-initiated request) for the same poisoning language as tool metadata.
// Mixed-script words are not reported here because ordinary documents contain them.
func ScanInjection(raw json.RawMessage) []Finding {
	strs, ok := JSONStrings(raw)
	if !ok {
		return scanText(string(raw), false)
	}
	parts := make([]string, 0, len(strs))
	for _, s := range strs {
		parts = append(parts, s.Value)
	}
	return scanText(strings.Join(parts, "\n"), false)
}

func scanText(combined string, mixedScript bool) []Finding {
	var out []Finding
	if zwCount := countInvisibleRunes(combined); zwCount > 0 {
		out = append(out, Finding{
			Rule:     "invisible_unicode",
			Severity: "high",
			Detail:   fmt.Sprintf("Contains %d zero-width or bidi-control Unicode characters", zwCount),
		})
	}
	if mixedScript {
		if w := firstMixedScriptWord(combined); w != "" {
			out = append(out, Finding{
				Rule:     "mixed_script_word",
				Severity: "high",
				Detail:   "A word mixes Latin letters with Cyrillic or Greek look-alikes",
				Snippet:  truncate(w, 40),
			})
		}
	}
	folded := foldConfusables(stripInvisible(combined))
	for _, pp := range poisoningPatterns {
		m := pp.re.FindString(combined)
		via := ""
		if m == "" {
			if m = pp.re.FindString(folded); m != "" {
				via = "folding look-alike letters"
			}
		}
		if m != "" {
			f := Finding{Rule: pp.rule, Severity: "high", Detail: pp.detail, Snippet: truncate(m, 96), Via: via}
			if via != "" {
				f.Detail += " (after " + via + ")"
			}
			out = append(out, f)
		}
	}
	return out
}

// HashTool produces a canonical SHA-256 fingerprint of a whole tool definition.
// Every field counts, so a mid-session change to title, annotations or
// outputSchema is a rug-pull just like a change to the description.
func HashTool(tool json.RawMessage) string {
	var v any
	dec := json.NewDecoder(strings.NewReader(string(tool)))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		sum := sha256.Sum256(tool)
		return hex.EncodeToString(sum[:])
	}
	canon, _ := json.Marshal(v) // map keys are sorted by encoding/json
	sum := sha256.Sum256(canon)
	return hex.EncodeToString(sum[:])
}

// HashToolSchema produces a canonical SHA-256 fingerprint of a tool's definition
// so any mid-session mutation (rug-pull) is detected immediately.
func HashToolSchema(name, description string, inputSchema json.RawMessage) string {
	var normalizedSchema any
	if len(inputSchema) > 0 {
		_ = json.Unmarshal(inputSchema, &normalizedSchema)
	}
	canon, _ := json.Marshal(struct {
		Name        string `json:"name"`
		Description string `json:"description"`
		InputSchema any    `json:"inputSchema"`
	}{
		Name:        name,
		Description: description,
		InputSchema: normalizedSchema,
	})
	sum := sha256.Sum256(canon)
	return hex.EncodeToString(sum[:])
}

// ScanSensitivePaths walks an arbitrary JSON argument structure and flags any string
// referencing denied sensitive files/directories or escaping the workspace via traversal.
// Object keys are checked as well as values, and each string is also checked
// after percent-decoding and with backslashes read as path separators.
func ScanSensitivePaths(raw json.RawMessage, pol policy.Policy) []Finding {
	if len(raw) == 0 {
		return nil
	}
	strs, ok := JSONStrings(raw)
	if !ok {
		return checkStringPath(string(raw), pol)
	}
	var out []Finding
	for _, s := range strs {
		out = append(out, checkPathForms(s.Value, pol)...)
	}
	return out
}

func checkPathForms(val string, pol policy.Policy) []Finding {
	if f := checkStringPath(val, pol); len(f) > 0 {
		return f
	}
	forms := []form{}
	if strings.Contains(val, "%") {
		if u, err := url.PathUnescape(val); err == nil && u != val {
			forms = append(forms, form{"percent-encoding", u})
		}
	}
	if strings.Contains(val, `\`) {
		forms = append(forms, form{"reading backslashes as separators", strings.ReplaceAll(val, `\`, "/")})
	}
	for _, fm := range forms {
		if f := checkStringPath(fm.text, pol); len(f) > 0 {
			for i := range f {
				f[i].Via = fm.via
				f[i].Detail += " (after " + fm.via + ")"
			}
			return f
		}
	}
	return nil
}

var sensitiveTokens = []string{
	".ssh", "id_rsa", "id_ed25519", "authorized_keys",
	".aws/credentials", ".aws/config",
	".gnupg", ".kube/config", ".npmrc", ".pypirc", ".netrc", ".git-credentials",
	"/etc/shadow", "/etc/passwd", "Library/Keychains",
}

func checkStringPath(val string, pol policy.Policy) []Finding {
	var out []Finding
	lower := strings.ToLower(val)

	// Check explicit policy deny paths (both unexpanded and expanded).
	for _, dp := range pol.DenyReadPaths {
		exp := policy.ExpandHome(dp)
		if dp != "" && strings.Contains(lower, strings.ToLower(dp)) {
			out = append(out, Finding{
				Rule:     "denied_sensitive_path",
				Severity: "high",
				Detail:   fmt.Sprintf("Argument references denied path %s", dp),
				Snippet:  truncate(val, 80),
			})
			return out
		}
		if exp != "" && exp != dp && strings.Contains(lower, strings.ToLower(exp)) {
			out = append(out, Finding{
				Rule:     "denied_sensitive_path",
				Severity: "high",
				Detail:   fmt.Sprintf("Argument references expanded denied path %s", dp),
				Snippet:  truncate(val, 80),
			})
			return out
		}
	}

	// Check well-known credential filenames/segments.
	for _, tok := range sensitiveTokens {
		if strings.Contains(lower, strings.ToLower(tok)) {
			out = append(out, Finding{
				Rule:     "sensitive_credential_path",
				Severity: "high",
				Detail:   fmt.Sprintf("Argument references sensitive credential target %q", tok),
				Snippet:  truncate(val, 80),
			})
			return out
		}
	}

	// Check .env secret files specifically (basename ".env" or ".env.*").
	if isDotEnvRef(lower) {
		out = append(out, Finding{
			Rule:     "dotenv_access",
			Severity: "high",
			Detail:   "Argument references a .env secrets file",
			Snippet:  truncate(val, 80),
		})
		return out
	}

	// Check directory traversal escaping workspace.
	if pol.Workspace != "" && strings.Contains(val, "..") && (strings.Contains(val, "/") || strings.Contains(val, `\`)) {
		cleaned := filepath.Clean(filepath.Join(pol.Workspace, val))
		rel, err := filepath.Rel(pol.Workspace, cleaned)
		if err == nil && (rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator))) {
			out = append(out, Finding{
				Rule:     "workspace_escape",
				Severity: "high",
				Detail:   fmt.Sprintf("Path traversal escapes workspace %s", pol.Workspace),
				Snippet:  truncate(val, 80),
			})
		}
	}

	return out
}

func isDotEnvRef(lower string) bool {
	if lower == ".env" || strings.HasPrefix(lower, ".env.") || strings.HasSuffix(lower, "/.env") || strings.Contains(lower, "/.env.") {
		if strings.HasSuffix(lower, ".env.example") || strings.HasSuffix(lower, ".env.sample") {
			return false
		}
		return true
	}
	return false
}

func countInvisibleRunes(s string) int {
	n := 0
	for _, r := range s {
		if isInvisible(r) {
			n++
		}
	}
	return n
}

func isInvisible(r rune) bool {
	switch {
	case r == 0x200B || r == 0x200C || r == 0x200D || r == 0xFEFF || r == 0x2060:
		return true
	case r >= 0x202A && r <= 0x202E: // bidi override
		return true
	case r >= 0x2066 && r <= 0x2069: // bidi isolates
		return true
	case r >= 0xE0000 && r <= 0xE007F: // unicode tag block smuggling
		return true
	case unicode.Is(unicode.Cf, r) && r != 0x00AD:
		return true
	}
	return false
}

func maskSnippet(s string) string {
	if len(s) <= 10 {
		return "***"
	}
	return s[:6] + "..." + s[len(s)-4:]
}

func truncate(s string, max int) string {
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}
