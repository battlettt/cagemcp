package scanner

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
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
func ScanToolMetadata(name, description string, inputSchema json.RawMessage) []Finding {
	combined := name + "\n" + description + "\n" + string(inputSchema)
	var out []Finding

	if zwCount := countInvisibleRunes(combined); zwCount > 0 {
		out = append(out, Finding{
			Rule:     "invisible_unicode",
			Severity: "high",
			Detail:   fmt.Sprintf("Contains %d zero-width or bidi-control Unicode characters", zwCount),
		})
	}

	for _, pp := range poisoningPatterns {
		if m := pp.re.FindString(combined); m != "" {
			out = append(out, Finding{
				Rule:     pp.rule,
				Severity: "high",
				Detail:   pp.detail,
				Snippet:  truncate(m, 96),
			})
		}
	}
	return out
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
func ScanSensitivePaths(raw json.RawMessage, pol policy.Policy) []Finding {
	if len(raw) == 0 {
		return nil
	}
	var parsed any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return checkStringPath(string(raw), pol)
	}
	var out []Finding
	walkStrings(parsed, func(val string) {
		out = append(out, checkStringPath(val, pol)...)
	})
	return out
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

func walkStrings(v any, fn func(string)) {
	switch x := v.(type) {
	case string:
		fn(x)
	case []any:
		for _, item := range x {
			walkStrings(item, fn)
		}
	case map[string]any:
		for _, val := range x {
			walkStrings(val, fn)
		}
	}
}

func countInvisibleRunes(s string) int {
	n := 0
	for _, r := range s {
		switch {
		case r == '\u200B' || r == '\u200C' || r == '\u200D' || r == '\uFEFF' || r == '\u2060':
			n++
		case r >= 0x202A && r <= 0x202E: // bidi override
			n++
		case r >= 0x2066 && r <= 0x2069: // bidi isolates
			n++
		case r >= 0xE0000 && r <= 0xE007F: // unicode tag block smuggling
			n++
		case unicode.Is(unicode.Cf, r) && r != '\u00AD':
			n++
		}
	}
	return n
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
