package policy

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// SecretAction controls what CageMCP does when a secret pattern is detected.
type SecretAction string

const (
	SecretBlock  SecretAction = "block"
	SecretRedact SecretAction = "redact"
	SecretAlert  SecretAction = "alert"
)

// Policy defines runtime security boundaries enforced around a wrapped MCP server.
type Policy struct {
	Name                   string       `json:"name"`
	Workspace              string       `json:"workspace"`
	DenyReadPaths          []string     `json:"deny_read_paths"`
	DenyWritePaths         []string     `json:"deny_write_paths"`
	DenyOutboundNetwork    bool         `json:"deny_outbound_network"`
	AllowedDomains         []string     `json:"allowed_domains"`
	BlockedTools           []string     `json:"blocked_tools"`
	BlockToolPoisoning     bool         `json:"block_tool_poisoning"`
	BlockRugPull           bool         `json:"block_rug_pull"`
	BlockSensitivePathArgs bool         `json:"block_sensitive_path_args"`
	OutboundSecretAction   SecretAction `json:"outbound_secret_action"`
	ResponseSecretAction   SecretAction `json:"response_secret_action"`
	// ResponseInjectionAction applies when a tool result or a server-initiated
	// request carries instruction-like text. "alert" records it and forwards;
	// "block" replaces the message with a JSON-RPC error.
	ResponseInjectionAction SecretAction `json:"response_injection_action"`
}

// DefaultSensitivePaths are host paths that coding agents and MCP servers
// should never silently read without explicit operator consent.
func DefaultSensitivePaths() []string {
	return []string{
		"~/.ssh",
		"~/.aws",
		"~/.gnupg",
		"~/.kube",
		"~/.npmrc",
		"~/.pypirc",
		"~/.netrc",
		"~/.git-credentials",
		"~/.docker/config.json",
		"~/.config/gh",
		"~/Library/Keychains",
		"~/Library/Application Support/Google/Chrome",
		"/etc/shadow",
	}
}

// Strict returns a deny-by-default runtime security policy suitable for untrusted MCP servers.
func Strict(workspace string) Policy {
	return Policy{
		Name:                    "strict",
		Workspace:               cleanWorkspace(workspace),
		DenyReadPaths:           DefaultSensitivePaths(),
		DenyWritePaths:          DefaultSensitivePaths(),
		DenyOutboundNetwork:     true,
		AllowedDomains:          []string{"localhost", "127.0.0.1"},
		BlockToolPoisoning:      true,
		BlockRugPull:            true,
		BlockSensitivePathArgs:  true,
		OutboundSecretAction:    SecretBlock,
		ResponseSecretAction:    SecretRedact,
		ResponseInjectionAction: SecretAlert,
	}
}

// Balanced permits outbound network while still kernel-denying credential directories,
// blocking rug-pulls and tool poisoning, and redacting leaked secrets.
func Balanced(workspace string) Policy {
	p := Strict(workspace)
	p.Name = "balanced"
	p.DenyOutboundNetwork = false
	p.ResponseSecretAction = SecretRedact
	return p
}

// Load resolves either a named preset ("strict", "balanced") or a JSON policy file.
func Load(spec, workspace string) (Policy, error) {
	switch strings.ToLower(strings.TrimSpace(spec)) {
	case "", "strict":
		return Strict(workspace), nil
	case "balanced":
		return Balanced(workspace), nil
	}

	raw, err := os.ReadFile(spec)
	if err != nil {
		return Policy{}, fmt.Errorf("read policy %q: %w", spec, err)
	}
	p := Strict(workspace)
	if err := json.Unmarshal(raw, &p); err != nil {
		return Policy{}, fmt.Errorf("parse policy %q: %w", spec, err)
	}
	if p.Workspace == "" {
		p.Workspace = cleanWorkspace(workspace)
	} else {
		p.Workspace = cleanWorkspace(p.Workspace)
	}
	if p.Name == "" {
		p.Name = filepath.Base(spec)
	}
	return p, nil
}

// ExpandHome resolves a leading "~" against the current user's home directory.
func ExpandHome(path string) string {
	if path == "" {
		return ""
	}
	if path == "~" || strings.HasPrefix(path, "~/") {
		home, err := os.UserHomeDir()
		if err != nil || home == "" {
			return path
		}
		if path == "~" {
			return home
		}
		return filepath.Join(home, path[2:])
	}
	return path
}

// IsToolBlocked returns true if the tool name matches any blocked pattern.
func (p Policy) IsToolBlocked(name string) bool {
	lower := strings.ToLower(name)
	for _, b := range p.BlockedTools {
		if strings.ToLower(strings.TrimSpace(b)) == lower {
			return true
		}
	}
	return false
}

func cleanWorkspace(ws string) string {
	if ws == "" {
		if cwd, err := os.Getwd(); err == nil {
			ws = cwd
		}
	}
	if abs, err := filepath.Abs(ExpandHome(ws)); err == nil {
		return abs
	}
	return ws
}
