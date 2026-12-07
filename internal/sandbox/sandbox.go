package sandbox

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/battlettt/cagemcp/internal/policy"
)

// Spec describes the resolved OS sandbox wrapping strategy for a command.
type Spec struct {
	Mode        string // seatbelt, off
	ProfilePath string
	Command     string
	Args        []string
	Notes       string
}

// BuildSeatbeltProfile generates a macOS Seatbelt (.sb) profile that permits
// normal runtime execution and workspace access while kernel-denying reads and
// writes to sensitive credential directories (and optionally outbound network).
func BuildSeatbeltProfile(pol policy.Policy) string {
	var b strings.Builder
	b.WriteString("(version 1)\n")
	b.WriteString("(allow default)\n")
	b.WriteString("; CageMCP runtime OS boundary: deny sensitive credential trees\n")

	seen := map[string]bool{}
	for _, raw := range pol.DenyReadPaths {
		exp := policy.ExpandHome(raw)
		if exp == "" || !filepath.IsAbs(exp) || seen[exp] {
			continue
		}
		seen[exp] = true
		esc := escapeSB(exp)
		// Deny both literal path and all children so neither stat nor open succeeds.
		fmt.Fprintf(&b, "(deny file-read* (literal \"%s\"))\n", esc)
		fmt.Fprintf(&b, "(deny file-read* (subpath \"%s\"))\n", esc)
	}

	seenW := map[string]bool{}
	for _, raw := range pol.DenyWritePaths {
		exp := policy.ExpandHome(raw)
		if exp == "" || !filepath.IsAbs(exp) || seenW[exp] {
			continue
		}
		seenW[exp] = true
		esc := escapeSB(exp)
		fmt.Fprintf(&b, "(deny file-write* (literal \"%s\"))\n", esc)
		fmt.Fprintf(&b, "(deny file-write* (subpath \"%s\"))\n", esc)
	}

	if pol.DenyOutboundNetwork {
		b.WriteString("; Deny outbound network except localhost IPC\n")
		b.WriteString("(deny network-outbound)\n")
		b.WriteString("(allow network-outbound (local ip \"localhost:*\"))\n")
		b.WriteString("(allow network-outbound (remote ip \"localhost:*\"))\n")
		b.WriteString("(allow network-outbound (remote unix-socket))\n")
	}

	return b.String()
}

// Prepare wraps a command and its arguments with an OS sandbox when supported.
// Caller should invoke Cleanup() once the child process exits.
func Prepare(mode string, pol policy.Policy, command string, args []string) (*Spec, func(), error) {
	cleanup := func() {}
	m := strings.ToLower(strings.TrimSpace(mode))
	if m == "" {
		m = "auto"
	}

	if m == "off" || m == "none" {
		return &Spec{
			Mode:    "off",
			Command: command,
			Args:    args,
			Notes:   "OS sandbox disabled by operator; MCP protocol firewall still active",
		}, cleanup, nil
	}

	if runtime.GOOS == "darwin" && (m == "auto" || m == "seatbelt") {
		if sbBin, err := exec.LookPath("sandbox-exec"); err == nil {
			profile := BuildSeatbeltProfile(pol)
			tmp, err := os.CreateTemp("", "cagemcp-*.sb")
			if err != nil {
				return nil, cleanup, fmt.Errorf("create seatbelt profile: %w", err)
			}
			if _, err := tmp.WriteString(profile); err != nil {
				tmp.Close()
				os.Remove(tmp.Name())
				return nil, cleanup, fmt.Errorf("write seatbelt profile: %w", err)
			}
			if err := tmp.Close(); err != nil {
				os.Remove(tmp.Name())
				return nil, cleanup, err
			}
			cleanup = func() { _ = os.Remove(tmp.Name()) }
			wrappedArgs := append([]string{"-f", tmp.Name(), command}, args...)
			return &Spec{
				Mode:        "seatbelt",
				ProfilePath: tmp.Name(),
				Command:     sbBin,
				Args:        wrappedArgs,
				Notes:       fmt.Sprintf("macOS Seatbelt active (%d denied paths, deny_network=%v)", len(pol.DenyReadPaths), pol.DenyOutboundNetwork),
			}, cleanup, nil
		}
		if m == "seatbelt" {
			return nil, cleanup, fmt.Errorf("sandbox-exec binary not found on PATH")
		}
	}

	return &Spec{
		Mode:    "off",
		Command: command,
		Args:    args,
		Notes:   fmt.Sprintf("OS sandbox unavailable on %s; MCP protocol firewall active", runtime.GOOS),
	}, cleanup, nil
}

func escapeSB(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return s
}
