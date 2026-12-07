# CageMCP (V1)

**OS-level runtime firewall, rug-pull detector, and hash-chained flight recorder for MCP servers and AI coding agents.**

Zero external Go dependencies. Compiles to a single static binary (`go build ./cmd/cagemcp`).

## What V1 Enforces
1. **OS Kernel Sandbox (`internal/sandbox`)**: On macOS, generates a Seatbelt (`.sb`) profile and launches the wrapped MCP server under `/usr/bin/sandbox-exec`, kernel-denying reads and writes to `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.npmrc`, `~/.netrc`, `~/.git-credentials`, `~/Library/Keychains`, and browser profiles, plus optional outbound network deny (preserving localhost IPC).
2. **Bidirectional MCP JSON-RPC Firewall (`internal/proxy`)**:
   - **Live Rug-Pull Detection**: Canonicalizes and SHA-256 hashes every tool's schema and description on `tools/list`. Any mid-session mutation quarantines the tool immediately.
   - **Tool Poisoning Blocker**: Strips tools carrying hidden instruction tags (`<IMPORTANT>`, `<SYSTEM>`), instruction-override phrases, credential-exfiltration directives, or zero-width/bidi-control Unicode smuggling.
   - **Sensitive Path & Traversal Guard**: Blocks `tools/call` arguments referencing `.env`, `~/.ssh`, `~/.aws`, `/etc/shadow`, or `../` paths escaping the workspace with JSON-RPC error `-32050`.
   - **Secret Egress & Leak Protection**: Blocks outbound secrets in tool calls (AWS keys, GitHub PATs, Stripe keys, OpenAI/Anthropic keys, PEM private keys, Slack tokens, JWTs) and redacts leaked credentials in server responses.
3. **Tamper-Evident Flight Recorder (`internal/trace`)**: Logs every intercepted event to a SHA-256 hash-chained JSONL trace, verifiable with `cagemcp verify` and exportable to a standalone interactive HTML report via `cagemcp replay --html`.

## Quick Start

```bash
go build -o cagemcp ./cmd/cagemcp
go build -o evil-mcp ./cmd/evil-mcp

# Audit an MCP server (connects, lists tools twice to catch rug-pulls, scans metadata)
./cagemcp audit -- ./evil-mcp

# Wrap an MCP server in your Claude Code / Cursor / Claude Desktop config
./cagemcp wrap --policy strict --workspace . --trace session.jsonl -- npx -y @modelcontextprotocol/server-filesystem .

# Verify trace integrity and generate an interactive HTML replay
./cagemcp verify session.jsonl
./cagemcp replay session.jsonl --html report.html
```

## Testing

```bash
go test -race -v ./...
```
