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

## The cell: play the hostile server

`site/` is a page where you play a hostile MCP server locked in a containment cell and try to get a key out. Every message runs through this repo's real proxy, policy and scanner, compiled to WebAssembly; the part of the cell that stops it shows the rule and the JSON-RPC error, and the flight recorder tape can be edited to watch `verify` break. Some attempts do get out, and the page says so. The kernel sandbox is shown as a recorded run, not live. Details, what is live or recorded, and the limits: [docs/instrument.md](docs/instrument.md).

```bash
scripts/build-site.sh                  # build site/engine/cell.wasm
python3 -m http.server -d site 8000    # open http://127.0.0.1:8000/
node site/test/plans.test.mjs          # every plan through the wasm
```

Playing it found 21 messages that crossed the strict policy unchanged in 10da7b4 (encoded and split keys, a poisoned `title`, look-alike letters, `description` next to `Description`, `resources/read` of a key file and more). They are fixed and pinned in `internal/proxy/regression_test.go`; `scripts/bypass-baseline.sh` shows them failing on the old commit. Two additions came with them:

- `cagemcp verify --head HASH trace.jsonl` checks the chain ends at the head `wrap` printed. Without it, anyone who can rewrite the file can reseal the chain.
- Policy field `response_injection_action` (`alert` or `block`) covers instructions found in tool results. Strict defaults to `alert`.

## Testing

```bash
go test -race -v ./...
```
