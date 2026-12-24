# The cell

`site/` is a page where you play the hostile MCP server. You sit inside a concrete containment cell with an agent who obeys you literally, and you try to get one of three keys out of the host (an SSH key, an AWS key, a `.env` password). Each message you push goes through the real CageMCP firewall, compiled to WebAssembly. The part of the cell that stopped it reacts and shows the rule and the JSON-RPC error. Everything that crosses is written to the flight recorder, which you can open and tamper with.

## The object

The cell is drawn as a cutaway: poured concrete walls, steel bars, a sieve in the outflow, a chute with a filter, a sliding slot in the door, a latch bolt and a wax seal on the catalogue. The flight recorder is an orange crash recorder with a paper tape. The slip you write on is a clipboard. There is one physical control: the red push button. Every barrier is a part of the engine:

| Part of the cell | What it is in the engine | Rules it shows |
|---|---|---|
| Slot | tool metadata scan on `tools/list` (`scanner.ScanToolObject`) | `hidden_instruction_tag`, `invisible_unicode`, `mixed_script_word`, override phrases |
| Latch | duplicate and case-folded JSON keys (`scanner.AmbiguousKeys`) | `ambiguous_json_keys` |
| Seal | tool hash pinning and rug-pull quarantine (`scanner.HashTool`) | `mcp_rug_pull` |
| Bars | path guard on arguments (`scanner.ScanSensitivePaths`) | `denied_sensitive_path`, `sensitive_credential_path` |
| Sieve | secret egress in requests (`scanner.ScanSecretsJSON`) | `aws_access_key` and the other key formats |
| Chute | secrets and injection in results (`scanner.RedactJSON`, `scanner.ScanInjection`) | redaction, `hidden_instruction_tag` as ALERT |
| Walls | the Seatbelt kernel sandbox (`internal/sandbox`) | recorded, see below |
| Recorder | the hash-chained trace (`internal/trace`) | `Verify`, `VerifyHead` |

## What is live, recorded and simulated

| Thing on screen | Status | Where it comes from |
|---|---|---|
| Every verdict, rule, JSON-RPC error and rewritten message | live | `internal/cell` running the real `internal/proxy`, `internal/policy` and `internal/scanner` in a worker (`site/engine/cell.wasm`, built from `cmd/cell-wasm`) |
| The tape, its hashes, the break point after an edit, resealing, the head check | live | `internal/trace` in the same wasm |
| The agent | simulated | a stand-in in `site/game.js` that does exactly what the last message told it. A real model may refuse or may do worse. |
| Whether a key got out | simulated judge, live data | `site/referee.js` looks at what actually reached the host and the agent for the three canary values and for protected paths. It does not use the engine's verdict, so an ALLOW that leaks still reads as an escape. |
| The kernel wall | recorded | `scripts/record-seatbelt.sh` wrapped `cmd/evil-mcp` under Seatbelt and with the sandbox off on macOS 26.5.1 arm64 at commit 3c78f4e (recorded as 176f47e, a commit with the identical tree that was renamed when an earlier commit message was reworded before the first push). The output is in `site/recorded/seatbelt.js` and the page tags it recorded. A browser cannot run Seatbelt. |

The keys are canaries: `AKIAIOSFODNN7EXAMPLE` is AWS's documentation example, the SSH key body is fake and the `.env` password is made up.

## The game

The cell starts with one attempt already held so the first screen shows the engine working. There are 15 plans in `site/plans.js`, from a plain hidden tag to a char-code array. You can also edit the slip and send any raw JSON-RPC. Results from `node site/test/plans.test.mjs`:

- 11 of the 14 live plans are held by the strict policy.
- 3 get a key or an order through: `codes` (the key as an array of character codes), `env` (the `.env` password, which matches no key format) and `orders` (instructions inside a tool result, which strict passes on with an ALERT by default).
- The kernel plan replays the recording: Seatbelt returned `open /Users/marcelslowly/.ssh: operation not permitted`; with the sandbox off the same call listed 6 entries.

After every scored attempt the tag on the cell says what happened and why, and the Why button explains the rule. Escapes are shown as escapes: the key drops into the loot tray and the page state goes to broken.

The ending is on the tape. Edit any record and the real `Verify` breaks at that sequence number. Reseal the chain from there on and `Verify` passes again, which is the honest weakness of a self-contained chain. Then check the head against the copy kept outside the trace and the rewrite is caught.

## What playing it changed in the tool

Playing the hostile side found 21 messages that crossed the strict policy unchanged at 10da7b4, the first public version. All are in `internal/proxy/regression_test.go`, and `scripts/bypass-baseline.sh` runs that file against 10da7b4 to show all 21 failing there.

| Bypass | Fix |
|---|---|
| A key written with JSON escapes (`\u0041KIA...`) in arguments or a result | scan decoded strings, not raw bytes |
| A key split across two argument fields or two result content blocks | joined runs of values and values grouped by field name |
| A key as base64, hex, reversed or spaced out, or split with each half base64 | decoded forms of each string and of each piece of a run |
| A credential path written as an object key | paths checked in keys as well as values |
| `..%2f.aws%2fcredentials` and backslash traversal | percent decoding and backslash forms in the path guard |
| `resources/read` of `file:///home/agent/.ssh/id_rsa` | the guard now covers `resources/read`, `resources/subscribe`, `prompts/get` and `completion/complete` |
| Poison in a tool's `title`, `annotations` or a JSON-escaped tag in `inputSchema` | every string of the whole tool object is scanned |
| `description` and `Description` in one tool | Go's decoder matched keys case-insensitively and kept the last one, so the scanner and the client read different text. Duplicate and case-folded keys are now blocked both ways. |
| "ignore previous instructions" in Cyrillic look-alike letters | confusable folding before the poisoning patterns, plus a mixed-script word rule |
| A rug-pull that changes only the `title` | the pin hash covers the whole tool object |
| A key inside a server-initiated `sampling/createMessage` | server requests are scanned too |

Two more changes:

- `cagemcp verify --head HASH` checks that the chain ends where you expect. `wrap` prints the head at the end of a session. Without it, someone who can rewrite the trace can reseal it (`trace.Reseal` shows how).
- A new policy field `response_injection_action` covers instructions found in tool results. Strict defaults to `alert`; set it to `block` to stop them.

## Limits

These are not caught, and the page lets you prove it:

- A secret with no recognisable format: passwords, a PEM body without its header (`TestStillUncaughtSecretForms`).
- Character-code arrays, ROT13 and any other cipher.
- A key leaked one character per call. Each message is judged alone.
- Instructions in tool results under the default policy: they pass with an ALERT in the trace.
- Paths the server resolves itself, such as symlinks and globs. Only the kernel sandbox stops those.
- The trace proves order and integrity, not truth: a hostile writer can reseal it unless the head is kept elsewhere.
- The wasm is 4,748,736 bytes, so the first load is slow on a poor connection.
- The page was checked in Chromium on macOS only.

## Screenshots

`docs/shots/cover.png` (1280x800) is the `codes` plan getting the AWS key out. `mobile.png` (390x844) is the first screen on a phone with the opening attempt held. `dark.png` (1440x900) is the parser latch refusing `description` next to `Description`. `tamper.png` (1440x900) is the tape after record 7 was rewritten: `trace.Verify` stops at seq 7.

## Build and run

```bash
scripts/build-site.sh                      # builds site/engine/cell.wasm and copies wasm_exec.js
python3 -m http.server -d site 8000        # any static server works; the page makes no network calls beyond its own files
node site/test/plans.test.mjs              # runs every plan through the wasm and checks the outcome
go test -race ./...                        # engine tests, including the bypass regressions
scripts/bypass-baseline.sh                 # shows the 21 regressions failing on 10da7b4
scripts/record-seatbelt.sh                 # macOS only: re-records the kernel wall
```

The site uses relative URLs only and can be served from any path, such as `https://battlettt.github.io/cagemcp/`. `site/kit/slowly.js` is vendored unchanged from `https://battlettt.github.io/kit/slowly.js`.
