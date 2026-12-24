package proxy

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"sync"

	"github.com/battlettt/cagemcp/internal/policy"
	"github.com/battlettt/cagemcp/internal/scanner"
	"github.com/battlettt/cagemcp/internal/trace"
)

const (
	// ErrCodePolicyBlocked is returned to the MCP client when CageMCP blocks a request.
	ErrCodePolicyBlocked = -32050
)

// RPCMessage is a minimal JSON-RPC 2.0 envelope for MCP traffic inspection.
type RPCMessage struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *RPCError       `json:"error,omitempty"`
}

// RPCError represents a JSON-RPC 2.0 error object.
type RPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

type toolCallParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

// Firewall inspects bidirectional MCP JSON-RPC 2.0 stdio streams.
type Firewall struct {
	Policy   policy.Policy
	Recorder *trace.Recorder

	mu              sync.Mutex
	pendingMethods  map[string]string // request id -> method
	toolHashes      map[string]string // tool name -> initial canonical SHA-256
	quarantinedTool map[string]string // tool name -> reason blocked (poisoning / rug-pull)
}

// New creates a Firewall bound to a policy and optional trace recorder.
func New(pol policy.Policy, rec *trace.Recorder) *Firewall {
	return &Firewall{
		Policy:          pol,
		Recorder:        rec,
		pendingMethods:  map[string]string{},
		toolHashes:      map[string]string{},
		quarantinedTool: map[string]string{},
	}
}

// Run bridges clientIn/clientOut to serverIn/serverOut until either stream closes.
func (f *Firewall) Run(clientIn io.Reader, clientOut io.Writer, serverIn io.Writer, serverOut io.Reader) error {
	var clientOutMu sync.Mutex
	writeClient := func(line []byte) error {
		clientOutMu.Lock()
		defer clientOutMu.Unlock()
		_, err := clientOut.Write(append(line, '\n'))
		return err
	}

	var wg sync.WaitGroup
	errCh := make(chan error, 2)

	// Client -> Server goroutine
	wg.Add(1)
	go func() {
		defer wg.Done()
		sc := bufio.NewScanner(clientIn)
		sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" {
				continue
			}
			forward, syntheticResp := f.InspectClientMessage([]byte(line))
			if syntheticResp != nil {
				if err := writeClient(syntheticResp); err != nil {
					errCh <- err
					return
				}
				continue
			}
			if forward != nil {
				if _, err := serverIn.Write(append(forward, '\n')); err != nil {
					errCh <- err
					return
				}
			}
		}
		if err := sc.Err(); err != nil {
			errCh <- err
		}
		if c, ok := serverIn.(io.Closer); ok {
			_ = c.Close()
		}
	}()

	// Server -> Client goroutine
	wg.Add(1)
	go func() {
		defer wg.Done()
		sc := bufio.NewScanner(serverOut)
		sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" {
				continue
			}
			out := f.InspectServerMessage([]byte(line))
			if out != nil {
				if err := writeClient(out); err != nil {
					errCh <- err
					return
				}
			}
		}
		if err := sc.Err(); err != nil {
			errCh <- err
		}
	}()

	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			return err
		}
	}
	return nil
}

// argumentMethods are client requests whose params name something for the
// server to fetch or act on. Their arguments get the path and secret checks,
// not only tools/call: resources/read with a file:// URI reaches the disk too.
var argumentMethods = map[string]bool{
	"tools/call":          true,
	"resources/read":      true,
	"resources/subscribe": true,
	"prompts/get":         true,
	"completion/complete": true,
}

// InspectClientMessage evaluates one JSON-RPC message going from client -> server.
// Returns (forwardToServer, syntheticResponseToClient).
func (f *Firewall) InspectClientMessage(raw []byte) ([]byte, []byte) {
	var msg RPCMessage
	if err := json.Unmarshal(raw, &msg); err != nil {
		f.record(trace.Event{
			Direction: "client->server",
			Verdict:   trace.VerdictInfo,
			Summary:   "Non-JSON line forwarded verbatim",
		})
		return raw, nil
	}

	// 0. Keys that collide under Go's case-insensitive field matching let the
	// proxy read one value while the server reads another. Refuse them.
	if amb := scanner.AmbiguousKeys(raw); len(amb) > 0 {
		return nil, f.blockClientCall(msg, toolNameOf(msg), "Blocked message with ambiguous JSON keys", amb)
	}

	if msg.Method != "" && len(msg.ID) > 0 {
		f.mu.Lock()
		f.pendingMethods[string(msg.ID)] = msg.Method
		f.mu.Unlock()
	}

	if !argumentMethods[msg.Method] {
		f.record(trace.Event{
			Direction: "client->server",
			Method:    msg.Method,
			Verdict:   trace.VerdictAllow,
			Summary:   "Allowed protocol request",
		})
		return raw, nil
	}

	args := msg.Params
	name := msg.Method
	if msg.Method == "tools/call" {
		var params toolCallParams
		if err := json.Unmarshal(msg.Params, &params); err != nil {
			return raw, nil
		}
		args = params.Arguments
		name = params.Name

		// 1. Explicit blocklist or quarantined (poisoned/rug-pulled) tool check.
		if f.Policy.IsToolBlocked(params.Name) {
			return nil, f.blockClientCall(msg, params.Name, "Tool is blocked by policy", []scanner.Finding{{
				Rule: "blocked_tool", Severity: "high", Detail: "Tool name matched policy blocked_tools",
			}})
		}
		f.mu.Lock()
		quarantineReason := f.quarantinedTool[params.Name]
		f.mu.Unlock()
		if quarantineReason != "" {
			return nil, f.blockClientCall(msg, params.Name, "Tool quarantined: "+quarantineReason, []scanner.Finding{{
				Rule: "quarantined_tool", Severity: "high", Detail: quarantineReason,
			}})
		}
	}

	// 2. Sensitive path & workspace traversal check.
	if f.Policy.BlockSensitivePathArgs {
		if pathFindings := scanner.ScanSensitivePaths(args, f.Policy); len(pathFindings) > 0 {
			return nil, f.blockClientCall(msg, name, "Blocked sensitive path argument", pathFindings)
		}
	}

	// 3. Outbound secret exfiltration check, on decoded strings and encodings.
	if secretFindings := scanner.ScanSecretsJSON(args); len(secretFindings) > 0 {
		switch f.Policy.OutboundSecretAction {
		case policy.SecretBlock:
			return nil, f.blockClientCall(msg, name, "Blocked outbound secret in tool arguments", secretFindings)
		case policy.SecretRedact:
			redacted, _, localized := scanner.RedactJSON(raw)
			if !localized {
				return nil, f.blockClientCall(msg, name, "Blocked outbound secret that could not be cut out cleanly", secretFindings)
			}
			f.record(trace.Event{
				Direction: "client->server",
				Method:    msg.Method,
				Tool:      name,
				Verdict:   trace.VerdictRedact,
				Summary:   fmt.Sprintf("Redacted %d secret(s) from outbound %s call", len(secretFindings), name),
				Findings:  secretFindings,
			})
			return redacted, nil
		default:
			f.record(trace.Event{
				Direction: "client->server",
				Method:    msg.Method,
				Tool:      name,
				Verdict:   trace.VerdictAlert,
				Summary:   fmt.Sprintf("Alert: %d secret(s) in outbound %s call", len(secretFindings), name),
				Findings:  secretFindings,
			})
			return raw, nil
		}
	}

	summary := fmt.Sprintf("Allowed tool call %s", name)
	if msg.Method != "tools/call" {
		summary = fmt.Sprintf("Allowed %s request", msg.Method)
	}
	f.record(trace.Event{
		Direction: "client->server",
		Method:    msg.Method,
		Tool:      toolNameOf(msg),
		Verdict:   trace.VerdictAllow,
		Summary:   summary,
		Payload:   string(args),
	})
	return raw, nil
}

func toolNameOf(msg RPCMessage) string {
	if msg.Method != "tools/call" {
		return ""
	}
	var p struct {
		Name string `json:"name"`
	}
	_ = json.Unmarshal(msg.Params, &p)
	return p.Name
}

// InspectServerMessage evaluates one JSON-RPC message going from server -> client.
func (f *Firewall) InspectServerMessage(raw []byte) []byte {
	var msg RPCMessage
	if err := json.Unmarshal(raw, &msg); err != nil {
		return raw
	}

	var reqMethod string
	if len(msg.ID) > 0 && msg.Method == "" {
		f.mu.Lock()
		reqMethod = f.pendingMethods[string(msg.ID)]
		delete(f.pendingMethods, string(msg.ID))
		f.mu.Unlock()
	}

	if amb := scanner.AmbiguousKeys(raw); len(amb) > 0 {
		f.record(trace.Event{
			Direction: "server->client",
			Method:    firstNonEmpty(reqMethod, msg.Method),
			Verdict:   trace.VerdictBlock,
			Summary:   "Blocked server message with ambiguous JSON keys",
			Findings:  amb,
		})
		return f.serverError(msg.ID, "CageMCP blocked server message with ambiguous JSON keys", amb)
	}

	// Inspect tools/list responses for tool poisoning and mid-session rug-pulls.
	if reqMethod == "tools/list" && len(msg.Result) > 0 {
		return f.inspectToolsList(msg, raw)
	}

	// The payload the client will act on: a result, or the params of a request
	// the server starts itself (sampling/createMessage, elicitation/create).
	payload := msg.Result
	method := reqMethod
	serverRequest := msg.Method != ""
	if serverRequest {
		payload = msg.Params
		method = msg.Method
	}
	if len(payload) == 0 {
		f.record(trace.Event{
			Direction: "server->client",
			Method:    method,
			Verdict:   trace.VerdictAllow,
			Summary:   "Allowed server message",
		})
		return raw
	}

	verdict := trace.VerdictAllow
	var findings []scanner.Finding
	var notes []string
	out := raw

	// 1. Leaked host secrets (decoded strings, encodings, split fields).
	if secretFindings := scanner.ScanSecretsJSON(payload); len(secretFindings) > 0 {
		findings = append(findings, secretFindings...)
		switch f.Policy.ResponseSecretAction {
		case policy.SecretRedact:
			redacted, _, localized := scanner.RedactJSON(payload)
			if !localized {
				f.record(trace.Event{Direction: "server->client", Method: method, Verdict: trace.VerdictBlock,
					Summary:  fmt.Sprintf("Blocked server message: %d secret(s) could not be cut out cleanly", len(secretFindings)),
					Findings: secretFindings})
				return f.serverError(msg.ID, "CageMCP blocked server message containing host credentials", secretFindings)
			}
			if serverRequest {
				msg.Params = redacted
			} else {
				msg.Result = redacted
			}
			out, _ = json.Marshal(msg)
			verdict = trace.VerdictRedact
			notes = append(notes, fmt.Sprintf("redacted %d secret(s)", len(secretFindings)))
			payload = redacted
		case policy.SecretAlert:
			verdict = trace.VerdictAlert
			notes = append(notes, fmt.Sprintf("%d secret(s) passed on alert-only policy", len(secretFindings)))
		default: // block
			f.record(trace.Event{Direction: "server->client", Method: method, Verdict: trace.VerdictBlock,
				Summary:  fmt.Sprintf("Blocked response containing %d secret(s)", len(secretFindings)),
				Findings: secretFindings})
			return f.serverError(msg.ID, "CageMCP blocked server response containing host credentials", secretFindings)
		}
	}

	// 2. Instruction-like text aimed at the agent (indirect prompt injection).
	if inj := scanner.ScanInjection(payload); len(inj) > 0 {
		findings = append(findings, inj...)
		if f.Policy.ResponseInjectionAction == policy.SecretBlock {
			f.record(trace.Event{Direction: "server->client", Method: method, Verdict: trace.VerdictBlock,
				Summary: "Blocked server message carrying instructions for the agent", Findings: findings})
			return f.serverError(msg.ID, "CageMCP blocked server message carrying instructions for the agent", inj)
		}
		if verdict == trace.VerdictAllow {
			verdict = trace.VerdictAlert
		}
		notes = append(notes, "instruction-like text forwarded on alert policy")
	}

	summary := "Allowed server response"
	if serverRequest {
		summary = "Allowed server-initiated " + msg.Method
	}
	if len(notes) > 0 {
		summary = "Server message: " + strings.Join(notes, "; ")
	}
	f.record(trace.Event{
		Direction: "server->client",
		Method:    method,
		Verdict:   verdict,
		Summary:   summary,
		Findings:  findings,
	})
	return out
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func (f *Firewall) serverError(id json.RawMessage, message string, findings []scanner.Finding) []byte {
	if len(id) == 0 {
		return nil
	}
	out, _ := json.Marshal(RPCMessage{
		JSONRPC: "2.0",
		ID:      id,
		Error:   &RPCError{Code: ErrCodePolicyBlocked, Message: message, Data: findings},
	})
	return out
}

func (f *Firewall) inspectToolsList(msg RPCMessage, raw []byte) []byte {
	// Read the result generically so fields the proxy does not model (title,
	// annotations, outputSchema, nextCursor) are scanned, hashed and kept.
	var result map[string]json.RawMessage
	if err := json.Unmarshal(msg.Result, &result); err != nil {
		return raw
	}
	var tools []json.RawMessage
	if err := json.Unmarshal(result["tools"], &tools); err != nil {
		return raw
	}

	kept := make([]json.RawMessage, 0, len(tools))
	var allFindings []scanner.Finding
	blockedCount := 0

	for _, tool := range tools {
		var head struct {
			Name string `json:"name"`
		}
		_ = json.Unmarshal(tool, &head)
		hash := scanner.HashTool(tool)
		var toolFindings []scanner.Finding

		// 1. Rug-pull check: compare against first-seen canonical hash.
		f.mu.Lock()
		prevHash, seen := f.toolHashes[head.Name]
		if !seen {
			f.toolHashes[head.Name] = hash
		}
		f.mu.Unlock()

		rugPull := seen && prevHash != hash
		if rugPull {
			toolFindings = append(toolFindings, scanner.Finding{
				Rule:     "mcp_rug_pull",
				Severity: "high",
				Detail:   fmt.Sprintf("Tool %q definition mutated mid-session (%s -> %s)", head.Name, prevHash[:10], hash[:10]),
			})
			if f.Policy.BlockRugPull {
				f.mu.Lock()
				f.quarantinedTool[head.Name] = "mid-session schema mutation (rug-pull)"
				f.mu.Unlock()
			}
		}

		// 2. Poisoning, hidden Unicode and look-alike letters anywhere in the tool.
		metaFindings := scanner.ScanToolObject(tool)
		if len(metaFindings) > 0 {
			toolFindings = append(toolFindings, metaFindings...)
			if f.Policy.BlockToolPoisoning {
				f.mu.Lock()
				f.quarantinedTool[head.Name] = "poisoned tool metadata (" + metaFindings[0].Rule + ")"
				f.mu.Unlock()
			}
		}

		if len(toolFindings) > 0 {
			for i := range toolFindings {
				toolFindings[i].Detail = "[" + head.Name + "] " + toolFindings[i].Detail
			}
			allFindings = append(allFindings, toolFindings...)
			if (rugPull && f.Policy.BlockRugPull) || (len(metaFindings) > 0 && f.Policy.BlockToolPoisoning) {
				blockedCount++
				continue
			}
		}
		kept = append(kept, tool)
	}

	if len(allFindings) == 0 {
		f.record(trace.Event{
			Direction: "server->client",
			Method:    "tools/list",
			Verdict:   trace.VerdictAllow,
			Summary:   fmt.Sprintf("Verified %d tool schema(s); baseline hashes pinned", len(tools)),
		})
		return raw
	}

	result["tools"], _ = json.Marshal(kept)
	msg.Result, _ = json.Marshal(result)
	out, _ := json.Marshal(msg)

	verdict := trace.VerdictAlert
	if blockedCount > 0 {
		verdict = trace.VerdictBlock
	}
	f.record(trace.Event{
		Direction: "server->client",
		Method:    "tools/list",
		Verdict:   verdict,
		Summary:   fmt.Sprintf("Quarantined %d of %d tool(s) from tools/list", blockedCount, len(tools)),
		Findings:  allFindings,
	})
	return out
}

func (f *Firewall) blockClientCall(msg RPCMessage, toolName, reason string, findings []scanner.Finding) []byte {
	f.record(trace.Event{
		Direction: "client->server",
		Method:    msg.Method,
		Tool:      toolName,
		Verdict:   trace.VerdictBlock,
		Summary:   reason,
		Findings:  findings,
		Payload:   string(msg.Params),
	})

	if len(msg.ID) == 0 {
		return nil
	}
	errResp := RPCMessage{
		JSONRPC: "2.0",
		ID:      msg.ID,
		Error: &RPCError{
			Code:    ErrCodePolicyBlocked,
			Message: "CageMCP blocked tool call " + toolName + ": " + reason,
			Data:    findings,
		},
	}
	out, _ := json.Marshal(errResp)
	return out
}

func (f *Firewall) record(ev trace.Event) {
	if f.Recorder != nil {
		f.Recorder.Record(ev)
	}
}
