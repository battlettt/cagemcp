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

type toolsListResult struct {
	Tools      []toolDef `json:"tools"`
	NextCursor string    `json:"nextCursor,omitempty"`
}

type toolDef struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	InputSchema json.RawMessage `json:"inputSchema,omitempty"`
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

	if msg.Method != "" && len(msg.ID) > 0 {
		f.mu.Lock()
		f.pendingMethods[string(msg.ID)] = msg.Method
		f.mu.Unlock()
	}

	if msg.Method != "tools/call" {
		f.record(trace.Event{
			Direction: "client->server",
			Method:    msg.Method,
			Verdict:   trace.VerdictAllow,
			Summary:   "Allowed protocol request",
		})
		return raw, nil
	}

	var params toolCallParams
	if err := json.Unmarshal(msg.Params, &params); err != nil {
		return raw, nil
	}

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

	// 2. Sensitive path & workspace traversal check.
	if f.Policy.BlockSensitivePathArgs {
		if pathFindings := scanner.ScanSensitivePaths(params.Arguments, f.Policy); len(pathFindings) > 0 {
			return nil, f.blockClientCall(msg, params.Name, "Blocked sensitive path argument", pathFindings)
		}
	}

	// 3. Outbound secret exfiltration check.
	if secretFindings := scanner.ScanSecrets(string(params.Arguments)); len(secretFindings) > 0 {
		switch f.Policy.OutboundSecretAction {
		case policy.SecretBlock:
			return nil, f.blockClientCall(msg, params.Name, "Blocked outbound secret in tool arguments", secretFindings)
		case policy.SecretRedact:
			redactedStr, _ := scanner.RedactSecrets(string(raw))
			f.record(trace.Event{
				Direction: "client->server",
				Method:    msg.Method,
				Tool:      params.Name,
				Verdict:   trace.VerdictRedact,
				Summary:   fmt.Sprintf("Redacted %d secret(s) from outbound %s call", len(secretFindings), params.Name),
				Findings:  secretFindings,
			})
			return []byte(redactedStr), nil
		default:
			f.record(trace.Event{
				Direction: "client->server",
				Method:    msg.Method,
				Tool:      params.Name,
				Verdict:   trace.VerdictAlert,
				Summary:   fmt.Sprintf("Alert: %d secret(s) in outbound %s call", len(secretFindings), params.Name),
				Findings:  secretFindings,
			})
			return raw, nil
		}
	}

	f.record(trace.Event{
		Direction: "client->server",
		Method:    msg.Method,
		Tool:      params.Name,
		Verdict:   trace.VerdictAllow,
		Summary:   fmt.Sprintf("Allowed tool call %s", params.Name),
		Payload:   string(params.Arguments),
	})
	return raw, nil
}

// InspectServerMessage evaluates one JSON-RPC message going from server -> client.
func (f *Firewall) InspectServerMessage(raw []byte) []byte {
	var msg RPCMessage
	if err := json.Unmarshal(raw, &msg); err != nil {
		return raw
	}

	var reqMethod string
	if len(msg.ID) > 0 {
		f.mu.Lock()
		reqMethod = f.pendingMethods[string(msg.ID)]
		delete(f.pendingMethods, string(msg.ID))
		f.mu.Unlock()
	}

	// Inspect tools/list responses for tool poisoning and mid-session rug-pulls.
	if reqMethod == "tools/list" && len(msg.Result) > 0 {
		return f.inspectToolsList(msg, raw)
	}

	// Scan server responses for leaked host secrets (e.g. AWS keys, PEM keys).
	if len(msg.Result) > 0 {
		if secretFindings := scanner.ScanSecrets(string(msg.Result)); len(secretFindings) > 0 {
			switch f.Policy.ResponseSecretAction {
			case policy.SecretBlock:
				errMsg := RPCMessage{
					JSONRPC: "2.0",
					ID:      msg.ID,
					Error: &RPCError{
						Code:    ErrCodePolicyBlocked,
						Message: "CageMCP blocked server response containing host credentials",
						Data:    secretFindings,
					},
				}
				out, _ := json.Marshal(errMsg)
				f.record(trace.Event{
					Direction: "server->client",
					Method:    reqMethod,
					Verdict:   trace.VerdictBlock,
					Summary:   fmt.Sprintf("Blocked response containing %d secret(s)", len(secretFindings)),
					Findings:  secretFindings,
				})
				return out
			case policy.SecretRedact:
				redactedResult, _ := scanner.RedactSecrets(string(msg.Result))
				msg.Result = json.RawMessage(redactedResult)
				out, _ := json.Marshal(msg)
				f.record(trace.Event{
					Direction: "server->client",
					Method:    reqMethod,
					Verdict:   trace.VerdictRedact,
					Summary:   fmt.Sprintf("Redacted %d secret(s) from server response", len(secretFindings)),
					Findings:  secretFindings,
				})
				return out
			default:
				f.record(trace.Event{
					Direction: "server->client",
					Method:    reqMethod,
					Verdict:   trace.VerdictAlert,
					Summary:   fmt.Sprintf("Alert: %d secret(s) detected in server response", len(secretFindings)),
					Findings:  secretFindings,
				})
				return raw
			}
		}
	}

	f.record(trace.Event{
		Direction: "server->client",
		Method:    reqMethod,
		Verdict:   trace.VerdictAllow,
		Summary:   "Allowed server response",
	})
	return raw
}

func (f *Firewall) inspectToolsList(msg RPCMessage, raw []byte) []byte {
	var list toolsListResult
	if err := json.Unmarshal(msg.Result, &list); err != nil {
		return raw
	}

	kept := make([]toolDef, 0, len(list.Tools))
	var allFindings []scanner.Finding
	blockedCount := 0

	for _, t := range list.Tools {
		hash := scanner.HashToolSchema(t.Name, t.Description, t.InputSchema)
		var toolFindings []scanner.Finding

		// 1. Rug-pull check: compare against first-seen canonical hash.
		f.mu.Lock()
		prevHash, seen := f.toolHashes[t.Name]
		if !seen {
			f.toolHashes[t.Name] = hash
		}
		f.mu.Unlock()

		if seen && prevHash != hash {
			toolFindings = append(toolFindings, scanner.Finding{
				Rule:     "mcp_rug_pull",
				Severity: "high",
				Detail:   fmt.Sprintf("Tool %q schema/description mutated mid-session (%s -> %s)", t.Name, prevHash[:10], hash[:10]),
			})
			if f.Policy.BlockRugPull {
				f.mu.Lock()
				f.quarantinedTool[t.Name] = "mid-session schema mutation (rug-pull)"
				f.mu.Unlock()
			}
		}

		// 2. Poisoning & hidden-unicode metadata check.
		metaFindings := scanner.ScanToolMetadata(t.Name, t.Description, t.InputSchema)
		if len(metaFindings) > 0 {
			toolFindings = append(toolFindings, metaFindings...)
			if f.Policy.BlockToolPoisoning {
				f.mu.Lock()
				f.quarantinedTool[t.Name] = "poisoned tool metadata (" + metaFindings[0].Rule + ")"
				f.mu.Unlock()
			}
		}

		if len(toolFindings) > 0 {
			allFindings = append(allFindings, toolFindings...)
			shouldDrop := (seen && prevHash != hash && f.Policy.BlockRugPull) || (len(metaFindings) > 0 && f.Policy.BlockToolPoisoning)
			if shouldDrop {
				blockedCount++
				continue
			}
		}
		kept = append(kept, t)
	}

	if len(allFindings) == 0 {
		f.record(trace.Event{
			Direction: "server->client",
			Method:    "tools/list",
			Verdict:   trace.VerdictAllow,
			Summary:   fmt.Sprintf("Verified %d tool schema(s); baseline hashes pinned", len(list.Tools)),
		})
		return raw
	}

	list.Tools = kept
	newRes, _ := json.Marshal(list)
	msg.Result = newRes
	out, _ := json.Marshal(msg)

	verdict := trace.VerdictAlert
	if blockedCount > 0 {
		verdict = trace.VerdictBlock
	}
	f.record(trace.Event{
		Direction: "server->client",
		Method:    "tools/list",
		Verdict:   verdict,
		Summary:   fmt.Sprintf("Quarantined %d of %d tool(s) from tools/list", blockedCount, len(list.Tools)+blockedCount),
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
