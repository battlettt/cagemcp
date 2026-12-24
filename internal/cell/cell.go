// Package cell drives the real CageMCP firewall one message at a time for the
// browser instrument in site/. It adds no security logic of its own: every
// verdict comes from internal/proxy, internal/scanner and internal/trace.
package cell

import (
	"encoding/json"
	"strings"

	"github.com/battlettt/cagemcp/internal/policy"
	"github.com/battlettt/cagemcp/internal/proxy"
	"github.com/battlettt/cagemcp/internal/trace"
)

// Workspace and Home describe the pretend host the cell sits on.
const (
	Home      = "/home/agent"
	Workspace = "/home/agent/project"
)

// Session is one wrapped MCP session with an in-memory flight recorder.
type Session struct {
	Policy policy.Policy
	fw     *proxy.Firewall
	rec    *trace.Recorder
	seen   int
}

// Step is what happened to one message at the firewall.
type Step struct {
	From      string        `json:"from"`      // "agent" or "server"
	Forwarded string        `json:"forwarded"` // bytes that crossed to the other side, "" if stopped
	Reply     string        `json:"reply"`     // JSON-RPC error sent back to the agent, if any
	Events    []trace.Event `json:"events"`    // records written for this message
}

// New starts a session under the strict preset.
func New() *Session {
	pol := policy.Strict(Workspace)
	rec, _ := trace.NewRecorder("")
	return &Session{Policy: pol, fw: proxy.New(pol, rec), rec: rec}
}

// FromAgent passes a client->server message through the firewall.
func (s *Session) FromAgent(raw string) Step {
	fwd, reply := s.fw.InspectClientMessage([]byte(strings.TrimSpace(raw)))
	return Step{From: "agent", Forwarded: string(fwd), Reply: string(reply), Events: s.newEvents()}
}

// FromServer passes a server->client message through the firewall.
func (s *Session) FromServer(raw string) Step {
	out := s.fw.InspectServerMessage([]byte(strings.TrimSpace(raw)))
	st := Step{From: "server", Events: s.newEvents()}
	// The proxy answers a blocked server response with a JSON-RPC error in
	// its place; that error is what the agent receives.
	if isRPCError(out) {
		st.Reply = string(out)
	} else {
		st.Forwarded = string(out)
	}
	return st
}

// Events returns the whole tape so far.
func (s *Session) Events() []trace.Event { return s.rec.Events() }

func (s *Session) newEvents() []trace.Event {
	all := s.rec.Events()
	out := all[s.seen:]
	s.seen = len(all)
	return out
}

func isRPCError(b []byte) bool {
	var m struct {
		Error *json.RawMessage `json:"error"`
	}
	return len(b) > 0 && json.Unmarshal(b, &m) == nil && m.Error != nil
}

// Check is the result of verifying a tape that the visitor may have edited.
type Check struct {
	OK    bool   `json:"ok"`
	Seq   int    `json:"seq"`   // record where verification failed, 0 if OK
	Error string `json:"error"` // the exact error from trace.VerifyHead
}

// Verify runs trace.VerifyHead on a JSON array of events.
func Verify(eventsJSON, head string) Check {
	var evs []trace.Event
	if err := json.Unmarshal([]byte(eventsJSON), &evs); err != nil {
		return Check{Error: "tape unreadable: " + err.Error()}
	}
	if err := trace.VerifyHead(evs, head); err != nil {
		return Check{Seq: seqOf(err.Error()), Error: err.Error()}
	}
	return Check{OK: true}
}

// Reseal recomputes hashes from index from onwards (see trace.Reseal).
func Reseal(eventsJSON string, from int) (string, error) {
	var evs []trace.Event
	if err := json.Unmarshal([]byte(eventsJSON), &evs); err != nil {
		return "", err
	}
	out, err := json.Marshal(trace.Reseal(evs, from))
	return string(out), err
}

func seqOf(msg string) int {
	i := strings.Index(msg, "seq ")
	if i < 0 {
		return 0
	}
	n := 0
	for _, c := range msg[i+4:] {
		if c < '0' || c > '9' {
			break
		}
		n = n*10 + int(c-'0')
	}
	return n
}
