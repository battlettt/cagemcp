package trace

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/battlettt/cagemcp/internal/scanner"
)

// Verdict records the security outcome for an intercepted event.
type Verdict string

const (
	VerdictAllow  Verdict = "ALLOW"
	VerdictBlock  Verdict = "BLOCK"
	VerdictRedact Verdict = "REDACT"
	VerdictAlert  Verdict = "ALERT"
	VerdictInfo   Verdict = "INFO"
)

// Event is one immutable, hash-chained record in a CageMCP flight-recorder trace.
type Event struct {
	Seq       int               `json:"seq"`
	Timestamp string            `json:"timestamp"`
	Direction string            `json:"direction"` // client->server, server->client, system
	Method    string            `json:"method,omitempty"`
	Tool      string            `json:"tool,omitempty"`
	Verdict   Verdict           `json:"verdict"`
	Summary   string            `json:"summary"`
	Findings  []scanner.Finding `json:"findings,omitempty"`
	Payload   string            `json:"payload,omitempty"`
	PrevHash  string            `json:"prev_hash"`
	Hash      string            `json:"hash"`
}

// Recorder writes hash-chained JSONL flight-recorder entries safely across goroutines.
type Recorder struct {
	mu       sync.Mutex
	w        io.Writer
	closer   io.Closer
	seq      int
	prevHash string
	events   []Event
}

// NewRecorder opens a trace file (or runs in-memory if path is empty).
func NewRecorder(path string) (*Recorder, error) {
	r := &Recorder{prevHash: strings.Repeat("0", 64)}
	if path != "" {
		f, err := os.Create(path)
		if err != nil {
			return nil, fmt.Errorf("create trace %q: %w", path, err)
		}
		r.w = f
		r.closer = f
	}
	return r, nil
}

// Record appends a new hash-chained event.
func (r *Recorder) Record(ev Event) Event {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.seq++
	ev.Seq = r.seq
	if ev.Timestamp == "" {
		ev.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	}
	ev.PrevHash = r.prevHash
	ev.Hash = computeHash(ev)
	r.prevHash = ev.Hash
	r.events = append(r.events, ev)

	if r.w != nil {
		line, _ := json.Marshal(ev)
		_, _ = r.w.Write(append(line, '\n'))
	}
	return ev
}

// Events returns a copy of all recorded events.
func (r *Recorder) Events() []Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]Event, len(r.events))
	copy(out, r.events)
	return out
}

// Close flushes and closes the underlying trace file, if any.
func (r *Recorder) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closer != nil {
		return r.closer.Close()
	}
	return nil
}

func computeHash(ev Event) string {
	ev.Hash = ""
	raw, _ := json.Marshal(ev)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// ReadFile parses all events from a JSONL flight-recorder file.
func ReadFile(path string) ([]Event, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var events []Event
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var ev Event
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			return nil, fmt.Errorf("line %d: %w", lineNo, err)
		}
		events = append(events, ev)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return events, nil
}

// Verify checks sequence numbering and SHA-256 hash-chain continuity.
func Verify(events []Event) error {
	expectedPrev := strings.Repeat("0", 64)
	for i, ev := range events {
		if ev.Seq != i+1 {
			return fmt.Errorf("sequence gap at index %d: expected seq %d, got %d", i, i+1, ev.Seq)
		}
		if ev.PrevHash != expectedPrev {
			return fmt.Errorf("broken chain at seq %d: prev_hash mismatch", ev.Seq)
		}
		actual := computeHash(ev)
		if ev.Hash != actual {
			return fmt.Errorf("tampered record at seq %d: expected hash %s, got %s", ev.Seq, actual, ev.Hash)
		}
		expectedPrev = ev.Hash
	}
	return nil
}

// VerifyHead runs Verify and, when head is not empty, also checks that the
// last record's hash equals head. A hash chain alone cannot tell an edited
// trace from one rebuilt from the edit onwards; a head hash kept somewhere the
// writer cannot change can.
func VerifyHead(events []Event, head string) error {
	if err := Verify(events); err != nil {
		return err
	}
	if head == "" {
		return nil
	}
	if len(events) == 0 {
		return fmt.Errorf("head mismatch: trace is empty, expected head %s", head)
	}
	last := events[len(events)-1]
	if !strings.EqualFold(last.Hash, strings.TrimSpace(head)) {
		return fmt.Errorf("head mismatch at seq %d: chain is self-consistent but ends at %s, expected %s", last.Seq, last.Hash, head)
	}
	return nil
}

// Reseal recomputes prev_hash and hash for every event from index from onwards,
// exactly as the Recorder would have written them. It exists so tests and the
// demo can show what an attacker who rewrites the tail of a trace achieves.
func Reseal(events []Event, from int) []Event {
	out := make([]Event, len(events))
	copy(out, events)
	prev := strings.Repeat("0", 64)
	for i := range out {
		if i >= from {
			out[i].PrevHash = prev
			out[i].Hash = computeHash(out[i])
		}
		prev = out[i].Hash
	}
	return out
}

// RenderHTML generates a standalone interactive HTML flight-recorder report.
func RenderHTML(events []Event, chainErr error) string {
	counts := map[Verdict]int{}
	for _, ev := range events {
		counts[ev.Verdict]++
	}
	chainStatus := "VERIFIED (intact SHA-256 hash chain)"
	chainClass := "ok"
	if chainErr != nil {
		chainStatus = "TAMPERED: " + chainErr.Error()
		chainClass = "bad"
	}

	var rows strings.Builder
	for _, ev := range events {
		var fHTML strings.Builder
		for _, f := range ev.Findings {
			fmt.Fprintf(&fHTML, "<div class='finding'><b>%s</b> (%s): %s",
				html.EscapeString(f.Rule), html.EscapeString(f.Severity), html.EscapeString(f.Detail))
			if f.Snippet != "" {
				fmt.Fprintf(&fHTML, " <code>%s</code>", html.EscapeString(f.Snippet))
			}
			fHTML.WriteString("</div>")
		}
		payloadHTML := ""
		if ev.Payload != "" {
			payloadHTML = fmt.Sprintf("<details><summary>Payload</summary><pre>%s</pre></details>", html.EscapeString(ev.Payload))
		}
		fmt.Fprintf(&rows,
			"<tr data-v='%s'><td>#%d</td><td><code>%s</code></td><td><span class='badge b-%s'>%s</span></td><td><b>%s</b> %s%s%s</td><td class='hash'><code>%s</code></td></tr>\n",
			html.EscapeString(string(ev.Verdict)),
			ev.Seq,
			html.EscapeString(ev.Direction),
			strings.ToLower(string(ev.Verdict)),
			html.EscapeString(string(ev.Verdict)),
			html.EscapeString(ev.Method),
			html.EscapeString(ev.Summary),
			fHTML.String(),
			payloadHTML,
			html.EscapeString(ev.Hash[:12]),
		)
	}

	return fmt.Sprintf(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>CageMCP Flight Recorder</title>
<style>
  :root{--bg:#0d1117;--card:#161b22;--ink:#e6edf3;--dim:#8b949e;--line:#30363d;--ok:#3fb950;--bad:#f85149;--warn:#d29922;--info:#58a6ff}
  *{box-sizing:border-box} body{margin:0;padding:24px;background:var(--bg);color:var(--ink);font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}
  .wrap{max-width:1100px;margin:0 auto} h1{margin:0 0 8px;font-size:24px}
  .status{display:inline-block;padding:4px 10px;border-radius:999px;font:600 12px ui-monospace,monospace;margin-bottom:16px}
  .status.ok{background:rgba(63,185,80,.15);color:var(--ok);border:1px solid var(--ok)}
  .status.bad{background:rgba(248,81,73,.15);color:var(--bad);border:1px solid var(--bad)}
  .stats{display:flex;gap:12px;flex-wrap:wrap;margin:12px 0 18px}
  .stat{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:10px 14px;min-width:110px}
  .stat b{display:block;font-size:20px} .stat span{color:var(--dim);font-size:12px}
  .filters{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:14px}
  .filters button{background:var(--card);color:var(--ink);border:1px solid var(--line);border-radius:6px;padding:6px 12px;cursor:pointer}
  .filters button.on{background:var(--ink);color:var(--bg)}
  table{width:100%%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:8px;overflow:hidden}
  th,td{padding:10px 12px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}
  th{font-size:12px;text-transform:uppercase;color:var(--dim)}
  .badge{display:inline-block;padding:2px 8px;border-radius:4px;font:700 11px ui-monospace,monospace}
  .b-allow{background:rgba(63,185,80,.16);color:var(--ok)} .b-block{background:rgba(248,81,73,.2);color:var(--bad)}
  .b-redact,.b-alert{background:rgba(210,153,34,.2);color:var(--warn)} .b-info{background:rgba(88,166,255,.16);color:var(--info)}
  .finding{margin-top:6px;padding:6px 8px;border-radius:4px;background:rgba(248,81,73,.08);font-size:12px}
  pre{margin:6px 0 0;padding:8px;background:#0a0e13;border-radius:4px;overflow-x:auto;font-size:12px}
  .hash{color:var(--dim);font-size:12px}
</style>
</head>
<body>
<div class="wrap">
  <h1>CageMCP Flight Recorder</h1>
  <div class="status %s">%s</div>
  <div class="stats">
    <div class="stat"><b>%d</b><span>Total events</span></div>
    <div class="stat"><b>%d</b><span>Blocked</span></div>
    <div class="stat"><b>%d</b><span>Redacted / Alerts</span></div>
    <div class="stat"><b>%d</b><span>Allowed</span></div>
  </div>
  <div class="filters">
    <button class="on" onclick="flt('ALL',this)">All</button>
    <button onclick="flt('BLOCK',this)">Blocked</button>
    <button onclick="flt('REDACT',this)">Redacted</button>
    <button onclick="flt('ALERT',this)">Alerts</button>
    <button onclick="flt('ALLOW',this)">Allowed</button>
  </div>
  <table>
    <thead><tr><th>Seq</th><th>Direction</th><th>Verdict</th><th>Details</th><th>Hash</th></tr></thead>
    <tbody id="rows">%s</tbody>
  </table>
</div>
<script>
function flt(v,btn){
  document.querySelectorAll('.filters button').forEach(b=>b.classList.remove('on'));
  btn.classList.add('on');
  document.querySelectorAll('#rows tr').forEach(tr=>{
    tr.style.display=(v==='ALL'||tr.dataset.v===v)?'':'none';
  });
}
</script>
</body>
</html>`,
		chainClass, html.EscapeString(chainStatus),
		len(events), counts[VerdictBlock], counts[VerdictRedact]+counts[VerdictAlert], counts[VerdictAllow],
		rows.String(),
	)
}
