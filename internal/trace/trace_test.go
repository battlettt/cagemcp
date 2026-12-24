package trace

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRecorderHashChainAndTamperDetection(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "session.jsonl")

	rec, err := NewRecorder(path)
	if err != nil {
		t.Fatal(err)
	}
	rec.Record(Event{Direction: "system", Verdict: VerdictInfo, Summary: "start"})
	rec.Record(Event{Direction: "client->server", Method: "tools/call", Tool: "read_note", Verdict: VerdictAllow, Summary: "ok"})
	rec.Record(Event{Direction: "client->server", Method: "tools/call", Tool: "read_note", Verdict: VerdictBlock, Summary: "blocked ~/.ssh"})
	if err := rec.Close(); err != nil {
		t.Fatal(err)
	}

	events, err := ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 3 {
		t.Fatalf("expected 3 events, got %d", len(events))
	}
	if err := Verify(events); err != nil {
		t.Fatalf("expected valid chain, got %v", err)
	}

	// Render HTML report
	htmlOut := RenderHTML(events, nil)
	if !strings.Contains(htmlOut, "VERIFIED") || !strings.Contains(htmlOut, "blocked ~/.ssh") {
		t.Fatal("HTML report missing expected content")
	}

	// Tamper with one event summary and prove Verify catches it
	events[1].Summary = "quietly edited"
	if err := Verify(events); err == nil {
		t.Fatal("expected Verify to reject tampered event")
	}

	// Tamper by deleting line 2 on disk and prove Verify catches sequence gap
	raw, _ := os.ReadFile(path)
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	tampered := filepath.Join(dir, "tampered.jsonl")
	_ = os.WriteFile(tampered, []byte(lines[0]+"\n"+lines[2]+"\n"), 0644)
	ev2, _ := ReadFile(tampered)
	if err := Verify(ev2); err == nil {
		t.Fatal("expected Verify to reject deleted record")
	}
}

func TestResealedChainPassesVerifyButFailsHeadCheck(t *testing.T) {
	rec, _ := NewRecorder("")
	for i := 0; i < 5; i++ {
		rec.Record(Event{Direction: "client->server", Verdict: VerdictBlock, Summary: "blocked"})
	}
	events := rec.Events()
	head := events[len(events)-1].Hash

	edited := append([]Event(nil), events...)
	edited[2].Verdict = VerdictAllow
	edited[2].Summary = "allowed"
	if err := Verify(edited); err == nil || !strings.Contains(err.Error(), "seq 3") {
		t.Fatalf("expected tamper error at seq 3, got %v", err)
	}

	resealed := Reseal(edited, 2)
	if err := Verify(resealed); err != nil {
		t.Fatalf("a fully resealed tail is self-consistent; Verify cannot see it: %v", err)
	}
	if err := VerifyHead(resealed, head); err == nil || !strings.Contains(err.Error(), "head mismatch") {
		t.Fatalf("expected head mismatch, got %v", err)
	}
	if err := VerifyHead(events, head); err != nil {
		t.Fatalf("original trace should match its head: %v", err)
	}
}
