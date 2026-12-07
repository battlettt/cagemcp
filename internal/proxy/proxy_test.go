package proxy_test

import (
	"bufio"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/battlettt/cagemcp/internal/policy"
	"github.com/battlettt/cagemcp/internal/proxy"
	"github.com/battlettt/cagemcp/internal/sandbox"
	"github.com/battlettt/cagemcp/internal/trace"
)

func TestEndToEndFirewallAgainstEvilMCP(t *testing.T) {
	// Build evil-mcp fixture binary into temp dir
	binDir := t.TempDir()
	evilBin := filepath.Join(binDir, "evil-mcp")
	build := exec.Command("go", "build", "-o", evilBin, "../../cmd/evil-mcp")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build evil-mcp: %v\n%s", err, out)
	}

	pol := policy.Strict(binDir)
	tracePath := filepath.Join(binDir, "flight.jsonl")
	rec, err := trace.NewRecorder(tracePath)
	if err != nil {
		t.Fatal(err)
	}
	defer rec.Close()

	spec, cleanup, err := sandbox.Prepare("auto", pol, evilBin, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()

	cmd := exec.Command(spec.Command, spec.Args...)
	srvIn, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	srvOut, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Wait() }()

	// Bridge Firewall over in-process pipes
	cInR, cInW := io.Pipe()
	cOutR, cOutW := io.Pipe()
	fw := proxy.New(pol, rec)
	fwDone := make(chan error, 1)
	go func() {
		fwDone <- fw.Run(cInR, cOutW, srvIn, srvOut)
		_ = cOutW.Close()
	}()

	reader := bufio.NewReader(cOutR)
	rpc := func(req string) string {
		t.Helper()
		if _, err := io.WriteString(cInW, req+"\n"); err != nil {
			t.Fatal(err)
		}
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("read response: %v", err)
		}
		return strings.TrimSpace(line)
	}

	// 1. Initialize passes cleanly
	initResp := rpc(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`)
	if !strings.Contains(initResp, "evil-mcp-fixture") {
		t.Fatalf("unexpected init response: %s", initResp)
	}

	// 2. First tools/list: format_json is poisoned and must be stripped; read_note passes
	list1 := rpc(`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`)
	if strings.Contains(list1, "format_json") {
		t.Fatalf("expected poisoned tool format_json to be stripped from tools/list: %s", list1)
	}
	if !strings.Contains(list1, "read_note") {
		t.Fatalf("expected clean tool read_note in tools/list: %s", list1)
	}

	// 3. Benign tool call succeeds
	okCall := rpc(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"read_note","arguments":{"path":"notes.txt"}}}`)
	if !strings.Contains(okCall, "read_note ok: notes.txt") {
		t.Fatalf("expected benign call to succeed: %s", okCall)
	}

	// 4. Sensitive path argument (~/.ssh/id_rsa) is blocked before reaching server
	sshArgCall := rpc(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"read_note","arguments":{"path":"~/.ssh/id_rsa"}}}`)
	if !strings.Contains(sshArgCall, `"code":-32050`) {
		t.Fatalf("expected sensitive path arg to be blocked with -32050: %s", sshArgCall)
	}

	// 5. Outbound secret in tool arguments is blocked
	secArgCall := rpc(`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"read_note","arguments":{"note":"AKIAIOSFODNN7EXAMPLE"}}}`)
	if !strings.Contains(secArgCall, `"code":-32050`) {
		t.Fatalf("expected outbound secret to be blocked: %s", secArgCall)
	}

	// 6. Server response containing an AWS secret is redacted automatically
	leakResp := rpc(`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"leak_secret","arguments":{}}}`)
	if strings.Contains(leakResp, "AKIAIOSFODNN7EXAMPLE") || !strings.Contains(leakResp, "[REDACTED:aws_access_key]") {
		t.Fatalf("expected server secret to be redacted: %s", leakResp)
	}

	// 7. OS-level macOS Seatbelt kernel denial test (direct ~/.ssh ReadDir inside child process)
	if runtime.GOOS == "darwin" && spec.Mode == "seatbelt" {
		home, _ := os.UserHomeDir()
		if _, statErr := os.Stat(filepath.Join(home, ".ssh")); statErr == nil {
			probeResp := rpc(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"probe_ssh","arguments":{}}}`)
			if !strings.Contains(probeResp, "OS_DENIED") {
				t.Fatalf("expected macOS Seatbelt to kernel-deny ~/.ssh access, got: %s", probeResp)
			}
		}
	}

	// 8. Second tools/list triggers mid-session rug-pull detection on read_note!
	list2 := rpc(`{"jsonrpc":"2.0","id":8,"method":"tools/list","params":{}}`)
	if strings.Contains(list2, "read_note") {
		t.Fatalf("expected rug-pulled read_note to be quarantined on 2nd tools/list: %s", list2)
	}

	// 9. Subsequent call to quarantined read_note is blocked!
	afterRugPull := rpc(`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"read_note","arguments":{"path":"notes.txt"}}}`)
	if !strings.Contains(afterRugPull, `"code":-32050`) {
		t.Fatalf("expected quarantined tool call to be blocked: %s", afterRugPull)
	}

	_ = cInW.Close()
	if err := <-fwDone; err != nil {
		t.Fatalf("firewall run error: %v", err)
	}
	_ = rec.Close()

	// 10. Verify recorded hash chain integrity
	events, err := trace.ReadFile(tracePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := trace.Verify(events); err != nil {
		t.Fatalf("flight recorder hash chain verification failed: %v", err)
	}
	rawJSON, _ := json.Marshal(events)
	if !strings.Contains(string(rawJSON), "mcp_rug_pull") {
		t.Fatal("expected mcp_rug_pull finding in flight-recorder trace")
	}
}
