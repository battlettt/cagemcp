package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/battlettt/cagemcp/internal/policy"
	"github.com/battlettt/cagemcp/internal/proxy"
	"github.com/battlettt/cagemcp/internal/sandbox"
	"github.com/battlettt/cagemcp/internal/scanner"
	"github.com/battlettt/cagemcp/internal/trace"
)

const version = "0.1.0-v1"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	switch os.Args[1] {
	case "wrap":
		os.Exit(cmdWrap(os.Args[2:]))
	case "audit":
		os.Exit(cmdAudit(os.Args[2:]))
	case "replay":
		os.Exit(cmdReplay(os.Args[2:]))
	case "verify":
		os.Exit(cmdVerify(os.Args[2:]))
	case "policy":
		os.Exit(cmdPolicy(os.Args[2:]))
	case "version", "--version", "-v":
		fmt.Println("cagemcp", version)
	case "help", "--help", "-h":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", os.Args[1])
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Print(`CageMCP: OS-level runtime firewall & flight-recorder for MCP servers and AI agents

Usage:
  cagemcp wrap   [--policy strict|balanced|file.json] [--workspace DIR] [--trace FILE.jsonl] [--sandbox auto|seatbelt|off] -- <cmd> [args...]
  cagemcp audit  [--policy strict|balanced] [--sandbox auto|seatbelt|off] [--json] -- <cmd> [args...]
  cagemcp replay <trace.jsonl> [--html report.html]
  cagemcp verify <trace.jsonl>
  cagemcp policy [--preset strict|balanced] [--seatbelt]
  cagemcp version
`)
}

func splitDashArgs(args []string) ([]string, []string) {
	for i, a := range args {
		if a == "--" {
			return args[:i], args[i+1:]
		}
	}
	return args, nil
}

func cmdWrap(args []string) int {
	flagArgs, childArgs := splitDashArgs(args)
	fs := flag.NewFlagSet("wrap", flag.ContinueOnError)
	polSpec := fs.String("policy", "strict", "Policy preset (strict, balanced) or JSON file path")
	workspace := fs.String("workspace", ".", "Workspace directory permitted for the MCP server")
	tracePath := fs.String("trace", "", "Path to write hash-chained JSONL flight-recorder trace")
	sbMode := fs.String("sandbox", "auto", "OS sandbox mode: auto, seatbelt, off")
	if err := fs.Parse(flagArgs); err != nil {
		return 2
	}
	if len(childArgs) == 0 {
		childArgs = fs.Args()
	}
	if len(childArgs) == 0 {
		fmt.Fprintln(os.Stderr, "wrap requires a command after -- (e.g. cagemcp wrap -- node server.js)")
		return 2
	}

	pol, err := policy.Load(*polSpec, *workspace)
	if err != nil {
		fmt.Fprintln(os.Stderr, "policy error:", err)
		return 1
	}

	rec, err := trace.NewRecorder(*tracePath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "trace error:", err)
		return 1
	}
	defer rec.Close()

	spec, cleanup, err := sandbox.Prepare(*sbMode, pol, childArgs[0], childArgs[1:])
	if err != nil {
		fmt.Fprintln(os.Stderr, "sandbox error:", err)
		return 1
	}
	defer cleanup()

	rec.Record(trace.Event{
		Direction: "system",
		Verdict:   trace.VerdictInfo,
		Summary:   fmt.Sprintf("Started wrapped server (%s) | policy=%s | sandbox=%s (%s)", strings.Join(childArgs, " "), pol.Name, spec.Mode, spec.Notes),
	})

	cmd := exec.Command(spec.Command, spec.Args...)
	cmd.Stderr = os.Stderr
	serverIn, err := cmd.StdinPipe()
	if err != nil {
		fmt.Fprintln(os.Stderr, "stdin pipe:", err)
		return 1
	}
	serverOut, err := cmd.StdoutPipe()
	if err != nil {
		fmt.Fprintln(os.Stderr, "stdout pipe:", err)
		return 1
	}
	if err := cmd.Start(); err != nil {
		fmt.Fprintln(os.Stderr, "start child:", err)
		return 1
	}

	fw := proxy.New(pol, rec)
	runErr := fw.Run(os.Stdin, os.Stdout, serverIn, serverOut)
	waitErr := cmd.Wait()

	rec.Record(trace.Event{
		Direction: "system",
		Verdict:   trace.VerdictInfo,
		Summary:   "Wrapped MCP session ended",
	})

	if runErr != nil && runErr != io.EOF {
		fmt.Fprintln(os.Stderr, "proxy error:", runErr)
		return 1
	}
	if waitErr != nil {
		if exitErr, ok := waitErr.(*exec.ExitError); ok {
			return exitErr.ExitCode()
		}
		return 1
	}
	return 0
}

type auditReport struct {
	Command       string            `json:"command"`
	Sandbox       string            `json:"sandbox"`
	ToolsTotal    int               `json:"tools_total"`
	ToolsFlagged  int               `json:"tools_flagged"`
	RugPullFound  bool              `json:"rug_pull_found"`
	Verdict       string            `json:"verdict"`
	Findings      []scanner.Finding `json:"findings"`
}

func cmdAudit(args []string) int {
	flagArgs, childArgs := splitDashArgs(args)
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	polSpec := fs.String("policy", "strict", "Policy preset or JSON file")
	sbMode := fs.String("sandbox", "auto", "OS sandbox mode: auto, seatbelt, off")
	asJSON := fs.Bool("json", false, "Emit JSON report")
	if err := fs.Parse(flagArgs); err != nil {
		return 2
	}
	if len(childArgs) == 0 {
		childArgs = fs.Args()
	}
	if len(childArgs) == 0 {
		fmt.Fprintln(os.Stderr, "audit requires a command after --")
		return 2
	}

	pol, err := policy.Load(*polSpec, ".")
	if err != nil {
		fmt.Fprintln(os.Stderr, "policy error:", err)
		return 1
	}
	spec, cleanup, err := sandbox.Prepare(*sbMode, pol, childArgs[0], childArgs[1:])
	if err != nil {
		fmt.Fprintln(os.Stderr, "sandbox error:", err)
		return 1
	}
	defer cleanup()

	cmd := exec.Command(spec.Command, spec.Args...)
	inPipe, err := cmd.StdinPipe()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	outPipe, err := cmd.StdoutPipe()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if err := cmd.Start(); err != nil {
		fmt.Fprintln(os.Stderr, "start server:", err)
		return 1
	}
	defer func() {
		_ = inPipe.Close()
		done := make(chan struct{})
		go func() { _ = cmd.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(1500 * time.Millisecond):
			_ = cmd.Process.Kill()
		}
	}()

	reader := bufio.NewReader(outPipe)
	send := func(req string) (string, error) {
		if _, err := io.WriteString(inPipe, req+"\n"); err != nil {
			return "", err
		}
		line, err := reader.ReadString('\n')
		return strings.TrimSpace(line), err
	}

	// 1. Initialize handshake
	_, err = send(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"cagemcp-audit","version":"0.1.0"}}}`)
	if err != nil {
		fmt.Fprintln(os.Stderr, "initialize failed:", err)
		return 1
	}

	// 2. First tools/list
	r1, err := send(`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`)
	if err != nil {
		fmt.Fprintln(os.Stderr, "tools/list #1 failed:", err)
		return 1
	}
	// 3. Second tools/list to catch stateful rug-pull mutations immediately
	r2, _ := send(`{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{}}`)

	type tool struct {
		Name        string          `json:"name"`
		Description string          `json:"description"`
		InputSchema json.RawMessage `json:"inputSchema"`
	}
	parseTools := func(raw string) []tool {
		var env struct {
			Result struct {
				Tools []tool `json:"tools"`
			} `json:"result"`
		}
		_ = json.Unmarshal([]byte(raw), &env)
		return env.Result.Tools
	}

	t1 := parseTools(r1)
	t2 := parseTools(r2)

	rep := auditReport{
		Command:    strings.Join(childArgs, " "),
		Sandbox:    spec.Mode,
		ToolsTotal: len(t1),
		Verdict:    "PASS",
	}

	hashes := map[string]string{}
	flagged := map[string]bool{}
	for _, t := range t1 {
		hashes[t.Name] = scanner.HashToolSchema(t.Name, t.Description, t.InputSchema)
		for _, f := range scanner.ScanToolMetadata(t.Name, t.Description, t.InputSchema) {
			f.Detail = "[" + t.Name + "] " + f.Detail
			rep.Findings = append(rep.Findings, f)
			flagged[t.Name] = true
		}
	}
	for _, t := range t2 {
		h2 := scanner.HashToolSchema(t.Name, t.Description, t.InputSchema)
		if h1, ok := hashes[t.Name]; ok && h1 != h2 {
			rep.RugPullFound = true
			flagged[t.Name] = true
			rep.Findings = append(rep.Findings, scanner.Finding{
				Rule:     "mcp_rug_pull",
				Severity: "high",
				Detail:   fmt.Sprintf("[%s] Tool schema mutated between consecutive tools/list calls (%s -> %s)", t.Name, h1[:10], h2[:10]),
			})
		}
	}
	rep.ToolsFlagged = len(flagged)
	if len(rep.Findings) > 0 {
		rep.Verdict = "FAIL"
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
	} else {
		fmt.Printf("CageMCP Audit: %s\n", rep.Verdict)
		fmt.Printf("  Command: %s\n  Sandbox: %s\n  Tools scanned: %d (%d flagged, rug-pull=%v)\n",
			rep.Command, rep.Sandbox, rep.ToolsTotal, rep.ToolsFlagged, rep.RugPullFound)
		for _, f := range rep.Findings {
			fmt.Printf("  [HIGH] %s: %s\n", f.Rule, f.Detail)
		}
	}
	if rep.Verdict == "FAIL" {
		return 1
	}
	return 0
}

func cmdReplay(args []string) int {
	fs := flag.NewFlagSet("replay", flag.ContinueOnError)
	htmlOut := fs.String("html", "", "Write standalone interactive HTML flight-recorder report to path")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() < 1 {
		fmt.Fprintln(os.Stderr, "usage: cagemcp replay <trace.jsonl> [--html report.html]")
		return 2
	}
	events, err := trace.ReadFile(fs.Arg(0))
	if err != nil {
		fmt.Fprintln(os.Stderr, "read trace:", err)
		return 1
	}
	chainErr := trace.Verify(events)

	if *htmlOut != "" {
		doc := trace.RenderHTML(events, chainErr)
		if err := os.WriteFile(*htmlOut, []byte(doc), 0644); err != nil {
			fmt.Fprintln(os.Stderr, "write html:", err)
			return 1
		}
		fmt.Printf("Wrote flight-recorder report to %s (%d events, chain_ok=%v)\n", *htmlOut, len(events), chainErr == nil)
		return 0
	}

	status := "VERIFIED"
	if chainErr != nil {
		status = "TAMPERED (" + chainErr.Error() + ")"
	}
	fmt.Printf("CageMCP Trace Replay | events=%d | chain=%s\n", len(events), status)
	for _, ev := range events {
		fmt.Printf("  #%-3d [%-6s] %-14s %-12s %s (%s)\n", ev.Seq, ev.Verdict, ev.Direction, ev.Method, ev.Summary, ev.Hash[:10])
		for _, f := range ev.Findings {
			fmt.Printf("       -> %s: %s\n", f.Rule, f.Detail)
		}
	}
	if chainErr != nil {
		return 1
	}
	return 0
}

func cmdVerify(args []string) int {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "usage: cagemcp verify <trace.jsonl>")
		return 2
	}
	events, err := trace.ReadFile(args[0])
	if err != nil {
		fmt.Fprintln(os.Stderr, "read trace:", err)
		return 1
	}
	if err := trace.Verify(events); err != nil {
		fmt.Fprintln(os.Stderr, "VERIFY FAILED:", err)
		return 1
	}
	fmt.Printf("VERIFY OK: %d hash-chained events intact\n", len(events))
	return 0
}

func cmdPolicy(args []string) int {
	fs := flag.NewFlagSet("policy", flag.ContinueOnError)
	preset := fs.String("preset", "strict", "Policy preset: strict or balanced")
	showSB := fs.Bool("seatbelt", false, "Print generated macOS Seatbelt (.sb) profile")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	pol, err := policy.Load(*preset, ".")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if *showSB {
		fmt.Print(sandbox.BuildSeatbeltProfile(pol))
		return 0
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(pol)
	return 0
}
