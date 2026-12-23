package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/radeksixi/sixi-scanner/internal/surface"
)

func cmdSurface(args []string, stdout, stderr io.Writer) result {
	fs := flag.NewFlagSet("surface", flag.ContinueOnError)

	var (
		url        = fs.String("url", "", "MCP endpoint or A2A base URL to inspect passively (required)")
		headers    = headerFlag{}
		timeout    = fs.Duration("timeout", 15*time.Second, "per-request timeout")
		repeat     = fs.Int("repeat", 1, "number of MCP tools/list snapshots to check for mid-session manifest mutations (rug pull)")
		rugPull    = fs.Bool("rug-pull", false, "active-assisted rug-pull check: send benign read-only MCP tool calls between tools/list snapshots to trigger delayed mutations")
		noAuth     = fs.Bool("no-auth-check", false, "do not repeat the MCP discovery requests without the given credentials or under a foreign Host (for an endpoint that counts refused requests or locks an address out over them)")
		insecure   = fs.Bool("insecure", false, "skip TLS verification (self-signed staging endpoints)")
		redact     = fs.Bool("redact", false, "scrub secrets and PII from finding evidence before writing reports")
		quiet      = fs.Bool("quiet", false, "only print the report to stdout")
		outPath    = fs.String("out", "", "also write the report to this file")
		exportLaya = fs.String("export-laya", "", "export findings as deterministic guardrail rules JSON for laya-as-judge (FastMCP / JudgedDecisionEngine)")
		format     = fs.String("format", "text", "stdout format: text, json, sarif, markdown, html")
	)
	fs.Var(headers, "header", "extra header as \"Name: value\"; repeat the flag for more than one")

	fs.Usage = func() {
		fmt.Fprint(os.Stderr, `Usage: sixi-scanner surface --url <endpoint> [flags]

Performs non-destructive passive inspection of advertised MCP tools/list
manifests and A2A /.well-known/agent-card.json descriptors, flagging tool
poisoning, hidden instructions, cross-tool shadowing, and weak A2A trust posture.

It also asks whether the MCP endpoint tells callers apart: the discovery
requests are repeated without the headers given here, under a foreign Host and
Origin, and in the ways a credential check has been got around. No tool is
called for that, and a redirect to another host is never followed. An endpoint
that counts refused requests can be spared them with --no-auth-check.

Flags:
`)
		fs.PrintDefaults()
		fmt.Fprint(os.Stderr, `
Examples:
  # Inspect an MCP server for poisoned tool descriptions
  sixi-scanner surface --url http://127.0.0.1:8080/mcp

  # Inspect an A2A agent card and emit SARIF for CI
  sixi-scanner surface --url https://agent.example --format sarif --out surface.sarif

  # Check that a remote MCP server refuses a caller who does not have the key
  sixi-scanner surface --url https://mcp.example/mcp --header "Authorization: Bearer $TOKEN"
`)
	}

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return result{code: exitOK}
		}
		return result{code: exitUsage, err: err}
	}

	if err := checkFormat(*format); err != nil {
		return result{code: exitUsage, err: err}
	}
	if *url == "" {
		return result{code: exitUsage, err: fmt.Errorf("surface: --url is required")}
	}

	if *repeat < 1 {
		return result{code: exitUsage, err: fmt.Errorf("surface: --repeat must be >= 1, got %d", *repeat)}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	scan, err := surface.Probe(ctx, surface.Config{
		URL:      *url,
		Headers:  headers.orNil(),
		Timeout:  *timeout,
		Repeat:   *repeat,
		RugPull:  *rugPull,
		Insecure: *insecure,

		NoAuthCheck: *noAuth,
	})
	if err != nil {
		return result{code: exitUsage, err: err}
	}

	scan.Tool = toolName
	scan.Version = resolveVersion()
	if *insecure {
		scan.TargetNotes = append(scan.TargetNotes,
			"TLS verification was disabled (--insecure).")
	}
	scan.Summarise()
	if *redact {
		scan.Redact()
		scan.TargetNotes = append(scan.TargetNotes,
			"Secrets and PII were redacted from finding evidence (--redact).")
	}

	// To the same stream as the findings, which the text format prints to stderr.
	if f := strings.ToLower(*format); !*quiet && (f == "text" || f == "") {
		writeNotesTo(os.Stderr, scan)
	}
	if err := writeReport(stdout, *format, scan, !*quiet); err != nil {
		return result{code: exitUsage, err: err}
	}
	if *outPath != "" {
		if err := writeFile(*outPath, *format, scan); err != nil {
			return result{code: exitUsage, err: err}
		}
	}
	if *exportLaya != "" {
		if err := writeLayaGuardPackFile(*exportLaya, scan); err != nil {
			return result{code: exitUsage, err: err}
		}
	}

	if len(scan.Findings) > 0 {
		return result{code: exitFindings}
	}
	if scan.Unreached() {
		return result{code: exitUsage, err: fmt.Errorf("nothing could be inspected at %s: neither an MCP tools/list result nor an A2A Agent Card was returned", scan.Target)}
	}
	return result{code: exitOK}
}
