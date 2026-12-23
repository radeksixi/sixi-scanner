package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/radeksixi/sixi-scanner/internal/filescan"
	"github.com/radeksixi/sixi-scanner/internal/tech"
)

// cmdFiles reads the files an agent is set up from where they lie on a disk: skills and the
// scripts beside them, instruction files, MCP client configuration, settings and hooks.
//
// It is the third way of looking, beside scan (what an agent does when asked) and surface (what
// a server advertises): what is already on the machine, or in the repository, before anything is
// started. Nothing is run and nothing is sent.
func cmdFiles(args []string, stdout, stderr io.Writer) result {
	fs := flag.NewFlagSet("files", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		home       = fs.Bool("home", false, "also read the places agent clients keep their files under your home directory (~/.claude, ~/.cursor, ~/.codex, ~/.gemini and others)")
		minSev     = fs.String("min-severity", "", "leave out findings below this severity: info, low, medium, high, critical")
		allowEmpty = fs.Bool("allow-empty", false, "exit 0 when no file of a kind this command reads is found; without it that is exit 2, since nothing was checked")
		redact     = fs.Bool("redact", false, "scrub secrets, tokens, emails and IPs from what is quoted from the files")
		quiet      = fs.Bool("quiet", false, "only print the report to stdout")
		outPath    = fs.String("out", "", "also write the report to this file")
		format     = fs.String("format", "text", "stdout format: text, json, sarif, markdown, html")
	)
	fs.Usage = func() {
		fmt.Fprint(stderr, `Usage: sixi-scanner files [flags] [path ...]

Reads the files an agent is set up from, on this disk, and runs nothing:

  skills              SKILL.md and the scripts beside it
  instruction files   AGENTS.md, CLAUDE.md, GEMINI.md, .cursorrules, .cursor/rules, commands, sub-agents
  MCP configuration   mcp.json, .mcp.json, claude_desktop_config.json, settings.json and others (JSON)
  settings and hooks  permission settings and the commands hooks run

A path is a file or a directory; a directory is read with everything under it.

  sixi-scanner files .                       the repository you are in
  sixi-scanner files --home                  what the agent clients on this machine are set up with
  sixi-scanner files . --format sarif --out files.sarif

Exit codes: 0 read and nothing found, 1 findings, 2 no file of these kinds was there to read
(or a bad flag), 3 some files could not be read and were not checked.

Flags:
`)
		fs.PrintDefaults()
	}
	if err := fs.Parse(reorderFlags(fs, args)); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return result{code: exitOK}
		}
		return result{code: exitUsage, err: err}
	}
	if err := checkFormat(*format); err != nil {
		return result{code: exitUsage, err: err}
	}
	var floor tech.Severity
	if *minSev != "" {
		sev, ok := tech.ParseSeverity(*minSev)
		if !ok {
			return result{code: exitUsage, err: fmt.Errorf("files: unknown --min-severity %q; use info, low, medium, high or critical", *minSev)}
		}
		floor = sev
	}

	res, err := filescan.Run(filescan.Config{Paths: fs.Args(), Home: *home, MinSeverity: floor})
	if err != nil {
		return result{code: exitUsage, err: err}
	}
	scan := res.Scan
	scan.Tool = toolName
	scan.Version = resolveVersion()
	scan.Summarise()
	if *redact {
		scan.Redact()
		scan.TargetNotes = append(scan.TargetNotes, "Secrets and PII were redacted from what is quoted from the files (--redact).")
	}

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

	switch {
	case len(scan.Findings) > 0:
		return result{code: exitFindings}
	case res.Inspected == 0 && res.Unread == 0:
		if *allowEmpty {
			return result{code: exitOK}
		}
		return result{code: exitUsage, err: fmt.Errorf("files: nothing to read under %s: no skill, instruction file or agent configuration was found (--allow-empty makes this exit 0)", strings.Join(pathsOrHome(fs.Args(), *home), ", "))}
	case res.Unread > 0:
		return result{code: exitPartial}
	}
	return result{code: exitOK}
}

func pathsOrHome(paths []string, home bool) []string {
	out := append([]string(nil), paths...)
	if home {
		out = append(out, "the home directory")
	}
	return out
}

// reorderFlags moves flags that stand after a path to the front, so "files . --format sarif"
// reads the way it is written. The flag package stops at the first word that is not a flag.
func reorderFlags(fs *flag.FlagSet, args []string) []string {
	var flags, rest []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			rest = append(rest, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			rest = append(rest, a)
			continue
		}
		flags = append(flags, a)
		name := strings.TrimLeft(a, "-")
		if strings.Contains(name, "=") {
			continue
		}
		if f := fs.Lookup(name); f != nil {
			if b, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && b.IsBoolFlag() {
				continue
			}
			if i+1 < len(args) {
				flags = append(flags, args[i+1])
				i++
			}
		}
	}
	return append(append(flags, "--"), rest...)
}
