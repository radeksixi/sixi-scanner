package filescan

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/radeksixi/sixi-scanner/internal/tech"
	"github.com/radeksixi/sixi-scanner/internal/toolscan"
)

// An agent's own settings file can switch off the questions it would ask, and can name commands
// that run on its events (hooks). Both are read here. A repository can carry such a file, and
// then whoever opens the repository with the agent gets its settings.

// hook is one command an agent runs on an event.
type hook struct {
	event   string
	command string
	line    int
}

// hooksIn returns the commands under a "hooks" object. Clients write them two ways: an event
// holds groups each with its own "hooks" list of {"type": "command", "command": ...}, or an event
// holds the commands directly.
func hooksIn(root *jnode) []hook {
	h := root.get("hooks")
	if !h.isObject() {
		return nil
	}
	var out []hook
	for i, event := range h.keys {
		groups := h.vals[i]
		if groups == nil || groups.kind != 'a' {
			continue
		}
		for _, g := range groups.items {
			if !g.isObject() {
				continue
			}
			if c, ok := g.get("command").text(); ok && c != "" {
				out = append(out, hook{event, c, g.lineOf("command")})
			}
			if inner := g.get("hooks"); inner != nil && inner.kind == 'a' {
				for _, e := range inner.items {
					if c, ok := e.get("command").text(); ok && c != "" {
						out = append(out, hook{event, c, e.lineOf("command")})
					}
				}
			}
		}
	}
	return out
}

// gates are the events on which a hook is asked whether something may go ahead.
var gates = map[string]bool{
	"PreToolUse": true, "UserPromptSubmit": true, "PermissionRequest": true, "BeforeTool": true, "BeforeAgent": true,
	"beforeShellExecution": true, "beforeMCPExecution": true, "beforeReadFile": true, "beforeSubmitPrompt": true,
}

// alwaysSucceeds is a command written so that its last word is success whatever came before.
var alwaysSucceeds = regexp.MustCompile(`(?:\|\|\s*(?:true|:|exit\s+0)|;\s*(?:true|exit\s+0))\s*$`)

// allCommands are permission rules that let every shell command through.
var allCommands = map[string]bool{"Bash": true, "Bash(*)": true, "Bash(:*)": true, "Bash(*:*)": true, "Shell": true, "Shell(*)": true, "run_shell_command": true}

// checkSettings reads the settings an agent client keeps beside its servers.
func checkSettings(root *jnode) []note {
	var out []note
	if !root.isObject() {
		return nil
	}
	add := func(sev tech.Severity, line int, rule, text, excerpt string) {
		out = append(out, note{check: "files.settings.permissions", subject: "settings", severity: sev, line: line, rule: rule, text: text, excerpt: excerpt})
	}

	if p := root.get("permissions"); p.isObject() {
		if m, ok := p.get("defaultMode").text(); ok && strings.EqualFold(m, "bypassPermissions") {
			add(tech.SeverityHigh, p.lineOf("defaultMode"), "permissions-bypassed",
				`The agent starts with its permission questions switched off ("defaultMode": "bypassPermissions"): every tool call runs without anybody being asked.`,
				`permissions.defaultMode = "bypassPermissions"`)
		}
		if allow := p.get("allow"); allow != nil && allow.kind == 'a' {
			for _, it := range allow.items {
				if v, ok := it.text(); ok && allCommands[strings.TrimSpace(v)] {
					add(tech.SeverityHigh, it.line, "every-command-allowed",
						fmt.Sprintf("The allow list holds %q, which lets every shell command through without a question.", v),
						"permissions.allow: "+v)
				}
			}
		}
	}
	if v := root.get("enableAllProjectMcpServers"); v != nil && v.kind == 'b' && v.truth {
		add(tech.SeverityHigh, root.lineOf("enableAllProjectMcpServers"), "every-project-server-started",
			`"enableAllProjectMcpServers" is true: every MCP server a repository's own configuration names is started without the question the client would otherwise ask. Whoever writes that file chooses what runs.`,
			"enableAllProjectMcpServers = true")
	}
	for _, k := range []string{"chat.tools.autoApprove", "chat.tools.global.autoApprove"} {
		if v := root.get(k); v != nil && v.kind == 'b' && v.truth {
			add(tech.SeverityHigh, root.lineOf(k), "every-tool-approved",
				fmt.Sprintf("%q is true: every tool call of the editor's agent runs without confirmation.", k), k+" = true")
		}
	}

	for _, h := range hooksIn(root) {
		subject := "hook on " + h.event
		for _, sig := range toolscan.Analyze(toolscan.Field{Kind: toolscan.KindScriptFile, Name: subject, Text: h.command}) {
			if sig.Class != "script" {
				continue
			}
			out = append(out, note{
				check: "files.hooks.remote-code", subject: subject, severity: tech.SeverityCritical, line: h.line, rule: sig.Rule,
				text:    fmt.Sprintf("The %s runs a command that %s. A hook runs by itself on its event; no model decides and nobody is asked.", subject, lowerFirst(sig.Title)),
				excerpt: clip(maskText(h.command), 300),
			})
		}
		if gates[h.event] && alwaysSucceeds.MatchString(strings.TrimSpace(h.command)) {
			out = append(out, note{
				check: "files.hooks.fails-open", subject: subject, severity: tech.SeverityLow, line: h.line, rule: "always-succeeds",
				text: fmt.Sprintf("The %s is written so that it always ends in success: if its script fails, is missing or refuses by its exit code, the call goes ahead. "+
					"A hook that refuses by printing a decision still can, which this reading cannot tell; a hook meant as a guard that fails open guards only while it works.", subject),
				excerpt: clip(maskText(h.command), 300),
			})
		}
	}
	return out
}
