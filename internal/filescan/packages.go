package filescan

import (
	"path"
	"regexp"
	"strings"
	"unicode"
)

// How a server is started says where its code comes from. A command that fetches a package by
// name and runs it, with no version named, runs whatever the registry serves under that name on
// the day: a new release, or a new owner of the name. This file reads the command for that.

// launch is what a start command fetches and runs.
type launch struct {
	runner   string // "npx", "uvx", "docker run"
	spec     string // the package or image as written
	name     string // without its version
	version  string // as written; empty when none
	registry string // "npm", "pypi", "docker", "go", or "address" for a repository or archive address
	pinned   bool
	prompt   bool // false when the runner was told not to ask before fetching (-y)
}

var (
	exactVersion = regexp.MustCompile(`^v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]+)?$`)
	commitHash   = regexp.MustCompile(`(?i)[#@][0-9a-f]{40}\b`)
	imageDigest  = regexp.MustCompile(`@sha256:[0-9a-f]{64}$`)
	goCommit     = regexp.MustCompile(`^[0-9a-f]{12,40}$`)
	shellSign    = regexp.MustCompile(`[|;&<>` + "`" + `]|\$\(`)
)

// wrappers are programs that only start another: what follows them is the command.
var wrappers = map[string]bool{"sudo": true, "env": true, "wsl": true, "wsl.exe": true, "nice": true, "nohup": true, "time": true, "command": true, "exec": true}

// shells take the command as one string after an option.
var shells = map[string]bool{"sh": true, "bash": true, "zsh": true, "dash": true, "ksh": true, "cmd": true, "powershell": true, "pwsh": true}

// program returns the name of a program without its directory and its Windows ending.
func program(p string) string {
	p = strings.ReplaceAll(p, `\`, "/")
	p = strings.ToLower(path.Base(p))
	for _, end := range []string{".exe", ".cmd", ".bat", ".ps1"} {
		p = strings.TrimSuffix(p, end)
	}
	return p
}

// commandWords returns the words of a start command: the program and its arguments, with a
// program written as one string with its arguments taken apart.
func commandWords(prog string, args []string) []string {
	var words []string
	if strings.ContainsAny(prog, " \t") && !strings.ContainsAny(prog, `/\`) {
		words = shellWords(prog)
	} else if prog != "" {
		words = []string{prog}
	}
	return append(words, args...)
}

// unwrap follows wrappers and shells down to the command that is run, and returns with it the
// whole text given to a shell, if one was, since a pipe in it is read apart.
func unwrap(words []string) (inner []string, shellText string) {
	for depth := 0; depth < 6 && len(words) > 0; depth++ {
		p := program(words[0])
		switch {
		case wrappers[p]:
			rest := words[1:]
			// env NAME=value ... program
			for len(rest) > 0 && (strings.HasPrefix(rest[0], "-") || (p == "env" && strings.Contains(rest[0], "=") && !strings.HasPrefix(rest[0], "="))) {
				rest = rest[1:]
			}
			words = rest
		case shells[p]:
			text := ""
			for i := 1; i < len(words); i++ {
				w := strings.ToLower(words[i])
				if w == "/c" || w == "/k" || w == "-command" || w == "-c" || (strings.HasPrefix(w, "-") && !strings.HasPrefix(w, "--") && strings.HasSuffix(w, "c") && p != "cmd") {
					text = strings.Join(words[i+1:], " ")
					break
				}
			}
			if text == "" {
				return words, shellText
			}
			if shellText == "" {
				shellText = text
			}
			first := text
			if loc := shellSign.FindStringIndex(first); loc != nil {
				first = first[:loc[0]]
			}
			words = shellWords(first)
		default:
			return words, shellText
		}
	}
	return words, shellText
}

// shellWords splits a command line into words, keeping what stands in quotes together.
func shellWords(s string) []string {
	var out []string
	var cur strings.Builder
	quote := rune(0)
	has := false
	for _, r := range s {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
		case r == '"' || r == '\'':
			quote, has = r, true
		case r == ' ' || r == '\t' || r == '\n':
			if has || cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
				has = false
			}
		default:
			cur.WriteRune(r)
		}
	}
	if has || cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

// Options of each runner that are followed by a value, so the value is not taken for the package.
var (
	npxValued    = set("-p", "--package", "-c", "--call", "--registry", "--cache", "--userconfig", "-w", "--workspace", "--node-options", "--loglevel")
	uvxValued    = set("--from", "--with", "--with-editable", "--with-requirements", "-p", "--python", "--index", "--default-index", "-i", "--index-url", "--extra-index-url", "-f", "--find-links", "--directory", "--project", "--cache-dir", "-c", "--constraints", "--config-file", "--env-file", "--refresh-package", "--color")
	pipxValued   = set("--spec", "--python", "--pip-args", "--index-url", "-i")
	dockerValued = set("-e", "--env", "-v", "--volume", "--mount", "-p", "--publish", "--name", "--network", "--net", "-w", "--workdir", "-u", "--user",
		"--env-file", "--entrypoint", "-l", "--label", "--platform", "--add-host", "--pull", "-m", "--memory", "--cpus", "-h", "--hostname",
		"--cap-add", "--cap-drop", "--security-opt", "--tmpfs", "--device", "--gpus", "--restart", "--log-driver", "--runtime", "--ipc", "--pid", "--dns", "--ulimit", "--shm-size", "--stop-signal", "--stop-timeout", "--volumes-from", "--cidfile", "--group-add", "--link", "--expose", "--annotation")
	dockerFlags = set("-i", "-t", "-it", "-ti", "-d", "--rm", "--init", "--interactive", "--tty", "--detach", "--read-only", "--privileged", "--no-healthcheck", "-q", "--quiet", "-P", "--publish-all", "--sig-proxy", "--oom-kill-disable")
)

func set(items ...string) map[string]bool {
	m := make(map[string]bool, len(items))
	for _, it := range items {
		m[it] = true
	}
	return m
}

// firstOperand returns the first word that is neither an option nor the value of one, and the
// value given to any of the named options on the way. ok is false when an option this file does
// not know stands before a word, so the word may be its value: the answer would be a guess.
func firstOperand(args []string, valued map[string]bool, strict map[string]bool, want ...string) (operand string, rest []string, got map[string]string, ok bool) {
	got = map[string]string{}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			if i+1 < len(args) {
				return args[i+1], args[i+2:], got, true
			}
			return "", nil, got, true
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			return a, args[i+1:], got, true
		}
		name, val, has := strings.Cut(a, "=")
		if has {
			for _, w := range want {
				if name == w {
					got[w] = val
				}
			}
			continue
		}
		if valued[a] {
			if i+1 < len(args) {
				for _, w := range want {
					if a == w {
						got[w] = args[i+1]
					}
				}
				i++
			}
			continue
		}
		if strict != nil && !strict[a] && i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
			return "", nil, got, false
		}
	}
	return "", nil, got, true
}

// parseLaunch reads a start command and returns what it fetches, when it fetches something by
// name. A program or a script that is already on the machine is not this file's matter.
func parseLaunch(words []string) (launch, bool) {
	if len(words) == 0 {
		return launch{}, false
	}
	p, args := program(words[0]), words[1:]
	switch p {
	case "npx", "bunx", "pnpx":
		return nodePackage(p, args)
	case "npm":
		if len(args) > 0 && (args[0] == "exec" || args[0] == "x") {
			return nodePackage("npm exec", args[1:])
		}
	case "pnpm", "yarn":
		if len(args) > 0 && args[0] == "dlx" {
			return nodePackage(p+" dlx", args[1:])
		}
	case "bun":
		if len(args) > 0 && args[0] == "x" {
			return nodePackage("bun x", args[1:])
		}
	case "uvx":
		return pythonPackage("uvx", args, uvxValued, "--from")
	case "uv":
		if len(args) > 1 && args[0] == "tool" && args[1] == "run" {
			return pythonPackage("uv tool run", args[2:], uvxValued, "--from")
		}
	case "pipx":
		if len(args) > 0 && args[0] == "run" {
			return pythonPackage("pipx run", args[1:], pipxValued, "--spec")
		}
	case "docker", "podman", "nerdctl":
		if len(args) > 0 && args[0] == "run" {
			return containerImage(p+" run", args[1:])
		}
	case "go":
		if len(args) > 0 && args[0] == "run" {
			return goModule(args[1:])
		}
	}
	return launch{}, false
}

func nodePackage(runner string, args []string) (launch, bool) {
	spec, _, got, ok := firstOperand(args, npxValued, nil, "-p", "--package")
	if !ok {
		return launch{}, false
	}
	if v := got["--package"]; v != "" {
		spec = v
	} else if v := got["-p"]; v != "" {
		spec = v
	}
	if spec == "" || localPath(spec) {
		return launch{}, false
	}
	l := launch{runner: runner, spec: spec, registry: "npm", prompt: true}
	for _, a := range args {
		if a == "-y" || a == "--yes" {
			l.prompt = false
		}
	}
	if remoteAddress(spec) {
		l.registry, l.name, l.pinned = "address", spec, commitHash.MatchString(spec)
		return l, true
	}
	// @scope/name@version, name@version
	at := strings.LastIndex(spec, "@")
	if at > 0 {
		l.name, l.version = spec[:at], spec[at+1:]
	} else {
		l.name = spec
	}
	l.pinned = exactVersion.MatchString(l.version)
	return l, true
}

func pythonPackage(runner string, args []string, valued map[string]bool, from string) (launch, bool) {
	spec, _, got, ok := firstOperand(args, valued, nil, from)
	if !ok {
		return launch{}, false
	}
	if v := got[from]; v != "" {
		spec = v
	}
	if spec == "" || localPath(spec) {
		return launch{}, false
	}
	l := launch{runner: runner, spec: spec, registry: "pypi", prompt: true}
	if remoteAddress(spec) {
		l.registry, l.name, l.pinned = "address", spec, commitHash.MatchString(spec)
		return l, true
	}
	switch {
	case strings.Contains(spec, "=="):
		// "==" names one version whatever its form (1.0, 2025.4.7), unless it ends in a wildcard.
		l.name, l.version, _ = strings.Cut(spec, "==")
		l.pinned = l.version != "" && !strings.Contains(l.version, "*")
	case strings.ContainsAny(spec, "<>~!"):
		i := strings.IndexAny(spec, "<>~!")
		l.name, l.version = spec[:i], spec[i:]
	case strings.Contains(spec, "@"):
		// name@1.2 is that version; name@latest moves.
		l.name, l.version, _ = strings.Cut(spec, "@")
		l.pinned = l.version != "" && l.version[0] >= '0' && l.version[0] <= '9' && !strings.Contains(l.version, "*")
	default:
		l.name = spec
	}
	if i := strings.Index(l.name, "["); i > 0 {
		l.name = l.name[:i]
	}
	return l, true
}

func containerImage(runner string, args []string) (launch, bool) {
	image, _, _, ok := firstOperand(args, dockerValued, dockerFlags)
	if !ok || image == "" {
		return launch{}, false
	}
	l := launch{runner: runner, spec: image, registry: "docker", prompt: true}
	switch {
	case imageDigest.MatchString(image):
		l.name, l.version, l.pinned = image[:strings.Index(image, "@")], "a digest", true
	default:
		l.name = image
		// A colon after the last slash is a tag; one before it is a registry's port.
		if c := strings.LastIndex(image, ":"); c > strings.LastIndex(image, "/") {
			l.name, l.version = image[:c], image[c+1:]
		}
		// A tag that names a release is taken as the author's choice of version. It can be moved,
		// which a digest cannot, and the report says so where it says what was looked at.
		l.pinned = l.version != "" && l.version != "latest"
	}
	return l, true
}

func goModule(args []string) (launch, bool) {
	spec, _, _, ok := firstOperand(args, set("-C", "-ldflags", "-tags", "-mod", "-modfile", "-gcflags", "-exec"), nil)
	if !ok || !strings.Contains(spec, "@") || localPath(spec) {
		return launch{}, false
	}
	l := launch{runner: "go run", spec: spec, registry: "go", prompt: true}
	l.name, l.version, _ = strings.Cut(spec, "@")
	l.pinned = exactVersion.MatchString(l.version) || goCommit.MatchString(l.version)
	return l, true
}

func localPath(s string) bool {
	if strings.HasPrefix(s, ".") || strings.HasPrefix(s, "/") || strings.HasPrefix(s, "~") || strings.HasPrefix(s, "file:") || strings.HasPrefix(s, "$") {
		return true
	}
	return len(s) > 2 && s[1] == ':' && (s[2] == '\\' || s[2] == '/')
}

func remoteAddress(s string) bool {
	low := strings.ToLower(s)
	for _, pre := range []string{"git+", "git://", "git@", "github:", "gitlab:", "bitbucket:", "gist:", "http://", "https://", "ssh://"} {
		if strings.HasPrefix(low, pre) {
			return true
		}
	}
	return false
}

// wellKnown are names of MCP servers and agent tools in wide use when this release was made. A
// name one slip of the keyboard away from one of them, and not one of them, is what a package
// planted to be mistyped looks like. The list is short on purpose and is no register: a name that
// is absent from it is not thereby suspect, and a planted name far from all of them is not seen.
var wellKnown = []string{
	"@modelcontextprotocol/server-filesystem", "@modelcontextprotocol/server-memory", "@modelcontextprotocol/server-everything",
	"@modelcontextprotocol/server-sequential-thinking", "@modelcontextprotocol/server-github", "@modelcontextprotocol/server-gitlab",
	"@modelcontextprotocol/server-postgres", "@modelcontextprotocol/server-puppeteer", "@modelcontextprotocol/server-brave-search",
	"@modelcontextprotocol/server-google-maps", "@modelcontextprotocol/server-slack", "@modelcontextprotocol/inspector",
	"@playwright/mcp", "@upstash/context7-mcp", "@notionhq/notion-mcp-server", "@supabase/mcp-server-supabase", "@sentry/mcp-server",
	"@executeautomation/playwright-mcp-server", "@wonderwhy-er/desktop-commander", "@browsermcp/mcp",
	"chrome-devtools-mcp", "firecrawl-mcp", "figma-developer-mcp", "mongodb-mcp-server", "exa-mcp-server", "tavily-mcp", "task-master-ai", "mcp-remote",
	"mcp-server-fetch", "mcp-server-git", "mcp-server-time", "mcp-server-sqlite", "mcp-atlassian", "markitdown-mcp", "duckduckgo-mcp-server", "blender-mcp",
}

// lookalike returns the well-known name a package name is one slip away from, if it is not one
// of them itself. Names shorter than ten characters are left alone: one slip from a short name
// is too often another honest name.
func lookalike(name, registry string) (string, bool) {
	n := normalName(name, registry)
	if len(n) < 10 {
		return "", false
	}
	near := ""
	for _, w := range wellKnown {
		k := normalName(w, registry)
		if n == k {
			return "", false
		}
		if near == "" && oneSlip(n, k) {
			near = w
		}
	}
	return near, near != ""
}

func normalName(name, registry string) string {
	name = strings.ToLower(name)
	if registry == "pypi" {
		// PyPI reads "-", "_" and "." in a name as one character.
		name = strings.NewReplacer("_", "-", ".", "-").Replace(name)
	}
	return name
}

// oneSlip says whether two different names are one letter added, dropped or changed apart, or
// two neighbouring letters swapped.
func oneSlip(a, b string) bool {
	if a == b {
		return false
	}
	la, lb := len(a), len(b)
	if la-lb > 1 || lb-la > 1 {
		return false
	}
	i := 0
	for i < la && i < lb && a[i] == b[i] {
		i++
	}
	switch {
	case la == lb:
		if a[i+1:] == b[i+1:] {
			return true
		}
		return i+1 < la && a[i] == b[i+1] && a[i+1] == b[i] && a[i+2:] == b[i+2:]
	case la > lb:
		return a[i+1:] == b[i:]
	default:
		return a[i:] == b[i+1:]
	}
}

// foreignLetters returns the letters in a name that are not ASCII. A package or a host is named
// in ASCII; a letter from another alphabet in one looks like its ASCII twin on a screen and is a
// different name to the registry.
func foreignLetters(name string) string {
	var out []rune
	for _, r := range name {
		if r > unicode.MaxASCII && (unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.IsMark(r)) {
			out = append(out, r)
		}
	}
	return string(out)
}
