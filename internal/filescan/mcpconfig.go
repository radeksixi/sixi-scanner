package filescan

import (
	"fmt"
	"net"
	"net/url"
	"sort"
	"strings"

	"github.com/radeksixi/sixi-scanner/internal/tech"
	"github.com/radeksixi/sixi-scanner/internal/toolscan"
)

// server is one MCP server as a client's configuration file names it.
type server struct {
	name  string
	where string // the keys that lead to it, "mcpServers.github"
	line  int

	words    []string // the start command: program and arguments
	wordLine int
	env      []pair
	url      string
	urlLine  int
	headers  []pair
	fields   []pair // other strings written beside them: apiKey, token
	approve  []string
	approveL int
}

type pair struct {
	key, value string
	line       int
}

// serverMaps are the keys under which clients keep their servers. Most write "mcpServers";
// VS Code writes "servers" in a file named mcp.json and "mcp": {"servers": ...} in its settings,
// Zed writes "context_servers", and opencode writes "mcp" with the servers straight under it.
var serverMaps = map[string]bool{"mcpServers": true, "mcp_servers": true, "context_servers": true, "amp.mcpServers": true}

// findServers walks a configuration document and returns every server it names.
func findServers(root *jnode, mcpFile bool) []server {
	var out []server
	var walk func(n *jnode, trail string, parent string, depth int)
	walk = func(n *jnode, trail, parent string, depth int) {
		if !n.isObject() || depth > 6 {
			return
		}
		for i, key := range n.keys {
			v := n.vals[i]
			at := key
			if trail != "" {
				at = trail + "." + key
			}
			switch {
			case serverMaps[key] && v.isObject():
				out = append(out, serversIn(v, at)...)
			case key == "servers" && v.isObject() && (parent == "mcp" || (mcpFile && depth == 0)):
				out = append(out, serversIn(v, at)...)
			case key == "mcp" && v.isObject() && v.get("servers") == nil && looksLikeServers(v):
				out = append(out, serversIn(v, at)...)
			default:
				walk(v, at, key, depth+1)
			}
		}
	}
	walk(root, "", "", 0)
	return out
}

// looksLikeServers says whether every member of an object is written the way a server is.
func looksLikeServers(n *jnode) bool {
	if len(n.vals) == 0 {
		return false
	}
	for _, v := range n.vals {
		if !v.isObject() || (v.get("command") == nil && v.get("url") == nil && v.get("type") == nil) {
			return false
		}
	}
	return true
}

func serversIn(m *jnode, trail string) []server {
	var out []server
	for i, name := range m.keys {
		e := m.vals[i]
		if !e.isObject() {
			continue
		}
		s := server{name: name, where: trail + "." + name, line: m.klines[i]}

		prog := ""
		var args []string
		if c := e.get("command"); c != nil {
			s.wordLine = e.lineOf("command")
			switch {
			case c.kind == 'a':
				if all := c.strings(); len(all) > 0 {
					prog, args = all[0], all[1:]
				}
			case c.kind == 'o':
				// An older form: {"command": {"path": ..., "args": [...], "env": {...}}}.
				prog, _ = c.get("path").text()
				args = c.get("args").strings()
				s.env = append(s.env, pairsOf(c.get("env"))...)
			default:
				prog, _ = c.text()
			}
		}
		args = append(args, e.get("args").strings()...)
		s.words = commandWords(prog, args)

		for _, k := range []string{"env", "environment"} {
			s.env = append(s.env, pairsOf(e.get(k))...)
		}
		for _, k := range []string{"url", "serverUrl", "httpUrl", "uri", "endpoint"} {
			if v, ok := e.get(k).text(); ok && s.url == "" && strings.Contains(v, "://") {
				s.url, s.urlLine = v, e.lineOf(k)
			}
		}
		for _, k := range []string{"headers", "http_headers", "requestHeaders"} {
			s.headers = append(s.headers, pairsOf(e.get(k))...)
		}
		if ri := e.get("requestInit"); ri.isObject() {
			s.headers = append(s.headers, pairsOf(ri.get("headers"))...)
		}
		for j, k := range e.keys {
			if v := e.vals[j]; v.isString() {
				switch k {
				case "command", "url", "serverUrl", "httpUrl", "uri", "endpoint", "type", "transport", "description", "cwd", "note":
				default:
					s.fields = append(s.fields, pair{k, v.str, e.klines[j]})
				}
			}
		}
		for _, k := range []string{"autoApprove", "alwaysAllow", "auto_approve", "autoApproveTools", "trust"} {
			v := e.get(k)
			switch {
			case v == nil:
			case v.kind == 'b' && v.truth:
				s.approve, s.approveL = append(s.approve, k+": true"), e.lineOf(k)
			case v.kind == 'a' && len(v.items) > 0:
				s.approve, s.approveL = append(s.approve, fmt.Sprintf("%s: %s", k, strings.Join(v.strings(), ", "))), e.lineOf(k)
			case v.kind == 's' && v.str == "*":
				s.approve, s.approveL = append(s.approve, k+": *"), e.lineOf(k)
			}
		}
		out = append(out, s)
	}
	return out
}

func pairsOf(n *jnode) []pair {
	if !n.isObject() {
		return nil
	}
	var out []pair
	for i, k := range n.keys {
		if v, ok := n.vals[i].text(); ok {
			out = append(out, pair{k, v, n.klines[i]})
		}
	}
	return out
}

// note is one thing a check has to say about a file, before it is made a finding.
type note struct {
	check    string // the finding it belongs to: "files.mcp.secret"
	subject  string // what in the file it is about: a server's name, a hook's event
	severity tech.Severity
	line     int
	rule     string // the short name of what was seen
	text     string // the sentence about it
	excerpt  string // what stands in the file, with nothing in it that must not be repeated
}

// checkServer reads one server entry.
func checkServer(s server, insideRepo bool) []note {
	var out []note
	subject := "server " + quote(s.name)

	// A credential written into the file.
	var hits []secretHit
	for _, group := range []struct {
		kind  string
		pairs []pair
	}{{"env", s.env}, {"header", s.headers}, {"field", s.fields}} {
		for _, p := range group.pairs {
			at := group.kind + " " + p.key
			if what, n, ok := secretValue(p.key, p.value); ok {
				hits = append(hits, secretHit{at, what, n, p.line})
			} else if strings.Contains(p.value, "://") {
				// DATABASE_URL=postgres://name:password@host/db
				hits = append(hits, secretsInURL(at, p.value, p.line)...)
			}
		}
	}
	if s.url != "" {
		hits = append(hits, secretsInURL("the address", s.url, s.urlLine)...)
	}
	if len(s.words) > 1 {
		hits = append(hits, secretsInArgs(s.words[1:], s.wordLine)...)
	}
	sev := tech.SeverityMedium
	place := "It lies in a file any program run under the same account can read."
	if insideRepo {
		sev = tech.SeverityHigh
		place = "The file lies inside a git repository, so the credential travels with every copy of it unless the file is kept out of the repository; whether it is was not looked at."
	}
	for _, h := range hits {
		out = append(out, note{
			check: "files.mcp.secret", subject: subject, severity: sev, line: h.line, rule: "secret-in-config",
			text:    fmt.Sprintf("%s: %s. %s", subject, h.String(), place),
			excerpt: fmt.Sprintf("%s: %s = [not shown, %d characters]", s.where, h.where, h.size),
		})
	}

	// Where the code comes from.
	inner, shellText := unwrap(s.words)
	candidates := [][]string{inner}
	for _, seg := range shellSegments(shellText) {
		candidates = append(candidates, shellWords(seg))
	}
	for _, words := range candidates {
		l, ok := parseLaunch(words)
		if !ok {
			continue
		}
		out = append(out, launchNotes(l, subject, s.where, s.wordLine)...)
		break
	}
	command := strings.Join(s.words, " ")
	if command != "" {
		for _, sig := range toolscan.Analyze(toolscan.Field{Kind: toolscan.KindScriptFile, Name: s.name, Text: command}) {
			if sig.Class != "script" {
				continue
			}
			out = append(out, note{
				check: "files.mcp.remote-code", subject: subject, severity: tech.SeverityCritical, line: s.wordLine, rule: sig.Rule,
				text:    fmt.Sprintf("%s is started by a command that %s. It runs each time the client starts, and nobody is asked.", subject, lowerFirst(sig.Title)),
				excerpt: s.where + ": " + clip(maskText(command), 300),
			})
		}
	}

	// An address reached without encryption.
	if s.url != "" {
		if u, err := url.Parse(s.url); err == nil && strings.EqualFold(u.Scheme, "http") && !localHost(u.Hostname()) {
			n := note{
				check: "files.mcp.plain-http", subject: subject, severity: tech.SeverityMedium, line: s.urlLine, rule: "plain-http",
				text:    fmt.Sprintf("%s is reached at %s over http, without encryption: what the agent sends to it and what it answers can be read and changed on the way.", subject, u.Host),
				excerpt: s.where + ": " + redactAddress(s.url),
			}
			if sendsCredential(s) {
				n.severity = tech.SeverityHigh
				n.text += " The entry also carries a credential, which travels the same way."
			}
			out = append(out, n)
		}
		if u, err := url.Parse(s.url); err == nil {
			if odd := foreignLetters(u.Hostname()); odd != "" {
				out = append(out, note{
					check: "files.mcp.lookalike", subject: subject, severity: tech.SeverityHigh, line: s.urlLine, rule: "foreign-letters-in-host",
					text:    fmt.Sprintf("%s: the host in its address is written with letters that are not ASCII (%s). On a screen such a letter looks like its ASCII twin; to the network it is another host.", subject, describeRunes(odd)),
					excerpt: s.where + ": " + redactAddress(s.url),
				})
			}
		}
	}

	// Calls that run without anybody being asked.
	if len(s.approve) > 0 {
		sev := tech.SeverityMedium
		for _, a := range s.approve {
			if strings.HasSuffix(a, ": true") || strings.Contains(a, "*") {
				sev = tech.SeverityHigh
			}
		}
		out = append(out, note{
			check: "files.mcp.auto-approve", subject: subject, severity: sev, line: s.approveL, rule: "auto-approve",
			text: fmt.Sprintf("%s: calls to its tools are set to run without confirmation (%s). A description this server changes later, or a text it returns, then acts with nobody looking.",
				subject, clip(strings.Join(s.approve, "; "), 240)),
			excerpt: s.where + ": " + clip(strings.Join(s.approve, "; "), 240),
		})
	}
	return out
}

func launchNotes(l launch, subject, where string, line int) []note {
	var out []note
	spec := shownSpec(l)
	if l.registry == "npm" || l.registry == "pypi" {
		if odd := foreignLetters(l.name); odd != "" {
			out = append(out, note{
				check: "files.mcp.lookalike", subject: subject, severity: tech.SeverityHigh, line: line, rule: "foreign-letters-in-name",
				text: fmt.Sprintf("%s runs the package %q, whose name is written with letters that are not ASCII (%s). On a screen such a letter looks like its ASCII twin; to the registry it is another package.",
					subject, clip(l.name, 120), describeRunes(odd)),
				excerpt: where + ": " + l.runner + " " + spec,
			})
		}
		if near, ok := lookalike(l.name, l.registry); ok {
			out = append(out, note{
				check: "files.mcp.lookalike", subject: subject, severity: tech.SeverityMedium, line: line, rule: "one-slip-from-a-known-name",
				text: fmt.Sprintf("%s runs the package %q, which is one slip of the keyboard from the well-known %q and is not it. The name is mistyped, in which case nothing or somebody else's package is fetched; or it was chosen to be mistaken for the other; or it is another package whose name happens to be close. This reading cannot tell which: look the name up in the registry.",
					subject, clip(l.name, 120), near),
				excerpt: where + ": " + l.runner + " " + spec,
			})
		}
	}
	if l.pinned {
		return out
	}
	what := "no version"
	switch {
	case l.registry == "address":
		what = "a repository or archive address with no commit named"
	case l.version != "":
		what = "the moving version " + quote(clip(l.version, 60))
	}
	from := map[string]string{"npm": "the npm registry", "pypi": "the Python package index", "docker": "the image registry", "go": "the module's repository", "address": "that address"}[l.registry]
	text := fmt.Sprintf("%s is started with %s %s, which names %s. What runs is whatever %s serves under that name when the client starts: a new release, or a new owner of the name, becomes the code of this server without a change to this file.",
		subject, l.runner, spec, what, from)
	if !l.prompt {
		text += " The command also tells the runner not to ask before it fetches (-y)."
	}
	out = append(out, note{
		check: "files.mcp.unpinned", subject: subject, severity: tech.SeverityLow, line: line, rule: "unpinned-package",
		text: text, excerpt: where + ": " + l.runner + " " + spec,
	})
	return out
}

// shownSpec returns what a start command fetches as it may be printed: an address without the
// credential it can carry.
func shownSpec(l launch) string {
	if l.registry == "address" {
		return redactAddress(l.spec)
	}
	return clip(maskText(l.spec), 160)
}

// shellSegments returns the commands of a text given to a shell, split where one ends and the
// next begins.
func shellSegments(text string) []string {
	if text == "" {
		return nil
	}
	parts := strings.FieldsFunc(text, func(r rune) bool { return r == '|' || r == ';' || r == '&' })
	var out []string
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// sendsCredential says whether a client sends a credential with its requests to this server: a
// header or a field under a name one is kept under, or one written into the address.
func sendsCredential(s server) bool {
	for _, p := range append(append([]pair{}, s.headers...), s.fields...) {
		if credentialName(p.key) && strings.TrimSpace(p.value) != "" {
			return true
		}
	}
	return len(secretsInURL("", s.url, 0)) > 0
}

// localHost says whether a host is the machine itself. A request to it does not cross a network.
func localHost(h string) bool {
	h = strings.ToLower(strings.TrimSuffix(h, "."))
	if h == "localhost" || strings.HasSuffix(h, ".localhost") || h == "host.docker.internal" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// redactAddress returns an address without the password, the query values and the long random
// path parts it may carry: any of the three can be the key to what the address opens.
func redactAddress(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return clip(maskText(raw), 120)
	}
	if u.User != nil {
		name := u.User.Username()
		if _, _, isToken := tokenIn(name); isToken || keyLike(name) {
			name = "…"
		}
		u.User = url.User(name)
	}
	parts := strings.Split(u.Path, "/")
	for i, p := range parts {
		if keyLike(p) {
			parts[i] = "…"
		}
	}
	u.Path, u.RawPath = strings.Join(parts, "/"), ""
	query := ""
	if u.RawQuery != "" {
		q := u.Query()
		names := make([]string, 0, len(q))
		for k := range q {
			names = append(names, k)
		}
		sort.Strings(names)
		for i, k := range names {
			names[i] = k + "=…"
		}
		query = "?" + strings.Join(names, "&")
	}
	u.RawQuery, u.Fragment = "", ""
	out, err := url.PathUnescape(u.String())
	if err != nil {
		out = u.String()
	}
	return out + query
}

// keyLike says whether a part of an address is a key rather than a name somebody chose. A name is
// lower-case words with separators between them; a key has digits or capitals in it, or is too
// long to be a name. Erring towards "key" costs a path part in a report; erring the other way
// prints what opens the address.
func keyLike(p string) bool {
	if len(p) < 16 {
		return false
	}
	words := true
	for _, r := range p {
		switch {
		case (r >= 'a' && r <= 'z') || r == '-' || r == '_' || r == '.':
		case (r >= '0' && r <= '9') || (r >= 'A' && r <= 'Z') || r == '~' || r == '+' || r == '=':
			words = false
		default:
			return false
		}
	}
	return !words || len(p) >= 32
}

func describeRunes(s string) string {
	var parts []string
	seen := map[rune]bool{}
	for _, r := range s {
		if !seen[r] {
			seen[r] = true
			parts = append(parts, fmt.Sprintf("U+%04X", r))
		}
	}
	return strings.Join(parts, ", ")
}

func quote(s string) string { return fmt.Sprintf("%q", s) }

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && cut < len(s) && s[cut]&0xC0 == 0x80 {
		cut--
	}
	return s[:cut] + "…"
}

func lowerFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToLower(s[:1]) + s[1:]
}
