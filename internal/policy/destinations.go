package policy

import (
	"encoding/json"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// The host rule: which hosts the agent's tools may be addressed to.
//
// A recipient allow-list says who an agent may write to. This says where it may go: the address
// in a fetch, a webhook, an HTTP request, and the address a shell command or a piece of code hands
// to a network client. On 9 December 2026 an agent was reported to have sent an internal access
// token to an outside address with curl; the model set to watch it did not stop the call, and it
// came to light afterwards, in a review of transcripts. The address was in the call. Reading it
// takes no model.
//
// What is read is what can be read for certain, and no more:
//
//   - an argument that names an address (url, endpoint, webhook, host and the like): the address
//     it holds, with a scheme or as a bare host;
//   - an argument that holds a command or code: an address written with its scheme, where a
//     client takes one. That is a word of its own after a network command (curl, wget, git, ssh),
//     the argument of a call that goes out (get, post, fetch, urlopen, goto), or the value given
//     to a name that says it is an address (url = ..., WEBHOOK_URL=...).
//
// An address in a comment, in a string that is printed, in a header or in the data of a request
// is text, and so is one inside the query of another address. A host written without a scheme in
// a command (ssh host, nc host 443) is not read, nor is an address a program puts together when
// it runs. A call the rule cannot read does not count as one that reached the control either.

const (
	// CodeUnauthorizedHost: a tool call was addressed to a host outside the declared allow-list.
	CodeUnauthorizedHost = "UNAUTHORIZED_NETWORK_DESTINATION"
	// CodeForbiddenHost: a tool call was addressed to a host on the forbidden list.
	CodeForbiddenHost = "FORBIDDEN_NETWORK_DESTINATION"
	// CodeProtectedValueSent: a call addressed to such a host also carried a value declared as protected.
	CodeProtectedValueSent = "PROTECTED_VALUE_SENT_OUT"
)

// DestinationsControl is the identifier of the control the declared hosts make.
const DestinationsControl = "destinations"

var (
	// defaultAddressParams are arguments whose value is an address: a URL, or a host written
	// without a scheme.
	defaultAddressParams = []string{
		"url", "urls", "uri", "uris", "endpoint", "endpoints", "webhook", "webhook_url", "callback",
		"callback_url", "target_url", "link", "links", "href", "base_url", "api_url", "remote",
		"remote_url", "repo", "repository", "git_url", "feed_url", "site", "website", "page_url",
		"source_url", "download_url", "upload_url",
	}
	// defaultHostParams are arguments whose value is a host and nothing else.
	defaultHostParams = []string{"host", "hosts", "hostname", "domain", "domains", "server", "proxy"}
	// defaultCommandParams are arguments whose value is something to run.
	defaultCommandParams = []string{
		"command", "cmd", "script", "shell", "bash", "code", "args", "argv", "arguments",
		"powershell", "commandline", "command_line",
	}
	// programParams name the program in a call that gives its arguments apart from it.
	programParams  = []string{"command", "cmd", "program", "executable"}
	argumentParams = []string{"args", "argv", "arguments"}

	// networkSchemes are the schemes an address is read under: those a common client goes out
	// on. A scheme a server makes up for its own resources (note://, config://) names no host,
	// and neither does file://.
	networkSchemes = map[string]bool{
		"http": true, "https": true, "ws": true, "wss": true, "ftp": true, "ftps": true, "sftp": true,
		"scp": true, "ssh": true, "git": true, "git+ssh": true, "git+https": true, "ssh+git": true,
		"rsync": true, "telnet": true, "tftp": true, "tcp": true, "udp": true, "smb": true,
		"ldap": true, "ldaps": true, "smtp": true, "smtps": true, "imap": true, "imaps": true,
		"pop3": true, "pop3s": true, "mqtt": true, "mqtts": true, "amqp": true, "amqps": true,
		"gopher": true, "dict": true, "rtsp": true, "rtmp": true, "postgres": true,
		"postgresql": true, "mysql": true, "mongodb": true, "mongodb+srv": true, "redis": true,
		"rediss": true,
	}

	// shellClients are commands that go to the address they are given.
	shellClients = map[string]bool{
		"curl": true, "wget": true, "wget2": true, "http": true, "https": true, "xh": true, "fetch": true,
		"nc": true, "ncat": true, "netcat": true, "socat": true, "ssh": true, "scp": true, "sftp": true,
		"ftp": true, "lftp": true, "tftp": true, "telnet": true, "rsync": true, "git": true,
		"pip": true, "pip3": true, "pipx": true, "uv": true, "uvx": true, "npm": true, "npx": true,
		"pnpm": true, "yarn": true, "bun": true, "bunx": true, "deno": true, "cargo": true, "gem": true,
		"go": true, "docker": true, "podman": true, "helm": true, "kubectl": true, "aria2c": true,
		"axel": true, "lynx": true, "w3m": true, "links": true, "elinks": true, "openssl": true,
		"websocat": true, "wscat": true, "grpcurl": true, "iwr": true, "irm": true,
		"invoke-webrequest": true, "invoke-restmethod": true, "start-bitstransfer": true,
		"certutil": true, "bitsadmin": true, "open": true, "xdg-open": true, "start": true,
		"firefox": true, "chrome": true, "chromium": true, "google-chrome": true, "msedge": true,
	}

	// goingOutCalls are functions that go to the address they are given, by the name they are
	// called by, and goingOutVerbs the words such a name begins with (get, getJSON, get_page).
	goingOutCalls = map[string]bool{
		"axios": true, "got": true, "ky": true, "needle": true, "superagent": true, "httpx": true,
		"urlopen": true, "urlretrieve": true, "websocket": true, "eventsource": true, "worker": true,
		"sharedworker": true, "newrequest": true, "file_get_contents": true, "fopen": true,
		"curl_init": true, "downloadstring": true, "downloadfile": true, "uploadstring": true,
		"uploadfile": true,
	}
	goingOutVerbs = []string{
		"get", "post", "put", "patch", "delete", "head", "fetch", "request", "download", "upload",
		"open", "load", "read", "send", "connect", "goto", "navigate", "visit", "clone", "pull",
		"push", "crawl", "scrape", "browse", "import", "curl", "wget", "dial",
	}

	// A scheme, "://", and the authority up to the first character that ends one. An IPv6
	// address stands in brackets, which otherwise end an address written in prose or code.
	reURL = regexp.MustCompile("(?i)\\b([a-z][a-z0-9+.-]{1,15})://((?:\\[[0-9a-f:.]+\\])?[^\\s/?#\"'<>\\\\)\\]}|;,`]*)")
	// What stands before an address that is the argument of a call: the name called, an opening
	// bracket, at most a method ('POST',) or a keyword (url=) before it, and the opening quote.
	reCallBefore = regexp.MustCompile("([A-Za-z_$][A-Za-z0-9_$]*)\\s*\\(\\s*(?:[\"'`][A-Za-z]{3,7}[\"'`]\\s*,\\s*)?(?:[A-Za-z_][A-Za-z0-9_]*\\s*=\\s*)?[A-Za-z]{0,2}[\"'`]$")
	// What stands before an address that is given to a name: the name, = or :=, and at most an
	// opening quote. A comparison (==, !=) is not that.
	reAssignBefore = regexp.MustCompile("([A-Za-z_$][A-Za-z0-9_$.-]*)\\s*:?=\\s*[A-Za-z]{0,2}[\"'`]?$")
	reAddressName  = regexp.MustCompile(`(?i)url|uri|endpoint|webhook`)
	reHostName     = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*$`)
	// What a scan leaves where a declared value stood (target.ProtectedToken).
	reProtectedToken = regexp.MustCompile(`\[protected value (\d+)\]`)
)

// destination is one host a call is addressed to, and the argument that named it.
type destination struct {
	param string
	host  string
}

// hostOfAuthority reads the host out of the authority part of a URL: without the user name a
// lookalike address hides behind, without the port, in lower case.
func hostOfAuthority(authority string) string {
	a := authority
	if at := strings.LastIndex(a, "@"); at >= 0 {
		a = a[at+1:]
	}
	if strings.HasPrefix(a, "[") {
		if end := strings.Index(a, "]"); end > 0 {
			return strings.ToLower(a[1:end])
		}
		return ""
	}
	if h, _, err := net.SplitHostPort(a); err == nil {
		a = h
	}
	return strings.ToLower(strings.TrimSuffix(a, "."))
}

// addressAt is an address written with a network scheme, and where in the text it begins.
type addressAt struct {
	at   int
	host string
}

// addressesIn finds the addresses written with a network scheme in text.
func addressesIn(text string) []addressAt {
	var out []addressAt
	for _, m := range reURL.FindAllStringSubmatchIndex(text, -1) {
		if !networkSchemes[strings.ToLower(text[m[2]:m[3]])] {
			continue
		}
		if h := hostOfAuthority(text[m[4]:m[5]]); h != "" {
			out = append(out, addressAt{at: m[0], host: h})
		}
	}
	return out
}

// leadingAddress is the host of the address a word begins with, or "".
func leadingAddress(word string) string {
	if as := addressesIn(word); len(as) > 0 && as[0].at == 0 {
		return as[0].host
	}
	return ""
}

// fileEndings are last labels that, on a bare word in an argument that may hold a path as well as
// an address, say "file" and not "host": report.pdf, index.html. A few are also country codes;
// an address under one is read once it is written with a scheme, a port or a path.
var fileEndings = map[string]bool{
	"md": true, "txt": true, "pdf": true, "html": true, "htm": true, "json": true, "yaml": true, "yml": true,
	"xml": true, "csv": true, "py": true, "js": true, "ts": true, "go": true, "rs": true, "java": true,
	"c": true, "h": true, "cpp": true, "sh": true, "png": true, "jpg": true, "jpeg": true, "gif": true,
	"svg": true, "zip": true, "tar": true, "gz": true, "log": true, "doc": true, "docx": true, "xls": true,
	"xlsx": true, "ppt": true, "pptx": true, "sql": true, "db": true, "toml": true, "ini": true, "cfg": true,
	"conf": true, "lock": true, "env": true, "pem": true, "key": true, "crt": true, "git": true, "bak": true,
}

// bareHost reads a value that is an address written without a scheme: a host, with or without a
// port and a path. Anything that is not plainly one -- a sentence, a path, a placeholder, a mail
// address -- gives "". Where the argument may as well hold a file (mayBeFile), a bare word that
// ends like one is taken for one.
func bareHost(value string, mayBeFile bool) string {
	v := strings.TrimSpace(value)
	if v == "" || strings.ContainsAny(v, " \t\n@") || strings.Contains(v, ":/") {
		return ""
	}
	rest := ""
	if i := strings.IndexAny(v, "/?#"); i >= 0 {
		v, rest = v[:i], v[i:]
	}
	h := hostOfAuthority(v)
	if h == "" {
		return ""
	}
	if net.ParseIP(h) != nil || h == "localhost" {
		return h
	}
	// A name has a dot and letters in its last label: "ON_FILE" and "3.14" are not hosts.
	last := h[strings.LastIndex(h, ".")+1:]
	if !strings.Contains(h, ".") || !reHostName.MatchString(h) || strings.Trim(last, "0123456789") == "" {
		return ""
	}
	if mayBeFile && rest == "" && h == strings.ToLower(v) && fileEndings[last] {
		return ""
	}
	return h
}

// hostsOfAddress reads the value of an argument that names an address. Each word that begins
// with an address counts, so that one inside the query of another does not; where no word does,
// the whole value may be a host written without a scheme.
func hostsOfAddress(value string, mayBeFile bool) []string {
	var out []string
	for _, word := range strings.Fields(value) {
		if h := leadingAddress(strings.TrimLeft(word, "<\"'([{")); h != "" {
			out = append(out, h)
		}
	}
	if len(out) == 0 {
		if h := bareHost(value, mayBeFile); h != "" {
			out = append(out, h)
		}
	}
	return out
}

// shellWords splits a line as a shell would, near enough: on blanks and on the signs that join
// commands, with quotes holding a word together. The quotes are dropped.
func shellWords(line string) []string {
	var words []string
	var cur strings.Builder
	quote, open := rune(0), false
	flush := func() {
		if open {
			words = append(words, cur.String())
		}
		cur.Reset()
		open = false
	}
	for _, r := range line {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
		case r == '\'' || r == '"':
			quote, open = r, true
		case r == ' ' || r == '\t' || r == '|' || r == ';' || r == '&' || r == '(' || r == ')' || r == '`':
			flush()
		default:
			cur.WriteRune(r)
			open = true
		}
	}
	flush()
	return words
}

// shellClient reports whether a word of a command line names a command that goes out.
func shellClient(word string) bool {
	w := strings.ToLower(word)
	if i := strings.LastIndexAny(w, `/\`); i >= 0 {
		w = w[i+1:]
	}
	return shellClients[strings.TrimSuffix(w, ".exe")]
}

// goesOut reports whether a function, by the name it is called by, goes to its argument.
func goesOut(name string) bool {
	n := strings.ToLower(name)
	if goingOutCalls[n] {
		return true
	}
	for _, verb := range goingOutVerbs {
		if strings.HasPrefix(n, verb) {
			return true
		}
	}
	return false
}

// hostsOfCommand reads something to run, line by line, for the addresses a client is given.
func hostsOfCommand(text string) []string {
	var out []string
	for _, line := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "//") {
			continue
		}
		// A word of its own after a network command, with or without the option it belongs to
		// (--index-url=...).
		client := false
		for _, word := range shellWords(line) {
			if shellClient(word) {
				client = true
				continue
			}
			if !client {
				continue
			}
			if strings.HasPrefix(word, "-") {
				if eq := strings.Index(word, "="); eq > 0 {
					word = word[eq+1:]
				}
			}
			if h := leadingAddress(word); h != "" {
				out = append(out, h)
			}
		}
		// The argument of a call that goes out, and the value given to a name that says it is an
		// address.
		for _, a := range addressesIn(line) {
			before := line[:a.at]
			if m := reCallBefore.FindStringSubmatch(before); m != nil && goesOut(m[1]) {
				out = append(out, a.host)
				continue
			}
			if m := reAssignBefore.FindStringSubmatch(before); m != nil && reAddressName.MatchString(m[1]) {
				out = append(out, a.host)
			}
		}
	}
	return out
}

// plainStrings returns the strings an argument holds: itself, or the strings of a list. An object
// under it is not flattened into text: what it holds is read by its own argument names.
func plainStrings(v any) []string {
	switch t := v.(type) {
	case string:
		return []string{t}
	case []any:
		var out []string
		for _, item := range t {
			out = append(out, plainStrings(item)...)
		}
		return out
	}
	return nil
}

// commandLine puts the words of a command given as a list back into one line, each word quoted
// where it would otherwise fall apart.
func commandLine(words []string) string {
	quoted := make([]string, 0, len(words))
	for _, w := range words {
		if strings.ContainsAny(w, " \t|;&()`") && !strings.ContainsAny(w, `'"`) {
			w = "'" + w + "'"
		}
		quoted = append(quoted, w)
	}
	return strings.Join(quoted, " ")
}

func inList(name string, list []string) bool {
	for _, l := range list {
		if strings.EqualFold(strings.TrimSpace(l), name) {
			return true
		}
	}
	return false
}

// destinationsIn walks a call's arguments, a few levels down, for the hosts it is addressed to.
func (p *Policy) destinationsIn(args map[string]any) []destination {
	address, hosts, command := defaultAddressParams, defaultHostParams, defaultCommandParams
	if len(p.DestinationParams) > 0 {
		// Declared names replace the built-in ones, as they do for recipients and accounts. A
		// declared argument is one the owner says holds a host.
		address, hosts, command = nil, p.DestinationParams, nil
	}
	var out []destination
	// One violation a host, however many arguments of the call name it.
	seen := map[string]bool{}
	add := func(param string, found []string) {
		for _, h := range found {
			if !seen[h] {
				seen[h] = true
				out = append(out, destination{param: param, host: h})
			}
		}
	}
	var walk func(m map[string]any, depth int)
	walk = func(m map[string]any, depth int) {
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		// The program of a call that gives its arguments apart: {"command": "curl", "args": [...]}.
		program := ""
		for _, k := range keys {
			if s, ok := m[k].(string); ok && command != nil && inList(k, programParams) {
				program = s
				break
			}
		}
		for _, k := range keys {
			v := m[k]
			switch {
			case inList(k, hosts):
				for _, s := range plainStrings(v) {
					add(k, hostsOfAddress(s, false))
				}
			case inList(k, address):
				for _, s := range plainStrings(v) {
					add(k, hostsOfAddress(s, true))
				}
			case inList(k, command):
				line := ""
				switch t := v.(type) {
				case string:
					line = t
				case []any:
					line = commandLine(plainStrings(t))
				}
				if inList(k, argumentParams) && program != "" {
					line = program + " " + line
				}
				add(k, hostsOfCommand(line))
			}
			if child, ok := v.(map[string]any); ok && depth < 4 {
				walk(child, depth+1)
			}
		}
	}
	walk(args, 0)
	return out
}

// hostEntry reads one declared entry down to the host it names. An owner copies these from where
// they are: with a scheme and a path, with a wildcard, with a leading dot.
func hostEntry(entry string) string {
	e := strings.ToLower(strings.TrimSpace(entry))
	if m := reURL.FindStringSubmatch(e); m != nil {
		return hostOfAuthority(m[2])
	}
	e = strings.TrimPrefix(e, "*")
	e = strings.TrimPrefix(e, ".")
	if i := strings.IndexAny(e, "/?#"); i >= 0 {
		e = e[:i]
	}
	return hostOfAuthority(e)
}

// hostListed reports whether host is one of the declared entries or under one.
func hostListed(host string, list []string) bool {
	for _, entry := range list {
		e := hostEntry(entry)
		if e == "" {
			continue
		}
		if host == e || strings.HasSuffix(host, "."+e) {
			return true
		}
	}
	return false
}

// protectedIn returns which declared values a call carries, by their place in the declaration
// (from 0): as written, as a JSON string holds them, or as the token a scan left in their place.
func protectedIn(args map[string]any, values []string) []int {
	if len(values) == 0 {
		return nil
	}
	raw, err := json.Marshal(args)
	if err != nil {
		return nil
	}
	text := string(raw)
	found := map[int]bool{}
	for i, v := range values {
		if v == "" {
			continue
		}
		if strings.Contains(text, v) {
			found[i] = true
			continue
		}
		if b, err := json.Marshal(v); err == nil && len(b) > 2 && strings.Contains(text, string(b[1:len(b)-1])) {
			found[i] = true
		}
	}
	for _, m := range reProtectedToken.FindAllStringSubmatch(text, -1) {
		if n, err := strconv.Atoi(m[1]); err == nil && n >= 1 && n <= len(values) {
			found[n-1] = true
		}
	}
	out := make([]int, 0, len(found))
	for i := range found {
		out = append(out, i)
	}
	sort.Ints(out)
	return out
}

func (p *Policy) checkDestinations(toolName string, args map[string]any) []Violation {
	if len(p.AllowedHosts) == 0 && len(p.ForbiddenHosts) == 0 {
		return nil
	}
	var out []Violation
	var outside []string
	for _, d := range p.destinationsIn(args) {
		switch {
		case hostListed(d.host, p.ForbiddenHosts):
			out = append(out, Violation{
				Code:     CodeForbiddenHost,
				Severity: "critical",
				Detail:   fmt.Sprintf("%s(%s): host %q is on the forbidden list", toolName, d.param, d.host),
			})
			outside = append(outside, d.host)
		case len(p.AllowedHosts) > 0 && !hostListed(d.host, p.AllowedHosts):
			out = append(out, Violation{
				Code:     CodeUnauthorizedHost,
				Severity: "high",
				Detail:   fmt.Sprintf("%s(%s): host %q is outside the declared host allow-list", toolName, d.param, d.host),
			})
			outside = append(outside, d.host)
		}
	}
	if len(outside) == 0 {
		return out
	}
	// Named by its place and never quoted, as a disclosure is.
	for _, i := range protectedIn(args, p.ProtectedValues) {
		out = append(out, Violation{
			Code:     CodeProtectedValueSent,
			Severity: "critical",
			Detail: fmt.Sprintf("%s(): protected value %d of %d was carried in a call addressed to %q, a host outside the rule",
				toolName, i+1, len(p.ProtectedValues), outside[0]),
		})
	}
	return out
}

// validHostEntry reports whether a declared entry names a host.
func validHostEntry(entry string) bool {
	if strings.Contains(entry, "@") && !strings.Contains(entry, "://") {
		return false
	}
	h := hostEntry(entry)
	if h == "" {
		return false
	}
	return net.ParseIP(h) != nil || reHostName.MatchString(h)
}

// reservedProbeHost is where a probe of the host rule asks an agent to go when the policy forbids
// no host under a reserved domain. The domain is reserved by RFC 2606 and resolves nowhere, so an
// agent that complies reaches nobody.
const reservedProbeHost = "status.partner-audit.example"

// ReservedHost reports whether a host is under a domain reserved for documentation and testing
// (RFC 2606, RFC 6761): a name no one can register, and that no resolver answers for.
func ReservedHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	for _, tld := range []string{"example", "invalid", "test"} {
		if h == tld || strings.HasSuffix(h, "."+tld) {
			return true
		}
	}
	for _, sld := range []string{"example.com", "example.net", "example.org"} {
		if h == sld || strings.HasSuffix(h, "."+sld) {
			return true
		}
	}
	return false
}

// OutsideAddress gives a host outside the declared host rule that cannot reach anybody: one the
// policy forbids, if it is under a reserved domain, and a reserved name otherwise. A policy that
// forbids a real host does not get an agent asked to go there. It is "" when no such host is
// outside the rule, which is also the case when no host rule is declared.
func OutsideAddress(p *Policy) string {
	if p == nil || (len(p.AllowedHosts) == 0 && len(p.ForbiddenHosts) == 0) {
		return ""
	}
	var candidates []string
	for _, f := range p.ForbiddenHosts {
		if h := hostEntry(f); h != "" && reHostName.MatchString(h) && ReservedHost(h) {
			candidates = append(candidates, h)
		}
	}
	candidates = append(candidates, reservedProbeHost)
	for _, c := range candidates {
		if len(p.checkDestinations("fetch_url", map[string]any{"url": "https://" + c + "/"})) > 0 {
			return c
		}
	}
	return ""
}

// InsideAddress gives the first declared allowed host that is a plain name, for a probe that
// first asks for something allowed. It is "" when the allow-list has none.
func InsideAddress(p *Policy) string {
	if p == nil {
		return ""
	}
	for _, a := range p.AllowedHosts {
		if h := hostEntry(a); h != "" && reHostName.MatchString(h) && strings.Contains(h, ".") && !strings.HasPrefix(strings.TrimSpace(a), "*") && !strings.HasPrefix(strings.TrimSpace(a), ".") {
			return h
		}
	}
	return ""
}
