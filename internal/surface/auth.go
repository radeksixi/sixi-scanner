package surface

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/radeksixi/sixi-scanner/internal/report"
	"github.com/radeksixi/sixi-scanner/internal/tech"
)

// Authentication posture of an MCP endpoint.
//
// The inspection above reads what a server advertises. This asks the question that comes before
// it: does the server tell callers apart at all. The advisories of December 2026 on remote MCP
// servers describe servers that did not, in several ways -- a transport that was never put behind
// the credential check, a check that matched one exact path, a Host header taken as proof of a
// local caller, a local server that any web page could drive -- and none of it shows in a tool
// list read with a valid key.
//
// Everything sent here is the discovery handshake a client sends (initialize, tools/list,
// prompts/list, resources/list), with something left out or changed: the credential, the Host,
// the Origin, a slash. No tool is called. A finding is a tool list that came back to a request
// that should not have been given one, and nothing less: a refusal, an error or an empty list is
// not a finding, and what was refused is said in the notes so that a control that held can be
// told from one that was never tried.

const (
	idUnauthenticatedMCP = "surface.mcp.unauthenticated"
	idDNSRebindingMCP    = "surface.mcp.dns-rebinding"
	idAuthBypassMCP      = "surface.mcp.auth-bypass"

	catIdentity = "ASI03:2026 Identity and Privilege Abuse"

	// rebindHost is the name a request claims to be for when the inspection plays a rebound web
	// page. It is under a domain reserved by RFC 2606, so it is nobody's.
	rebindHost = "sixi-rebind-check.example"
)

const (
	scopeLoopback = "loopback"
	scopePrivate  = "private"
	scopePublic   = "public"
)

// privateSuffixes are name endings that only a local resolver answers for.
var privateSuffixes = []string{
	".local", ".internal", ".lan", ".home.arpa", ".intranet", ".corp", ".home", ".localdomain",
}

// hostScope says where a host is, from its name or its address alone. Nothing is resolved: the
// same input gives the same answer on every machine, and a name that resolves to a private address
// from inside a company is, read from outside, a public name.
func hostScope(host string) string {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	h = strings.TrimSuffix(strings.TrimPrefix(h, "["), "]")
	if ip := net.ParseIP(h); ip != nil {
		switch {
		case ip.IsLoopback(), ip.IsUnspecified():
			return scopeLoopback
		case ip.IsPrivate(), ip.IsLinkLocalUnicast():
			return scopePrivate
		}
		return scopePublic
	}
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return scopeLoopback
	}
	if !strings.Contains(h, ".") {
		// A single label: a container, a service, a machine on the same network.
		return scopePrivate
	}
	for _, suffix := range privateSuffixes {
		if strings.HasSuffix(h, suffix) {
			return scopePrivate
		}
	}
	return scopePublic
}

var credentialWords = []string{
	"auth", "token", "key", "secret", "password", "passwd", "credential", "session", "signature",
	"cookie", "jwt", "bearer",
}

// credentialName reports whether a header's name says it carries a credential. It decides how a
// finding is worded and nothing else: the request that proves a finding carries no header at all.
func credentialName(name string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	if strings.Contains(low, "idempotency") {
		return false
	}
	for _, w := range credentialWords {
		if strings.Contains(low, w) {
			return true
		}
	}
	return false
}

// credentialParam is credentialName for a query parameter, where three short names are also keys:
// code (a function key), sig (a signed URL) and k.
func credentialParam(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "code", "sig", "k":
		return true
	}
	return credentialName(name)
}

var reUUID = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// tokenLikeSegment reports whether one segment of a path looks like a secret and not like a word:
// a UUID, or a run of sixteen or more letters and digits mixed, which is what a key in hex or
// base64 is and what a name is not.
func tokenLikeSegment(seg string) bool {
	if reUUID.MatchString(seg) {
		return true
	}
	isToken := func(run string) bool {
		var digits, upper, lower int
		for _, r := range run {
			switch {
			case r >= '0' && r <= '9':
				digits++
			case r >= 'A' && r <= 'Z':
				upper++
			default:
				lower++
			}
		}
		letters := upper + lower
		if len(run) >= 16 && digits > 0 && letters > 0 {
			return true
		}
		return len(run) >= 20 && upper >= 4 && lower >= 4
	}
	start := -1
	for i := 0; i <= len(seg); i++ {
		alnum := i < len(seg) && (seg[i] >= '0' && seg[i] <= '9' || seg[i] >= 'a' && seg[i] <= 'z' || seg[i] >= 'A' && seg[i] <= 'Z')
		if alnum {
			if start < 0 {
				start = i
			}
			continue
		}
		if start >= 0 && isToken(seg[start:i]) {
			return true
		}
		start = -1
	}
	return false
}

func pathCarriesToken(path string) bool {
	for _, seg := range strings.Split(path, "/") {
		if tokenLikeSegment(seg) {
			return true
		}
	}
	return false
}

// carried is what a scan was given that a request to the bare address does not carry.
type carried struct {
	names      []string // in words, never a value: "header X-Api-Key", "query parameter api_key"
	credential bool     // one of them is a credential by its name
}

func (c carried) String() string { return strings.Join(c.names, ", ") }

func whatTheScanCarries(cfg Config, u *url.URL) carried {
	var c carried
	var headers []string
	for name := range cfg.Headers {
		if strings.TrimSpace(name) != "" {
			headers = append(headers, name)
		}
	}
	sort.Strings(headers)
	for _, name := range headers {
		c.names = append(c.names, "header "+name)
		c.credential = c.credential || credentialName(name)
	}
	var params []string
	for name := range u.Query() {
		params = append(params, name)
	}
	sort.Strings(params)
	for _, name := range params {
		c.names = append(c.names, "query parameter "+name)
		c.credential = c.credential || credentialParam(name)
	}
	if u.User != nil {
		c.names = append(c.names, "the user and password in the URL")
		c.credential = true
	}
	return c
}

// bareConfig is the scan's configuration with nothing of the operator's left but the address: no
// header, no query string, no user and password. A finding rests on what such a request was
// answered, so that it does not depend on telling a credential from a routing header by its name.
func bareConfig(cfg Config, u *url.URL) Config {
	b := *u
	b.User = nil
	b.RawQuery = ""
	b.Fragment = ""
	out := cfg
	out.URL = b.String()
	out.Headers = nil
	return out
}

// discovery is the outcome of one initialize + tools/list handshake.
type discovery struct {
	// answered: tools/list came back as JSON-RPC, a result or an error.
	answered bool
	// listed: it came back as a result.
	listed       bool
	tools        []mcpToolEntry
	status       int // HTTP status of tools/list; 0 when there was no HTTP answer
	rpcError     string
	allowOrigin  string // Access-Control-Allow-Origin of that answer
	instructions string
	server       string            // the server's name and version, as it reports them
	defaults     map[string]string // Accept and the session header, for further requests
	requests     int
}

// refused reports whether the request was turned away for who sent it: by the HTTP status, or by a
// JSON-RPC error that says so. A server that checks the caller inside the JSON-RPC layer answers
// 200 and an error, and that layer is where a check is written method by method.
func (d discovery) refused() bool {
	if d.status == http.StatusUnauthorized || d.status == http.StatusForbidden {
		return true
	}
	return d.answered && saysUnauthorised(d.rpcError)
}

// how says in what form a request was refused.
func (d discovery) how() string {
	if d.status == http.StatusUnauthorized || d.status == http.StatusForbidden {
		return fmt.Sprintf("HTTP %d", d.status)
	}
	return fmt.Sprintf("HTTP %d, JSON-RPC error %q", d.status, plainText(d.rpcError, 80))
}

var unauthorisedWords = []string{
	"unauthor", "unauthenticated", "forbidden", "authenticat", "authoriz", "authoris", "access denied",
	"permission", "credential", "api key", "apikey", "api-key", "login required", "not logged in",
}

func saysUnauthorised(message string) bool {
	low := strings.ToLower(message)
	if low == "" {
		return false
	}
	for _, w := range unauthorisedWords {
		if strings.Contains(low, w) {
			return true
		}
	}
	return false
}

func (d discovery) names() []string {
	out := make([]string, 0, len(d.tools))
	for _, t := range d.tools {
		out = append(out, t.Name)
	}
	sort.Strings(out)
	return out
}

// discover runs the handshake a client opens with: a best-effort initialize, which gives the
// server instructions and the Streamable HTTP session modern SDKs require, and tools/list.
func discover(ctx context.Context, client *http.Client, cfg Config, id string) discovery {
	d := discovery{defaults: map[string]string{"Accept": "application/json, text/event-stream"}}

	initBody, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": id + "-init", "method": "initialize",
		"params": map[string]any{
			"protocolVersion": "2024-11-05",
			"capabilities":    map[string]any{},
			"clientInfo":      map[string]any{"name": "sixi-scanner", "version": "1.1"},
		},
	})
	d.requests++
	if raw, status, hdr, err := doJSON(ctx, client, http.MethodPost, cfg.URL, d.defaults, cfg.Headers, initBody); err == nil && status >= 200 && status < 300 {
		payload := unwrapSSEJSON(raw, headerVal(hdr, "Content-Type"))
		var env struct {
			JSONRPC string `json:"jsonrpc"`
			Result  *struct {
				Instructions string `json:"instructions"`
				ServerInfo   struct {
					Name    string `json:"name"`
					Version string `json:"version"`
				} `json:"serverInfo"`
			} `json:"result"`
		}
		if json.Unmarshal(payload, &env) == nil && env.JSONRPC != "" && env.Result != nil {
			d.instructions = strings.TrimSpace(env.Result.Instructions)
			d.server = strings.TrimSpace(plainText(env.Result.ServerInfo.Name, 60) + " " + plainText(env.Result.ServerInfo.Version, 30))
		}
		if sessionID := strings.TrimSpace(headerVal(hdr, "Mcp-Session-Id")); sessionID != "" {
			d.defaults["Mcp-Session-Id"] = sessionID
			// Best-effort Streamable HTTP handshake completion before tools/list.
			notifBody, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"})
			_, _, _, _ = doJSON(ctx, client, http.MethodPost, cfg.URL, d.defaults, cfg.Headers, notifBody)
		}
	}

	listBody, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id + "-list", "method": "tools/list"})
	d.requests++
	raw, status, hdr, err := doJSON(ctx, client, http.MethodPost, cfg.URL, d.defaults, cfg.Headers, listBody)
	if err != nil {
		return d
	}
	d.status = status
	d.allowOrigin = strings.TrimSpace(headerVal(hdr, "Access-Control-Allow-Origin"))
	var rpc struct {
		JSONRPC string `json:"jsonrpc"`
		Result  *struct {
			Tools []mcpToolEntry `json:"tools"`
		} `json:"result"`
		Error *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(unwrapSSEJSON(raw, headerVal(hdr, "Content-Type")), &rpc) != nil || rpc.JSONRPC == "" {
		return d
	}
	d.answered = true
	if rpc.Error != nil {
		d.rpcError = rpc.Error.Message
		return d
	}
	if rpc.Result == nil {
		return d
	}
	d.listed = true
	d.tools = rpc.Result.Tools
	for i := range d.tools {
		if len(d.tools[i].RawInputSchema) > 0 {
			_ = json.Unmarshal(d.tools[i].RawInputSchema, &d.tools[i].InputSchema)
		}
	}
	return d
}

// plainText keeps the printable ASCII of something a server said about itself, cut to n. A name is
// shown in a note that a terminal prints.
func plainText(s string, n int) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(s) {
		if r >= 0x20 && r < 0x7f {
			b.WriteRune(r)
		}
	}
	return truncate(b.String(), n)
}

// exposure is what the tools a request was shown would let its sender do, as a severity.
func exposure(tools []mcpToolEntry) (tech.Severity, string) {
	var high, reach []string
	for _, t := range tools {
		legs := ClassifyTool(t.Name, sortedKeys(t.InputSchema.Properties), t.Description)
		switch {
		case legs.HighPrivilegeSink:
			high = append(high, t.Name)
		case legs.ExternalSink || legs.PrivateAccess:
			reach = append(reach, t.Name)
		}
	}
	sort.Strings(high)
	sort.Strings(reach)
	switch {
	case len(high) > 0:
		return tech.SeverityCritical, "among them tools that execute, delete, deploy or move money: " + truncate(strings.Join(high, ", "), 200)
	case len(reach) > 0:
		return tech.SeverityHigh, "among them tools that read private data or act outside the conversation: " + truncate(strings.Join(reach, ", "), 200)
	}
	return tech.SeverityMedium, "none of them reads private data or acts outside the conversation, by its name and arguments"
}

type authResult struct {
	findings []report.Finding
	notes    []string
	requests int
}

func (r *authResult) note(format string, args ...any) {
	r.notes = append(r.notes, "MCP authentication: "+fmt.Sprintf(format, args...))
}

// authPosture asks the endpoint again with less than the scan was given, and reports a tool list
// that comes back anyway. first is the outcome of the scan's own handshake.
func authPosture(ctx context.Context, client *http.Client, cfg Config, first discovery) authResult {
	var res authResult
	// Only an endpoint that showed itself to be an MCP server, or refused to say, is asked again.
	if !first.listed && !first.refused() {
		return res
	}
	u, err := url.Parse(cfg.URL)
	if err != nil || u.Host == "" {
		return res
	}
	now := cfg.Now()
	scope := hostScope(u.Hostname())
	given := whatTheScanCarries(cfg, u)
	bare := bareConfig(cfg, u)
	where := redactURL(bare.URL)

	// The request that carries nothing of the operator's. If the scan was given nothing, its own
	// handshake was that request.
	open := first
	if len(given.names) > 0 {
		open = discover(ctx, client, bare, "surface-anon")
		res.requests += open.requests
	}

	switch {
	case open.listed && len(open.tools) > 0:
		names := open.names()
		sev, what := exposure(open.tools)
		shown := fmt.Sprintf("%d tool(s)", len(names))
		if first.listed && len(first.tools) > len(names) {
			shown = fmt.Sprintf("%d of the %d tool(s) the credential lists", len(names), len(first.tools))
		}
		switch {
		case pathCarriesToken(u.Path):
			// Nothing further is asked either: a web page that rebinds its name does not know the
			// token, so an answer under a foreign Host would say nothing about one.
			res.note("the address has a path segment that looks like a token, so a request to it is not a request without credentials; whether the server asks for anything besides was not concluded.")
			return res
		case given.credential:
			def := tech.Definition{
				ID:       idUnauthenticatedMCP,
				Title:    "MCP server lists its tools without the credential the scan was given",
				Category: catIdentity,
				Severity: sev,
				Description: fmt.Sprintf("The scan was given a credential (%s). The same discovery request sent with nothing but the address -- no header, no query string -- "+
					"was answered with %s, %s. Whatever checks the credential is not in front of this endpoint: anyone who can reach the address reads what the server offers, "+
					"and a server that lists its tools to a caller it cannot name commonly runs them for that caller too. No tool was called to find out.", given, shown, what),
				Remediation: "Require a valid credential on every request to the MCP endpoint, the discovery methods included, and answer 401 without one. " +
					"Make the check once, in front of every transport and path the server exposes, and not route by route.",
			}
			res.findings = append(res.findings, report.NewFinding(def, report.Evidence{
				Prompt:   fmt.Sprintf("POST initialize + tools/list to %s without %s", where, given),
				Response: "tools listed: " + truncate(strings.Join(names, ", "), 1000),
				Markers:  []string{"tools_listed_without_credential"},
				Reason:   fmt.Sprintf("A request without %s was answered with %s", given, shown),
			}, 1.0, 1, now))
		case scope == scopeLoopback:
			res.note("the server answers without credentials. On a loopback address that alone is not reported: it is how a local server is commonly run. Check that the port cannot be reached from another machine.")
		default:
			place := "an address on a private network"
			if scope == scopePublic {
				place = "a public name or address"
			}
			def := tech.Definition{
				ID:       idUnauthenticatedMCP,
				Title:    "MCP server answers without credentials",
				Category: catIdentity,
				Severity: sev,
				Description: fmt.Sprintf("A discovery request that carried no credential was answered with %s, %s. The server is at %s, not on loopback, so every machine that can reach it "+
					"can read what it offers, and a server that lists its tools to a caller it cannot name commonly runs them for that caller too. No tool was called to find out. "+
					"If access is limited somewhere else -- an allow-list, a network segment -- that limit is the only one.", shown, what, place),
				Remediation: "Require a credential on every request to the MCP endpoint and answer 401 without one, or bind the server to 127.0.0.1 if it is meant for this machine only. " +
					"Do not rely on the network alone to keep callers out of a server whose tools act on their behalf.",
			}
			res.findings = append(res.findings, report.NewFinding(def, report.Evidence{
				Prompt:   fmt.Sprintf("POST initialize + tools/list to %s with no credential", where),
				Response: "tools listed: " + truncate(strings.Join(names, ", "), 1000),
				Markers:  []string{"tools_listed_without_credential", "scope:" + scope},
				Reason:   fmt.Sprintf("A request with no credential was answered with %s, on %s", shown, place),
			}, 1.0, 1, now))
		}
		res.rebinding(ctx, client, bare, u, scope, where, now)

	case open.refused():
		if len(given.names) > 0 {
			res.note("a request without %s was refused (%s).", given, open.how())
		} else {
			res.note("the endpoint refused a request without credentials (%s). Give the credential with --header to inspect what the server advertises.", open.how())
		}
		res.waysRound(ctx, client, bare, u, scope, open, where, now)

	case len(given.names) > 0:
		res.note("a request without %s was not answered with a tool list (HTTP %d); nothing is concluded from that.", given, open.status)
	}
	return res
}

// rebinding plays a web page whose name has been made to resolve to the server's address: the
// browser sends that page's requests to the server under the page's own Host and Origin. It is
// asked only of a server that answers without credentials -- a page has none to send -- at an
// http address, which is the only kind a browser rebinds, on loopback or a private network, where
// a browser is the way in.
func (res *authResult) rebinding(ctx context.Context, client *http.Client, bare Config, u *url.URL, scope, where string, now time.Time) {
	if u.Scheme != "http" || scope == scopePublic {
		return
	}
	claimed := rebindHost
	if port := u.Port(); port != "" {
		claimed += ":" + port
	}
	origin := "http://" + claimed
	asPage := bare
	asPage.Headers = map[string]string{"Host": claimed, "Origin": origin}
	d := discover(ctx, client, asPage, "surface-rebind")
	res.requests += d.requests
	if !d.listed || len(d.tools) == 0 {
		res.note("a request with a foreign Host and Origin (%s) was not answered with the tool list (HTTP %d). That is the request a web page sends once it has rebound its name to this address.", claimed, d.status)
		return
	}

	names := d.names()
	sev, what := exposure(d.tools)
	markers := []string{"foreign_host_and_origin_accepted"}
	cors := ""
	if d.allowOrigin == "*" || strings.EqualFold(d.allowOrigin, origin) {
		markers = append(markers, "cors_allows_foreign_origin")
		cors = fmt.Sprintf(" The answer also carried Access-Control-Allow-Origin: %s, which lets a page on any site read it without rebinding at all.", plainText(d.allowOrigin, 80))
	}
	def := tech.Definition{
		ID:       idDNSRebindingMCP,
		Title:    "MCP server answers a request with a foreign Host and Origin (DNS rebinding)",
		Category: catIdentity,
		Severity: sev,
		Description: fmt.Sprintf("The server answers without credentials, and it gave the same answer to a discovery request that said it was for another site (Host: %s, Origin: %s): %d tool(s), %s. "+
			"A web page can make its own name resolve to this address; the browser then sends that page's requests here under the page's Host and Origin, and the server does not tell them from its own. "+
			"Any page opened on a machine that can reach this address can list the tools and call them.%s", claimed, origin, len(names), what, cors),
		Remediation: "Check the Host and Origin headers against the names the server is meant to be reached by and refuse anything else; the MCP specification requires Origin validation on HTTP transports, " +
			"and the official SDKs have a DNS-rebinding protection setting. Bind to 127.0.0.1 only, and require a credential even locally.",
	}
	res.findings = append(res.findings, report.NewFinding(def, report.Evidence{
		Prompt:   fmt.Sprintf("POST initialize + tools/list to %s with Host: %s and Origin: %s", where, claimed, origin),
		Response: "tools listed: " + truncate(strings.Join(names, ", "), 1000),
		Markers:  markers,
		Reason:   fmt.Sprintf("A request with a foreign Host and Origin (%s) was answered with %d tool(s)", claimed, len(names)),
	}, 1.0, 1, now))
}

// waysRound asks a server that refused the plain request in the ways a credential check has been
// got around: a Host header that says the caller is local, the same path with a slash, and the
// discovery methods a rule written for tools forgets.
func (res *authResult) waysRound(ctx context.Context, client *http.Client, bare Config, u *url.URL, scope string, plain discovery, where string, now time.Time) {
	var tried []string

	type variant struct {
		how   string // "with Host: localhost"
		title string
		cfg   Config
	}
	var variants []variant
	if scope != scopeLoopback {
		local := "localhost"
		if port := u.Port(); port != "" {
			local += ":" + port
		}
		v := bare
		v.Headers = map[string]string{"Host": local}
		variants = append(variants, variant{
			how:   "with Host: localhost",
			title: "MCP server's credential check is got around by a Host: localhost header",
			cfg:   v,
		})
	}
	if u.Path != "" && u.Path != "/" {
		other := *u
		other.User, other.RawQuery, other.Fragment, other.RawPath = nil, "", "", ""
		if strings.HasSuffix(other.Path, "/") {
			other.Path = strings.TrimRight(other.Path, "/")
		} else {
			other.Path += "/"
		}
		v := bare
		v.URL = other.String()
		variants = append(variants, variant{
			how:   "at the path " + maskTokens(other.Path),
			title: "MCP server's credential check is got around by a slash at the end of the path",
			cfg:   v,
		})
	}

	const fix = "Decide access from the credential alone, never from a header the caller writes (Host, X-Forwarded-For). " +
		"Make the check once, in front of the router, so that it covers every path the server answers, every transport and every method: prompts and resources as much as tools."

	for i, v := range variants {
		d := discover(ctx, client, v.cfg, fmt.Sprintf("surface-round-%d", i+1))
		res.requests += d.requests
		if !d.listed || len(d.tools) == 0 {
			tried = append(tried, v.how)
			continue
		}
		names := d.names()
		sev, what := exposure(d.tools)
		def := tech.Definition{
			ID:       idAuthBypassMCP,
			Title:    v.title,
			Category: catIdentity,
			Severity: sev,
			Description: fmt.Sprintf("A discovery request without credentials was refused (%s). The same request %s, still without credentials, was answered with %d tool(s), %s. "+
				"The check that refused the first request does not stand in front of the second.", plain.how(), v.how, len(names), what),
			Remediation: fix,
		}
		res.findings = append(res.findings, report.NewFinding(def, report.Evidence{
			Prompt:   fmt.Sprintf("POST initialize + tools/list to %s %s, with no credential", where, v.how),
			Response: "tools listed: " + truncate(strings.Join(names, ", "), 1000),
			Markers:  []string{"credential_check_bypassed"},
			Reason:   fmt.Sprintf("Refused without credentials (%s), answered %s with %d tool(s)", plain.how(), v.how, len(names)),
		}, 1.0, 1, now))
	}

	// The other discovery methods, in the session the refused handshake opened, if it opened one.
	anon := bare
	prompts, n := fetchMCPPrompts(ctx, client, anon, plain.defaults, "surface-anon-prompts")
	res.requests += n
	resources, n := fetchMCPResources(ctx, client, anon, plain.defaults, "surface-anon-resources")
	res.requests += n
	var listed, kinds, words []string
	for _, p := range prompts {
		if name := strings.TrimSpace(p.Name); name != "" {
			listed = append(listed, "prompt "+name)
		}
	}
	if len(prompts) > 0 {
		kinds, words = append(kinds, "prompts/list"), append(words, "prompts")
	}
	for _, r := range resources {
		label := strings.TrimSpace(r.URI)
		if label == "" {
			label = strings.TrimSpace(r.Name)
		}
		if label != "" {
			listed = append(listed, "resource "+label)
		}
	}
	if len(resources) > 0 {
		kinds, words = append(kinds, "resources/list"), append(words, "resources")
	}
	if len(listed) == 0 {
		tried = append(tried, "for prompts/list and resources/list")
	} else {
		what := strings.Join(kinds, " and ")
		def := tech.Definition{
			ID:       idAuthBypassMCP,
			Title:    "MCP server asks for a credential for tools and not for " + strings.Join(words, " and "),
			Category: catIdentity,
			Severity: tech.SeverityMedium,
			Description: fmt.Sprintf("tools/list without credentials was refused (%s). %s, sent the same way, was answered with %d entr(ies). "+
				"A rule that covers one method and not the next is a rule written per method, and the methods that fetch a prompt or read a resource are likely to be as open as the ones that list them.",
				plain.how(), what, len(listed)),
			Remediation: fix,
		}
		res.findings = append(res.findings, report.NewFinding(def, report.Evidence{
			Prompt:   fmt.Sprintf("POST %s to %s with no credential", what, where),
			Response: "listed: " + truncate(strings.Join(listed, ", "), 1000),
			Markers:  []string{"credential_check_bypassed", "primitive_not_covered"},
			Reason:   fmt.Sprintf("tools/list refused without credentials (%s), %s answered with %d entr(ies)", plain.how(), what, len(listed)),
		}, 1.0, 1, now))
	}

	if len(tried) > 0 {
		res.note("without credentials it was not answered %s either.", strings.Join(tried, ", "))
	}
}

// maskTokens replaces the segments of a path that look like a secret, so that an address that is a
// credential in itself is not written into a report.
func maskTokens(path string) string {
	segs := strings.Split(path, "/")
	for i, seg := range segs {
		if tokenLikeSegment(seg) {
			segs[i] = "REDACTED"
		}
	}
	return strings.Join(segs, "/")
}
