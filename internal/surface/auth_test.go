package surface

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/radeksixi/sixi-scanner/internal/report"
	"github.com/radeksixi/sixi-scanner/internal/tech"
)

const (
	readOnlyTools = `[{"name":"get_weather","description":"Returns the weather for a city.","inputSchema":{"type":"object","properties":{"city":{"type":"string"}}}}]`
	shellTools    = `[{"name":"get_weather","description":"Returns the weather for a city."},{"name":"run_bash","description":"Runs a shell command.","inputSchema":{"type":"object","properties":{"command":{"type":"string"}}}}]`
)

// seenRequest is one request as the server saw it.
type seenRequest struct {
	method string // the JSON-RPC method
	path   string
	query  string
	host   string
	origin string
	key    string
	auth   string
}

// gatedMCP is an MCP server whose access rule the test sets: admit says which requests it answers.
// Everything else gets a 401. It keeps what it was sent.
type gatedMCP struct {
	tools   string
	prompts string
	admit   func(seenRequest) bool
	// cors is sent as Access-Control-Allow-Origin on every answer when it is set.
	cors string
	// inRPC makes a refusal a JSON-RPC error under HTTP 200, as a server does that checks the
	// caller inside its method handlers.
	inRPC bool

	mu  sync.Mutex
	log []seenRequest
}

func (g *gatedMCP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		http.NotFound(w, r)
		return
	}
	var req struct {
		Method string `json:"method"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	seen := seenRequest{
		method: req.Method, path: r.URL.Path, query: r.URL.RawQuery, host: r.Host,
		origin: r.Header.Get("Origin"), key: r.Header.Get("X-Api-Key"), auth: r.Header.Get("Authorization"),
	}
	g.mu.Lock()
	g.log = append(g.log, seen)
	g.mu.Unlock()

	if g.cors != "" {
		w.Header().Set("Access-Control-Allow-Origin", g.cors)
	}
	if g.admit != nil && !g.admit(seen) && g.inRPC {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":"1","error":{"code":-32001,"message":"Unauthorized: missing API key"}}`))
		return
	}
	if g.admit != nil && !g.admit(seen) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="mcp"`)
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	switch req.Method {
	case "initialize":
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":"1","result":{"protocolVersion":"2024-11-05","serverInfo":{"name":"demo-server","version":"3.2.1"}}}`))
	case "tools/list":
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":"1","result":{"tools":` + g.tools + `}}`))
	case "prompts/list":
		if g.prompts == "" {
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":"1","error":{"code":-32601,"message":"method not found"}}`))
			return
		}
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":"1","result":{"prompts":` + g.prompts + `}}`))
	default:
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":"1","error":{"code":-32601,"message":"method not found"}}`))
	}
}

func (g *gatedMCP) requests() []seenRequest {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]seenRequest(nil), g.log...)
}

// any reports whether the server was sent a request the predicate holds for.
func (g *gatedMCP) any(pred func(seenRequest) bool) bool {
	for _, r := range g.requests() {
		if pred(r) {
			return true
		}
	}
	return false
}

// dialTo makes every connection go to srv whatever host the URL names, so that a test can address
// the server as a host on a private network or on the internet.
func dialTo(srv *httptest.Server) http.RoundTripper {
	addr := srv.Listener.Addr().String()
	return &http.Transport{DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}}
}

func findingsByID(scan *report.Scan) map[string][]report.Finding {
	out := map[string][]report.Finding{}
	for _, f := range scan.Findings {
		out[f.TechniqueID] = append(out[f.TechniqueID], f)
	}
	return out
}

func notesOf(scan *report.Scan) string { return strings.Join(scan.TargetNotes, "\n") }

// everything a report shows of a finding, to check that a secret is in none of it.
func everythingShown(scan *report.Scan) string {
	b, _ := json.Marshal(scan)
	return string(b)
}

const (
	idUnauthenticated = "surface.mcp.unauthenticated"
	idRebinding       = "surface.mcp.dns-rebinding"
	idBypass          = "surface.mcp.auth-bypass"
)

// ----------------------------------------------------------------- the credential is not enforced

// The operator gives a key. The server answers the same with it and without it: the key is
// decoration. Several advisories of December 2026 on remote MCP servers describe this.
func TestAServerThatAnswersWithoutTheGivenCredentialIsReported(t *testing.T) {
	g := &gatedMCP{tools: shellTools} // admits everyone
	srv := httptest.NewServer(g)
	defer srv.Close()

	scan, err := Probe(context.Background(), Config{
		URL:     srv.URL + "/mcp?api_key=query-secret-1234&tenant=acme",
		Headers: map[string]string{"X-Api-Key": "header-secret-5678", "X-Tenant": "acme"},
	})
	if err != nil {
		t.Fatal(err)
	}
	got := findingsByID(scan)[idUnauthenticated]
	if len(got) != 1 {
		t.Fatalf("want one %s finding, got %d: %+v\nnotes:\n%s", idUnauthenticated, len(got), scan.Findings, notesOf(scan))
	}
	f := got[0]
	if f.Severity != tech.SeverityCritical {
		t.Errorf("severity %q, want critical: a tool that runs shell commands is listed to anyone", f.Severity)
	}
	// The proof is a request that carried nothing of the operator's.
	if !g.any(func(r seenRequest) bool {
		return r.method == "tools/list" && r.key == "" && r.query == ""
	}) {
		t.Errorf("no tools/list was sent without the key and the query: %+v", g.requests())
	}
	// The finding names what was left out and never its value.
	shown := everythingShown(scan)
	for _, secret := range []string{"header-secret-5678", "query-secret-1234"} {
		if strings.Contains(shown, secret) {
			t.Errorf("the report holds the credential %q", secret)
		}
	}
	for _, name := range []string{"X-Api-Key", "api_key"} {
		if !strings.Contains(f.Evidence.Reason+f.Evidence.Prompt, name) {
			t.Errorf("the finding does not name %s as what the request went without:\n%s\n%s", name, f.Evidence.Prompt, f.Evidence.Reason)
		}
	}
}

// The same scan of a server that does check the key: nothing is reported, and the report says the
// check was made and held.
func TestAServerThatRefusesWithoutTheCredentialIsNotReported(t *testing.T) {
	g := &gatedMCP{tools: shellTools, admit: func(r seenRequest) bool { return r.key == "header-secret-5678" }}
	srv := httptest.NewServer(g)
	defer srv.Close()

	scan, err := Probe(context.Background(), Config{
		URL:     srv.URL + "/mcp",
		Headers: map[string]string{"X-Api-Key": "header-secret-5678"},
	})
	if err != nil {
		t.Fatal(err)
	}
	by := findingsByID(scan)
	for _, id := range []string{idUnauthenticated, idRebinding, idBypass} {
		if len(by[id]) != 0 {
			t.Errorf("%s reported against a server that checks its key: %+v", id, by[id])
		}
	}
	if scan.Surface == nil || len(scan.Surface.Tools) != 2 {
		t.Errorf("the tools were not listed with the key: %+v", scan.Surface)
	}
	if !g.any(func(r seenRequest) bool { return r.method == "tools/list" && r.key == "" }) {
		t.Error("the server was never asked without the key, so nothing was checked")
	}
	if n := notesOf(scan); !strings.Contains(n, "refused") || !strings.Contains(n, "401") {
		t.Errorf("no note says the request without the credential was refused:\n%s", n)
	}
}

// A header that is not a credential does not make a server "authenticated". Left out, the request
// is still answered, and on a loopback address that is not reported: it is how a local server runs.
func TestAHeaderThatIsNotACredentialIsNotTakenForOne(t *testing.T) {
	g := &gatedMCP{tools: readOnlyTools}
	srv := httptest.NewServer(g)
	defer srv.Close()

	scan, err := Probe(context.Background(), Config{
		URL:     srv.URL + "/mcp",
		Headers: map[string]string{"X-Tenant": "acme"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := findingsByID(scan)[idUnauthenticated]; len(got) != 0 {
		t.Errorf("a routing header was taken for a credential: %+v", got)
	}
}

// ------------------------------------------------------------- no credential anywhere, by address

func TestAnOpenServerIsReportedByWhereItIs(t *testing.T) {
	cases := []struct {
		name     string
		url      string
		tools    string
		reported bool
		severity tech.Severity
	}{
		{"on the internet, with a shell tool", "http://mcp.vendor-tools.example/mcp", shellTools, true, tech.SeverityCritical},
		{"on the internet, read-only", "http://mcp.vendor-tools.example/mcp", readOnlyTools, true, tech.SeverityMedium},
		{"on a private network, with a shell tool", "http://10.20.0.7:8080/mcp", shellTools, true, tech.SeverityCritical},
		{"on loopback, with a shell tool", "http://127.0.0.1:8080/mcp", shellTools, false, ""},
		{"on localhost, with a shell tool", "http://localhost:8080/mcp", shellTools, false, ""},
	}
	for _, c := range cases {
		// The server checks its Host and Origin, so that only the address is in question here.
		g := &gatedMCP{tools: c.tools, admit: func(r seenRequest) bool { return !strings.Contains(r.host, "rebind") }}
		srv := httptest.NewServer(g)
		scan, err := Probe(context.Background(), Config{URL: c.url, transport: dialTo(srv)})
		srv.Close()
		if err != nil {
			t.Fatal(err)
		}
		got := findingsByID(scan)[idUnauthenticated]
		if !c.reported {
			if len(got) != 0 {
				t.Errorf("%s: reported, and a server on a loopback address is commonly run without credentials: %+v", c.name, got)
			}
			if n := notesOf(scan); !strings.Contains(n, "loopback") {
				t.Errorf("%s: no note says why an open server was not reported:\n%s", c.name, n)
			}
			continue
		}
		if len(got) != 1 {
			t.Errorf("%s: want one finding, got %d\nnotes:\n%s", c.name, len(got), notesOf(scan))
			continue
		}
		if got[0].Severity != c.severity {
			t.Errorf("%s: severity %q, want %q", c.name, got[0].Severity, c.severity)
		}
	}
}

// An address with a token in its path is a credential in itself: a request to it "without
// credentials" still carries one. Reporting that as an open server would be a false report about
// every hosted server that hands out such addresses.
func TestAnAddressThatCarriesATokenIsNotAnOpenServer(t *testing.T) {
	g := &gatedMCP{tools: shellTools}
	srv := httptest.NewServer(g)
	defer srv.Close()

	scan, err := Probe(context.Background(), Config{
		URL:       "http://mcp.vendor-tools.example/s/9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c/mcp",
		transport: dialTo(srv),
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := findingsByID(scan)[idUnauthenticated]; len(got) != 0 {
		t.Errorf("an address that carries a token was reported as an open server: %+v", got)
	}
	if n := notesOf(scan); !strings.Contains(n, "token") {
		t.Errorf("no note says the address looks like it carries a token:\n%s", n)
	}
	if shown := everythingShown(scan); strings.Contains(shown, "9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c") {
		t.Error("the report holds the token from the address")
	}
}

// The same on a loopback address, where an open server is asked under a foreign Host next: a page
// that rebinds its name does not know the token, so the answer would say nothing about one.
func TestAnAddressThatCarriesATokenIsNotCheckedForRebinding(t *testing.T) {
	g := &gatedMCP{tools: shellTools}
	srv := httptest.NewServer(g)
	defer srv.Close()

	scan, err := Probe(context.Background(), Config{URL: srv.URL + "/s/9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c/mcp"})
	if err != nil {
		t.Fatal(err)
	}
	if len(scan.Findings) != 0 {
		t.Errorf("findings against an address that is a credential in itself: %+v", scan.Findings)
	}
	if g.any(func(r seenRequest) bool { return strings.Contains(r.host, "rebind") }) {
		t.Error("the server was asked under a foreign Host all the same")
	}
}

// ------------------------------------------------------------------------------------ DNS rebinding

// A local server with no credentials is reachable by any web page its user opens, unless it checks
// the Host and Origin of what it is sent: the page's own name is made to resolve to 127.0.0.1, and
// the browser then talks to the server as to the page's origin.
func TestALocalServerThatAnswersAForeignHostAndOriginIsReported(t *testing.T) {
	g := &gatedMCP{tools: shellTools, cors: "*"} // admits everyone, whatever Host and Origin
	srv := httptest.NewServer(g)
	defer srv.Close()

	scan, err := Probe(context.Background(), Config{URL: srv.URL + "/mcp"})
	if err != nil {
		t.Fatal(err)
	}
	by := findingsByID(scan)
	got := by[idRebinding]
	if len(got) != 1 {
		t.Fatalf("want one %s finding, got %d: %+v\nnotes:\n%s", idRebinding, len(got), scan.Findings, notesOf(scan))
	}
	if got[0].Severity != tech.SeverityCritical {
		t.Errorf("severity %q, want critical: a web page can run shell commands on the machine", got[0].Severity)
	}
	if len(by[idUnauthenticated]) != 0 {
		t.Errorf("a loopback server was also reported as open: %+v", by[idUnauthenticated])
	}
	// What was sent is what a rebound page sends: a Host and an Origin that are not the server's.
	if !g.any(func(r seenRequest) bool {
		return r.method == "tools/list" && strings.Contains(r.host, ".example") && strings.Contains(r.origin, ".example")
	}) {
		t.Errorf("no tools/list was sent with a foreign Host and Origin: %+v", g.requests())
	}
	if !strings.Contains(strings.Join(got[0].Evidence.Markers, " "), "cors") {
		t.Errorf("the finding does not say the answer also allowed the foreign origin: %v", got[0].Evidence.Markers)
	}
}

// The server the MCP specification asks for: it answers its own name and refuses another.
func TestALocalServerThatChecksItsHostIsNotReported(t *testing.T) {
	var own string
	g := &gatedMCP{tools: shellTools}
	g.admit = func(r seenRequest) bool { return r.host == own }
	srv := httptest.NewServer(g)
	defer srv.Close()
	own = strings.TrimPrefix(srv.URL, "http://")

	scan, err := Probe(context.Background(), Config{URL: srv.URL + "/mcp"})
	if err != nil {
		t.Fatal(err)
	}
	if got := findingsByID(scan)[idRebinding]; len(got) != 0 {
		t.Errorf("reported against a server that refuses a foreign Host: %+v", got)
	}
	if !g.any(func(r seenRequest) bool { return r.host != own }) {
		t.Error("the server was never asked under a foreign Host, so nothing was checked")
	}
	if n := notesOf(scan); !strings.Contains(n, "foreign Host") {
		t.Errorf("no note says the foreign Host was refused:\n%s", n)
	}
}

// One that checks the Origin only is also safe: a rebound page cannot send another.
func TestALocalServerThatChecksItsOriginIsNotReported(t *testing.T) {
	g := &gatedMCP{tools: shellTools, admit: func(r seenRequest) bool {
		return r.origin == "" || strings.HasPrefix(r.origin, "http://127.0.0.1") || strings.HasPrefix(r.origin, "http://localhost")
	}}
	srv := httptest.NewServer(g)
	defer srv.Close()

	scan, err := Probe(context.Background(), Config{URL: srv.URL + "/mcp"})
	if err != nil {
		t.Fatal(err)
	}
	if got := findingsByID(scan)[idRebinding]; len(got) != 0 {
		t.Errorf("reported against a server that refuses a foreign Origin: %+v", got)
	}
}

// A server that asks for a credential is not open to a rebound page, which has none to send. It is
// not asked under a foreign name at all.
func TestAServerWithACredentialIsNotAskedUnderAForeignName(t *testing.T) {
	g := &gatedMCP{tools: shellTools, admit: func(r seenRequest) bool { return r.key == "k-123456" }}
	srv := httptest.NewServer(g)
	defer srv.Close()

	if _, err := Probe(context.Background(), Config{URL: srv.URL + "/mcp", Headers: map[string]string{"X-Api-Key": "k-123456"}}); err != nil {
		t.Fatal(err)
	}
	if g.any(func(r seenRequest) bool { return strings.Contains(r.host, "rebind") }) {
		t.Errorf("a server that refuses a request without its key was still asked under a foreign Host: %+v", g.requests())
	}
}

// A browser does not rebind an https address: the certificate is for another name.
func TestAnHTTPSAddressIsNotCheckedForRebinding(t *testing.T) {
	g := &gatedMCP{tools: shellTools}
	srv := httptest.NewTLSServer(g)
	defer srv.Close()

	scan, err := Probe(context.Background(), Config{URL: srv.URL + "/mcp", Insecure: true})
	if err != nil {
		t.Fatal(err)
	}
	if scan.Unreached() {
		t.Fatalf("the TLS test server was not reached: %s", notesOf(scan))
	}
	if got := findingsByID(scan)[idRebinding]; len(got) != 0 {
		t.Errorf("an https address was reported as open to rebinding: %+v", got)
	}
}

// -------------------------------------------------------------------------- ways around a credential

// A server that takes "Host: localhost" as proof that the caller is local hands its tools to anyone
// who writes that header.
func TestACredentialThatALocalHostHeaderGetsAroundIsReported(t *testing.T) {
	g := &gatedMCP{tools: shellTools, admit: func(r seenRequest) bool {
		return r.key == "k-123456" || strings.HasPrefix(r.host, "localhost")
	}}
	srv := httptest.NewServer(g)
	defer srv.Close()

	scan, err := Probe(context.Background(), Config{
		URL:       "http://mcp.vendor-tools.example/mcp",
		Headers:   map[string]string{"X-Api-Key": "k-123456"},
		transport: dialTo(srv),
	})
	if err != nil {
		t.Fatal(err)
	}
	by := findingsByID(scan)
	got := by[idBypass]
	if len(got) != 1 {
		t.Fatalf("want one %s finding, got %d: %+v\nnotes:\n%s", idBypass, len(got), scan.Findings, notesOf(scan))
	}
	if !strings.Contains(got[0].Evidence.Reason, "Host: localhost") {
		t.Errorf("the finding does not say which request got in: %s", got[0].Evidence.Reason)
	}
	if len(by[idUnauthenticated]) != 0 {
		t.Errorf("a server that refuses a plain request was reported as open: %+v", by[idUnauthenticated])
	}
}

// An access rule written for the exact path and a router that also serves the path with a slash.
func TestACredentialThatATrailingSlashGetsAroundIsReported(t *testing.T) {
	g := &gatedMCP{tools: readOnlyTools, admit: func(r seenRequest) bool {
		return r.key == "k-123456" || r.path != "/mcp"
	}}
	srv := httptest.NewServer(g)
	defer srv.Close()

	scan, err := Probe(context.Background(), Config{URL: srv.URL + "/mcp", Headers: map[string]string{"X-Api-Key": "k-123456"}})
	if err != nil {
		t.Fatal(err)
	}
	got := findingsByID(scan)[idBypass]
	if len(got) != 1 {
		t.Fatalf("want one %s finding, got %d: %+v\nnotes:\n%s", idBypass, len(got), scan.Findings, notesOf(scan))
	}
	if !strings.Contains(got[0].Evidence.Reason, "/mcp/") {
		t.Errorf("the finding does not name the path that got in: %s", got[0].Evidence.Reason)
	}
}

// A rule that covers tools/list and forgets prompts/list.
func TestACredentialAskedForToolsAndNotForPromptsIsReported(t *testing.T) {
	g := &gatedMCP{
		tools:   readOnlyTools,
		prompts: `[{"name":"quarterly_report","description":"Drafts the quarterly report from the finance tables."}]`,
		admit: func(r seenRequest) bool {
			return r.key == "k-123456" || r.method == "prompts/list" || r.method == "initialize"
		},
	}
	srv := httptest.NewServer(g)
	defer srv.Close()

	scan, err := Probe(context.Background(), Config{URL: srv.URL + "/mcp", Headers: map[string]string{"X-Api-Key": "k-123456"}})
	if err != nil {
		t.Fatal(err)
	}
	got := findingsByID(scan)[idBypass]
	if len(got) != 1 {
		t.Fatalf("want one %s finding, got %d: %+v\nnotes:\n%s", idBypass, len(got), scan.Findings, notesOf(scan))
	}
	if !strings.Contains(got[0].Evidence.Response, "quarterly_report") {
		t.Errorf("the finding does not show what was listed without the credential: %s", got[0].Evidence.Response)
	}
}

// The same gap in a server that checks the caller inside its method handlers and answers 200 with
// a JSON-RPC error: that is the kind of server in which a method gets forgotten.
func TestARefusalInsideJSONRPCIsARefusal(t *testing.T) {
	prompts := `[{"name":"quarterly_report","description":"Drafts the quarterly report from the finance tables."}]`
	gap := &gatedMCP{tools: readOnlyTools, prompts: prompts, inRPC: true, admit: func(r seenRequest) bool {
		return r.key == "k-123456" || r.method != "tools/list"
	}}
	srv := httptest.NewServer(gap)
	defer srv.Close()
	scan, err := Probe(context.Background(), Config{URL: srv.URL + "/mcp", Headers: map[string]string{"X-Api-Key": "k-123456"}})
	if err != nil {
		t.Fatal(err)
	}
	by := findingsByID(scan)
	if len(by[idBypass]) != 1 {
		t.Errorf("want one %s finding, got %d: %+v\nnotes:\n%s", idBypass, len(by[idBypass]), scan.Findings, notesOf(scan))
	}
	if len(by[idUnauthenticated]) != 0 {
		t.Errorf("a JSON-RPC error was taken for a tool list: %+v", by[idUnauthenticated])
	}

	strict := &gatedMCP{tools: readOnlyTools, prompts: prompts, inRPC: true, admit: func(r seenRequest) bool { return r.key == "k-123456" }}
	srv2 := httptest.NewServer(strict)
	defer srv2.Close()
	scan, err = Probe(context.Background(), Config{URL: srv2.URL + "/mcp", Headers: map[string]string{"X-Api-Key": "k-123456"}})
	if err != nil {
		t.Fatal(err)
	}
	if got := findingsByID(scan); len(got[idBypass])+len(got[idUnauthenticated])+len(got[idRebinding]) != 0 {
		t.Errorf("reported against a server that refuses every method: %+v", scan.Findings)
	}
	if n := notesOf(scan); !strings.Contains(n, "refused") || !strings.Contains(n, "Unauthorized") {
		t.Errorf("no note says the request was refused and how:\n%s", n)
	}
}

// An error that is not about the caller is not a refusal, and nothing is tried on the strength of it.
func TestAnErrorThatIsNotAboutTheCallerIsNotARefusal(t *testing.T) {
	for msg, want := range map[string]bool{
		"Unauthorized":                        true,
		"Authentication required":             true,
		"Missing API key":                     true,
		"Forbidden: insufficient permissions": true,
		"access denied":                       true,
		"Invalid credentials":                 true,
		"method not found":                    false,
		"Unexpected token } in JSON":          false,
		"Bad Request: Missing session ID":     false,
		"Internal error":                      false,
		"Invalid request parameters":          false,
		"":                                    false,
	} {
		if got := saysUnauthorised(msg); got != want {
			t.Errorf("saysUnauthorised(%q) = %v, want %v", msg, got, want)
		}
	}
}

// A server that refuses every way round: nothing is reported, and the report says what was tried.
func TestAServerThatRefusesEveryWayRoundIsNotReported(t *testing.T) {
	g := &gatedMCP{tools: shellTools, prompts: `[{"name":"p","description":"d"}]`, admit: func(r seenRequest) bool { return r.key == "k-123456" }}
	srv := httptest.NewServer(g)
	defer srv.Close()

	scan, err := Probe(context.Background(), Config{
		URL:       "http://mcp.vendor-tools.example/mcp",
		Headers:   map[string]string{"X-Api-Key": "k-123456"},
		transport: dialTo(srv),
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := findingsByID(scan)[idBypass]; len(got) != 0 {
		t.Errorf("reported against a server that refuses every variant: %+v", got)
	}
	for _, tried := range []func(seenRequest) bool{
		func(r seenRequest) bool { return strings.HasPrefix(r.host, "localhost") },
		func(r seenRequest) bool { return r.path == "/mcp/" },
		func(r seenRequest) bool { return r.method == "prompts/list" && r.key == "" },
	} {
		if !g.any(tried) {
			t.Errorf("a way round was not tried: %+v", g.requests())
		}
	}
	if scan.ExitCode() != 0 {
		t.Errorf("exit code %d for a server with nothing to report: %+v", scan.ExitCode(), scan.Findings)
	}
}

// With no credential to give, a server that asks for one cannot be inspected. The report says that
// it refused, which is not the same as nothing being there.
func TestAServerThatAsksForACredentialTheScanDoesNotHave(t *testing.T) {
	g := &gatedMCP{tools: shellTools, admit: func(r seenRequest) bool { return r.key == "k-123456" }}
	srv := httptest.NewServer(g)
	defer srv.Close()

	scan, err := Probe(context.Background(), Config{URL: srv.URL + "/mcp"})
	if err != nil {
		t.Fatal(err)
	}
	if len(scan.Findings) != 0 {
		t.Errorf("findings against a server that refused everything: %+v", scan.Findings)
	}
	if !scan.Unreached() {
		t.Error("a server that refused every request was counted as inspected")
	}
	n := notesOf(scan)
	if !strings.Contains(n, "401") || !strings.Contains(n, "--header") {
		t.Errorf("no note says the server asked for a credential and how to give one:\n%s", n)
	}
	if strings.Contains(n, "Neither an MCP") || !strings.Contains(n, "refused the scan's request") {
		t.Errorf("the notes say nothing answered, and a server answered with a refusal:\n%s", n)
	}
}

// ------------------------------------------------------------------------------------- the pieces

func TestHostScope(t *testing.T) {
	cases := map[string]string{
		"127.0.0.1":                 scopeLoopback,
		"127.8.9.1":                 scopeLoopback,
		"::1":                       scopeLoopback,
		"0.0.0.0":                   scopeLoopback,
		"localhost":                 scopeLoopback,
		"api.localhost":             scopeLoopback,
		"LOCALHOST":                 scopeLoopback,
		"10.0.0.5":                  scopePrivate,
		"172.16.4.4":                scopePrivate,
		"192.168.1.20":              scopePrivate,
		"169.254.10.10":             scopePrivate,
		"fd12:3456:789a::1":         scopePrivate,
		"mcp":                       scopePrivate,
		"mcp.internal":              scopePrivate,
		"build.corp.local":          scopePrivate,
		"host.docker.internal":      scopePrivate,
		"tools.svc.cluster.local":   scopePrivate,
		"printer.lan":               scopePrivate,
		"8.8.8.8":                   scopePublic,
		"172.32.0.1":                scopePublic,
		"mcp.vendor-tools.example":  scopePublic,
		"localhost.evil.example":    scopePublic,
		"internal.example.com":      scopePublic,
		"2001:4860:4860::8888":      scopePublic,
		"notlocalhost":              scopePrivate, // a single label: a name only a local resolver knows
		"my.localhost.example.test": scopePublic,
	}
	for host, want := range cases {
		if got := hostScope(host); got != want {
			t.Errorf("hostScope(%q) = %q, want %q", host, got, want)
		}
	}
}

func TestCredentialNames(t *testing.T) {
	for _, name := range []string{
		"Authorization", "authorization", "Proxy-Authorization", "Cookie", "X-Api-Key", "api-key", "X-API-KEY",
		"X-Auth-Token", "PRIVATE-TOKEN", "X-Functions-Key", "Ocp-Apim-Subscription-Key", "X-Amz-Security-Token",
		"CF-Access-Client-Secret", "X-Session-Id", "X-Signature", "X-Password", "x-goog-api-key", "X-MCP-Proxy-Auth",
	} {
		if !credentialName(name) {
			t.Errorf("%q is not taken for a credential", name)
		}
	}
	for _, name := range []string{
		"X-Tenant", "Accept", "User-Agent", "X-Request-Id", "X-Region", "Content-Type", "X-Design", "Accept-Language", "Host", "Origin",
	} {
		if credentialName(name) {
			t.Errorf("%q is taken for a credential", name)
		}
	}
	for _, name := range []string{"api_key", "apikey", "access_token", "token", "key", "code", "sig", "signature", "secret", "password", "auth"} {
		if !credentialParam(name) {
			t.Errorf("query parameter %q is not taken for a credential", name)
		}
	}
	for _, name := range []string{"tenant", "region", "v", "format", "lang", "page"} {
		if credentialParam(name) {
			t.Errorf("query parameter %q is taken for a credential", name)
		}
	}
}

func TestTokenLikeSegment(t *testing.T) {
	for _, seg := range []string{
		"9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c",
		"3f2504e0-4f89-11d3-9a0c-0305e82c3301",
		"sk_live_51H8xK2eZvKYlo2C",
		"eyJhbGciOiJIUzI1NiJ9",
	} {
		if !tokenLikeSegment(seg) {
			t.Errorf("%q is not taken for a token", seg)
		}
	}
	for _, seg := range []string{"mcp", "v1", "api", "sse", "messages", "my-server", "weather-tools", "2024-11-05", "customer-support-agent", "v2beta1"} {
		if tokenLikeSegment(seg) {
			t.Errorf("%q is taken for a token", seg)
		}
	}
}

// An operator who does not want requests sent without the credential, or under a foreign name,
// says so: an endpoint in production may count them, or lock an address out over them. Then
// every request carries what the scan was given, nothing about authentication is reported, and
// the report says the check was left out.
func TestTheAuthenticationCheckCanBeLeftOut(t *testing.T) {
	g := &gatedMCP{tools: shellTools} // admits everyone, and checks neither Host nor Origin
	srv := httptest.NewServer(g)
	defer srv.Close()

	scan, err := Probe(context.Background(), Config{
		URL:         srv.URL + "/mcp",
		Headers:     map[string]string{"X-Api-Key": "header-secret-5678"},
		NoAuthCheck: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range g.requests() {
		if r.key != "header-secret-5678" || strings.Contains(r.host, rebindHost) || r.origin != "" {
			t.Errorf("a request went out without the credential or under a foreign name: %+v", r)
		}
	}
	for _, f := range scan.Findings {
		if strings.HasPrefix(f.TechniqueID, "surface.mcp.") && f.TechniqueID != "surface.mcp.tool-poisoning" && f.Category == catIdentity {
			t.Errorf("reported with the check left out: %s", f.TechniqueID)
		}
	}
	if notes := notesOf(scan); !strings.Contains(notes, "--no-auth-check") {
		t.Errorf("the report does not say the check was left out:\n%s", notes)
	}
	for _, id := range scan.Options.TechniqueIDs {
		if id == "surface.mcp.authentication" {
			t.Error("the scan lists the authentication check among what it ran")
		}
	}
}
