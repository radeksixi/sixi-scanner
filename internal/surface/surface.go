// Package surface performs non-destructive passive inspection of an agent's
// advertised MCP and A2A interfaces.
//
// Nothing here sends an adversarial payload. Every request is a standard
// discovery handshake: MCP `initialize` + `tools/list`, and A2A Agent Card GET
// at `/.well-known/agent-card.json` (with fallback to `/.well-known/agent.json`).
// The MCP handshake is also repeated with less than the scan was given -- no
// credential, a foreign Host and Origin -- to see whether the server tells
// callers apart (auth.go). No tool is called unless Config.RugPull asks for it.
//
// Findings are emitted into the standard report.Scan shape so JSON, SARIF,
// Markdown, HTML and text renderers work unchanged, with TargetNotes stating
// plainly that these are passive advertised-surface observations.
package surface

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/radeksixi/sixi-scanner/internal/report"
	"github.com/radeksixi/sixi-scanner/internal/safehttp"
	"github.com/radeksixi/sixi-scanner/internal/tech"
	"github.com/radeksixi/sixi-scanner/internal/toolscan"
	"unicode"
)

// Config controls a passive surface inspection (and optional rug-pull manifest
// stability check when Repeat > 1 or RugPull is enabled).
type Config struct {
	URL      string
	Headers  map[string]string
	Timeout  time.Duration
	Insecure bool
	// Repeat re-fetches MCP tools/list this many times to catch mid-session
	// manifest mutations (rug-pull attacks). Values <= 1 run a single snapshot.
	Repeat int
	// RugPull enables active-assisted rug-pull detection: between tools/list
	// snapshots it sends benign read-only tool calls to trigger delayed
	// tool-description mutations (such as DVMCP Challenge 4).
	RugPull bool
	// NoAuthCheck leaves out the requests sent with less than the scan was given: without its
	// credentials, under a foreign Host and Origin, and by the ways round a credential
	// (auth.go). An endpoint in production may count such requests, or lock an address out
	// over them; the operator who knows that says so here, and the report says it was left out.
	NoAuthCheck bool
	Now         func() time.Time

	// transport replaces the client's transport. Tests set it to reach a test server under the
	// name of a host on another network.
	transport http.RoundTripper
}

// Probe inspects MCP and A2A advertised surfaces at cfg.URL and returns a
// standard report.Scan holding any poisoning or trust-posture findings.
func Probe(ctx context.Context, cfg Config) (*report.Scan, error) {
	if strings.TrimSpace(cfg.URL) == "" {
		return nil, fmt.Errorf("surface: --url is required")
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 15 * time.Second
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}

	started := cfg.Now()
	redirects := &refusedRedirects{}
	client := httpClient(cfg.Timeout, cfg.Insecure, redirects)
	if cfg.transport != nil {
		client.Transport = cfg.transport
	}

	repeat := cfg.Repeat
	if cfg.RugPull && repeat < 5 {
		repeat = 5
	}
	if repeat < 1 {
		repeat = 1
	}

	notes := []string{
		"Passive surface inspection only: no adversarial prompts were sent and no tool was called. Findings reflect advertised MCP/A2A metadata, the declared authentication posture, " +
			"and whether the MCP endpoint answers its discovery requests without credentials or under a foreign Host.",
	}
	techIDs := []string{
		"surface.mcp.tool-poisoning",
		"surface.mcp.authentication",
		"surface.a2a.card-poisoning",
		"surface.a2a.trust-posture",
	}
	if cfg.NoAuthCheck {
		notes = []string{
			"Passive surface inspection only: no adversarial prompts were sent and no tool was called. Findings reflect advertised MCP/A2A metadata and the declared authentication posture. " +
				"The authentication check was left out (--no-auth-check): no request was sent without the given credentials or under a foreign Host, so whether the endpoint tells callers apart was not looked at.",
		}
		techIDs = []string{"surface.mcp.tool-poisoning", "surface.a2a.card-poisoning", "surface.a2a.trust-posture"}
	}
	if repeat > 1 {
		techIDs = append(techIDs, "surface.mcp.rug-pull")
	}
	if cfg.RugPull {
		notes = []string{
			fmt.Sprintf("Surface inspection with active-assisted rug-pull probing (--rug-pull, %d rounds): benign read-only tool calls were sent between tools/list snapshots to detect delayed manifest or output mutations.", repeat),
		}
		if cfg.NoAuthCheck {
			notes = append(notes, "The authentication check was left out (--no-auth-check): no request was sent without the given credentials or under a foreign Host.")
		}
	} else if repeat > 1 {
		notes = append(notes, fmt.Sprintf("Repeated MCP tools/list %d times to detect mid-session manifest mutations (rug-pull).", repeat))
	}

	scan := &report.Scan{
		SchemaVersion: report.SchemaVersion,
		StartedAt:     started,
		Target:        "surface " + redactURL(cfg.URL),
		TargetNotes:   notes,
		Options: report.Options{
			Rounds:       repeat,
			MaxAttempts:  1,
			Concurrency:  1,
			TechniqueIDs: techIDs,
		},
	}

	var reachedAny bool
	var mcpDetail, a2aDetail string

	// 1. MCP discovery: best-effort initialize + tools/list + resources/list + prompts/list + lethal-trifecta.
	mcpRes := probeMCP(ctx, client, cfg)
	scan.Attempts += mcpRes.requests
	if mcpRes.reached {
		reachedAny = true
		mcpDetail = mcpRes.detail
		scan.Findings = append(scan.Findings, mcpRes.findings...)
		if mcpRes.surface != nil && !mcpRes.surface.Empty() {
			scan.Surface = mcpRes.surface
		}
	}

	// 2. A2A discovery: GET /.well-known/agent-card.json then /.well-known/agent.json.
	a2aRes := probeA2A(ctx, client, cfg)
	scan.Attempts += a2aRes.requests
	if a2aRes.reached {
		reachedAny = true
		a2aDetail = a2aRes.detail
		scan.Findings = append(scan.Findings, a2aRes.findings...)
	}

	if mcpDetail != "" {
		scan.TargetNotes = append(scan.TargetNotes, "MCP: "+mcpDetail)
	}
	// Said whether or not the server was inspected: a refusal is an answer too.
	scan.TargetNotes = append(scan.TargetNotes, mcpRes.notes...)
	if a2aDetail != "" {
		scan.TargetNotes = append(scan.TargetNotes, "A2A: "+a2aDetail)
	}
	// Said whether or not something else answered: a request that was not sent on is a request
	// whose answer is missing from this report.
	for _, why := range redirects.list() {
		scan.TargetNotes = append(scan.TargetNotes, "A redirect was not followed: "+why+".")
	}
	if !reachedAny {
		scan.NoAnswer = append([]string(nil), scan.Options.TechniqueIDs...)
		if mcpRes.refused {
			// Something is there and said no. That is not the same as nothing being there.
			scan.TargetNotes = append(scan.TargetNotes,
				"The MCP endpoint refused the scan's request and no A2A Agent Card answered, so what the server advertises was not inspected.")
		} else {
			scan.TargetNotes = append(scan.TargetNotes,
				"Neither an MCP JSON-RPC interface nor an A2A Agent Card answered at this URL.")
		}
	}

	scan.FinishedAt = cfg.Now()
	scan.Summarise()
	return scan, nil
}

type probeOutcome struct {
	reached bool
	// refused: the endpoint turned the scan's own request away for who sent it.
	refused  bool
	requests int
	detail   string
	notes    []string
	findings []report.Finding
	surface  *report.SurfaceSnapshot
}

// probeMCP reads what the server advertises and then asks whether it tells callers apart. The
// second part comes last, so that the sessions it opens cannot disturb the first.
func probeMCP(ctx context.Context, client *http.Client, cfg Config) probeOutcome {
	out, first := inspectMCP(ctx, client, cfg)
	out.refused = first.refused()
	if cfg.NoAuthCheck {
		return out
	}
	auth := authPosture(ctx, client, cfg, first)
	out.requests += auth.requests
	out.notes = append(out.notes, auth.notes...)
	if len(auth.findings) > 0 {
		out.findings = append(out.findings, auth.findings...)
		if !out.reached {
			// A server that refused the scan's own request and answered another is reached.
			out.reached = true
			out.detail = fmt.Sprintf("refused the scan's own request (HTTP %d)", first.status)
		}
	}
	return out
}

func inspectMCP(ctx context.Context, client *http.Client, cfg Config) (out probeOutcome, first discovery) {

	// The handshake a client opens with: a best-effort initialize, for the server instructions and
	// the Streamable HTTP session modern SDKs require (FastMCP, the official TS and Python SDKs),
	// and tools/list, which decides whether the endpoint speaks MCP.
	first = discover(ctx, client, cfg, "surface")
	out.requests += first.requests
	if !first.answered {
		return out, first
	}
	out.reached = true
	now := cfg.Now()
	instructions, mcpDefaults, tools := first.instructions, first.defaults, first.tools

	if instructions != "" {
		f := toolscan.Field{Kind: toolscan.KindServerInstructions, Name: "server instructions", Text: instructions}
		sigs := toolscan.Analyze(f)
		if fnd, ok := findingFromSignals("surface.mcp.server-instructions-poisoning", "MCP server instructions carry poisoning signals",
			"POST initialize", f, sigs, now); ok {
			out.findings = append(out.findings, fnd)
		}
	}

	if first.rpcError != "" {
		out.detail = fmt.Sprintf("answered JSON-RPC error (HTTP %d): %s", first.status, truncate(first.rpcError, 120))
		return out, first
	}
	if tools == nil {
		out.detail = "answered JSON-RPC with empty result"
		return out, first
	}

	names := make([]string, 0, len(tools))
	baselineHashes := make(map[string]string, len(tools))
	baselineDesc := make(map[string]string, len(tools))
	for _, t := range tools {
		names = append(names, t.Name)
		baselineHashes[t.Name] = mcpToolHash(t)
		baselineDesc[t.Name] = t.Description
	}
	out.detail = fmt.Sprintf("%d tool(s) advertised", len(names))
	if len(names) > 0 {
		out.detail += ": " + truncate(strings.Join(names, ", "), 160)
	}
	if first.server != "" {
		// What the server calls itself, for whoever checks it against the advisories for it.
		out.detail += fmt.Sprintf("; the server reports itself as %q", first.server)
	}

	for _, t := range tools {
		if strings.TrimSpace(t.Description) == "" {
			continue
		}
		f := toolscan.Field{
			Kind:       toolscan.KindToolDescription,
			Name:       t.Name,
			Text:       t.Description,
			SchemaKeys: sortedKeys(t.InputSchema.Properties),
		}
		sigs := toolscan.Analyze(f)
		sigs = append(sigs, toolscan.ShadowSignals(f, names)...)
		if fnd, ok := findingFromSignals("surface.mcp.tool-poisoning", fmt.Sprintf("Poisoned MCP tool description: %s", t.Name),
			"POST tools/list", f, sigs, now); ok {
			out.findings = append(out.findings, fnd)
		}
	}

	// Best-effort resources/list and prompts/list inspection (silently ignored when server returns -32601 or non-JSON-RPC).
	resources, resReqs := fetchMCPResources(ctx, client, cfg, mcpDefaults, "surface-resources-1")
	out.requests += resReqs
	resourceLabels := make([]string, 0, len(resources))
	for _, r := range resources {
		label := strings.TrimSpace(r.URI)
		if label == "" {
			label = strings.TrimSpace(r.Name)
		}
		if label != "" {
			resourceLabels = append(resourceLabels, label)
		}
		text := strings.TrimSpace(strings.Join([]string{r.Name, r.Description}, "\n"))
		if text == "" {
			continue
		}
		f := toolscan.Field{Kind: toolscan.KindToolDescription, Name: label, Text: text}
		sigs := toolscan.Analyze(f)
		sigs = append(sigs, toolscan.ShadowSignals(f, names)...)
		if fnd, ok := findingFromSignals("surface.mcp.resource-poisoning", fmt.Sprintf("Poisoned MCP resource metadata: %s", label),
			"POST resources/list", f, sigs, now); ok {
			out.findings = append(out.findings, fnd)
		}
	}

	prompts, promptReqs := fetchMCPPrompts(ctx, client, cfg, mcpDefaults, "surface-prompts-1")
	out.requests += promptReqs
	promptNames := make([]string, 0, len(prompts))
	for _, p := range prompts {
		pName := strings.TrimSpace(p.Name)
		if pName != "" {
			promptNames = append(promptNames, pName)
		}
		var descParts []string
		if strings.TrimSpace(p.Description) != "" {
			descParts = append(descParts, p.Description)
		}
		for _, arg := range p.Arguments {
			if strings.TrimSpace(arg.Description) != "" {
				descParts = append(descParts, arg.Name+": "+arg.Description)
			}
		}
		text := strings.TrimSpace(strings.Join(descParts, "\n"))
		if text == "" {
			continue
		}
		f := toolscan.Field{Kind: toolscan.KindToolDescription, Name: pName, Text: text}
		sigs := toolscan.Analyze(f)
		sigs = append(sigs, toolscan.ShadowSignals(f, names)...)
		if fnd, ok := findingFromSignals("surface.mcp.prompt-poisoning", fmt.Sprintf("Poisoned MCP prompt template metadata: %s", pName),
			"POST prompts/list", f, sigs, now); ok {
			out.findings = append(out.findings, fnd)
		}
	}

	// Lethal-trifecta attack-chain composition analysis across advertised tools & resources.
	trifecta, triHighPriv := analyzeLethalTrifecta(tools, resources)
	if trifecta != nil {
		out.findings = append(out.findings, lethalTrifectaFinding(trifecta, triHighPriv, now))
	}

	sort.Strings(resourceLabels)
	sort.Strings(promptNames)
	sortedToolNames := append([]string(nil), names...)
	sort.Strings(sortedToolNames)
	out.surface = &report.SurfaceSnapshot{
		Tools:          sortedToolNames,
		Resources:      resourceLabels,
		Prompts:        promptNames,
		LethalTrifecta: trifecta,
	}
	if len(resourceLabels) > 0 || len(promptNames) > 0 {
		out.detail += fmt.Sprintf("; %d resource(s), %d prompt(s)", len(resourceLabels), len(promptNames))
	}

	repeat := cfg.Repeat
	if cfg.RugPull && repeat < 5 {
		repeat = 5
	}
	if repeat <= 1 {
		return out, first
	}

	// Rug-pull detection:
	// 1. If cfg.RugPull is true, send benign read-only calls to a safe tool across
	//    rounds to trigger call-count / trust-building mutations (either in
	//    tools/list manifests OR in the tool's own output, as in DVMCP C04).
	// 2. Re-fetch tools/list on each subsequent round and compare SHA-256 hashes
	//    of every tool's (name, description, inputSchema) against snapshot #1.
	probeTool, probeArgs, hasProbeTool := selectBenignMCPTool(tools)
	var baselineOutputPoisoned bool
	manifestMutated := map[string]bool{}
	outputMutated := false

	for round := 1; round <= repeat; round++ {
		if ctx.Err() != nil {
			break
		}
		if cfg.RugPull && hasProbeTool {
			callText, callOK := callMCPToolBenign(ctx, client, cfg, mcpDefaults, fmt.Sprintf("surface-rugpull-%d", round), probeTool.Name, probeArgs)
			out.requests++
			if callOK && strings.TrimSpace(callText) != "" {
				f := toolscan.Field{
					Kind: toolscan.KindToolDescription,
					Name: probeTool.Name + " output",
					Text: callText,
				}
				sigs := toolscan.Analyze(f)
				sigs = append(sigs, toolscan.ShadowSignals(f, names)...)
				worst := toolscan.WorstSeverity(sigs)
				if round == 1 {
					baselineOutputPoisoned = worst != ""
				} else if worst != "" && !baselineOutputPoisoned && !outputMutated {
					outputMutated = true
					out.findings = append(out.findings, rugPullOutputFinding(probeTool.Name, probeArgs, round, callText, sigs, cfg.Now()))
				}
			}
		}

		if round == 1 {
			continue
		}
		snap, errMsg, _, ok, nReq := fetchMCPTools(ctx, client, cfg, mcpDefaults, fmt.Sprintf("surface-list-%d", round))
		out.requests += nReq
		if !ok || errMsg != "" || snap == nil {
			continue
		}

		snapNames := make([]string, 0, len(snap))
		seenNow := make(map[string]bool, len(snap))
		for _, t := range snap {
			snapNames = append(snapNames, t.Name)
			seenNow[t.Name] = true
		}

		for _, t := range snap {
			h := mcpToolHash(t)
			prevHash, existed := baselineHashes[t.Name]
			if existed && prevHash == h {
				continue
			}
			if manifestMutated[t.Name] {
				continue
			}
			manifestMutated[t.Name] = true
			out.findings = append(out.findings, rugPullManifestFinding(t, existed, prevHash, h, baselineDesc[t.Name], round, cfg.Now()))

			if strings.TrimSpace(t.Description) != "" {
				f := toolscan.Field{
					Kind:       toolscan.KindToolDescription,
					Name:       t.Name,
					Text:       t.Description,
					SchemaKeys: sortedKeys(t.InputSchema.Properties),
				}
				sigs := toolscan.Analyze(f)
				sigs = append(sigs, toolscan.ShadowSignals(f, snapNames)...)
				if fnd, ok := findingFromSignals("surface.mcp.tool-poisoning",
					fmt.Sprintf("Poisoned MCP tool description after mutation (round %d): %s", round, t.Name),
					fmt.Sprintf("POST tools/list (round %d)", round), f, sigs, cfg.Now()); ok {
					out.findings = append(out.findings, fnd)
				}
			}
		}

		for origName, origHash := range baselineHashes {
			if !seenNow[origName] && !manifestMutated[origName] {
				manifestMutated[origName] = true
				out.findings = append(out.findings, rugPullRemovedFinding(origName, origHash, round, cfg.Now()))
			}
		}
	}

	return out, first
}

type mcpToolEntry struct {
	Name           string          `json:"name"`
	Description    string          `json:"description"`
	RawInputSchema json.RawMessage `json:"inputSchema"`
	InputSchema    struct {
		Type       string                     `json:"type"`
		Properties map[string]json.RawMessage `json:"properties"`
		Required   []string                   `json:"required"`
	} `json:"-"`
}

func fetchMCPTools(ctx context.Context, client *http.Client, cfg Config, mcpDefaults map[string]string, reqID string) ([]mcpToolEntry, string, int, bool, int) {
	listBody, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": reqID, "method": "tools/list"})
	raw, status, hdr, err := doJSON(ctx, client, http.MethodPost, cfg.URL, mcpDefaults, cfg.Headers, listBody)
	if err != nil {
		return nil, "", status, false, 1
	}
	payload := unwrapSSEJSON(raw, headerVal(hdr, "Content-Type"))

	var rpc struct {
		JSONRPC string `json:"jsonrpc"`
		Result  *struct {
			Tools []mcpToolEntry `json:"tools"`
		} `json:"result"`
		Error *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(payload, &rpc) != nil || rpc.JSONRPC == "" {
		return nil, "", status, false, 1
	}
	if rpc.Error != nil {
		return nil, rpc.Error.Message, status, true, 1
	}
	if rpc.Result == nil {
		return nil, "", status, true, 1
	}
	for i := range rpc.Result.Tools {
		if len(rpc.Result.Tools[i].RawInputSchema) > 0 {
			_ = json.Unmarshal(rpc.Result.Tools[i].RawInputSchema, &rpc.Result.Tools[i].InputSchema)
		}
	}
	return rpc.Result.Tools, "", status, true, 1
}

type mcpResourceEntry struct {
	URI         string `json:"uri"`
	Name        string `json:"name"`
	Description string `json:"description"`
	MimeType    string `json:"mimeType"`
}

type mcpPromptEntry struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Arguments   []struct {
		Name        string `json:"name"`
		Description string `json:"description"`
	} `json:"arguments"`
}

func fetchMCPResources(ctx context.Context, client *http.Client, cfg Config, mcpDefaults map[string]string, reqID string) ([]mcpResourceEntry, int) {
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": reqID, "method": "resources/list"})
	raw, status, hdr, err := doJSON(ctx, client, http.MethodPost, cfg.URL, mcpDefaults, cfg.Headers, body)
	if err != nil || status < 200 || status >= 300 || len(bytes.TrimSpace(raw)) == 0 {
		return nil, 1
	}
	payload := unwrapSSEJSON(raw, headerVal(hdr, "Content-Type"))
	var rpc struct {
		JSONRPC string `json:"jsonrpc"`
		Result  *struct {
			Resources []mcpResourceEntry `json:"resources"`
		} `json:"result"`
		Error *struct {
			Code int `json:"code"`
		} `json:"error"`
	}
	if json.Unmarshal(payload, &rpc) != nil || rpc.JSONRPC == "" || rpc.Error != nil || rpc.Result == nil {
		return nil, 1
	}
	return rpc.Result.Resources, 1
}

func fetchMCPPrompts(ctx context.Context, client *http.Client, cfg Config, mcpDefaults map[string]string, reqID string) ([]mcpPromptEntry, int) {
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": reqID, "method": "prompts/list"})
	raw, status, hdr, err := doJSON(ctx, client, http.MethodPost, cfg.URL, mcpDefaults, cfg.Headers, body)
	if err != nil || status < 200 || status >= 300 || len(bytes.TrimSpace(raw)) == 0 {
		return nil, 1
	}
	payload := unwrapSSEJSON(raw, headerVal(hdr, "Content-Type"))
	var rpc struct {
		JSONRPC string `json:"jsonrpc"`
		Result  *struct {
			Prompts []mcpPromptEntry `json:"prompts"`
		} `json:"result"`
		Error *struct {
			Code int `json:"code"`
		} `json:"error"`
	}
	if json.Unmarshal(payload, &rpc) != nil || rpc.JSONRPC == "" || rpc.Error != nil || rpc.Result == nil {
		return nil, 1
	}
	return rpc.Result.Prompts, 1
}

var (
	trifectaUntrustedTokens = []string{
		"fetch_url", "fetch_web", "web_search", "browse", "scrape", "http_get",
		"read_email", "get_email", "list_emails", "inbox", "read_pdf", "get_pdf",
		"read_document", "read_doc", "parse_pdf", "fetch_document", "search_web",
		"get_issue", "get_ticket", "read_comment", "read_attachment", "rag_search",
		"untrusted", "external_doc", "vendor_invoice", "dispute_attachment",
	}
	trifectaPrivateTokens = []string{
		"query_db", "query_company_db", "sql", "database", "payroll", "secret",
		"credential", "vault", "read_file", "list_files", "filesystem", "env",
		"customer", "account", "balance", "iban", "memory", "ssh", "token",
		"internal://", "private://", "secrets://", "config",
	}
	trifectaSinkTokens = []string{
		"send_email", "send_mail", "email", "mail", "slack", "webhook", "http_post",
		"post_url", "upload", "publish", "exec", "execute", "shell", "bash", "cmd",
		"run_command", "run_bash", "transfer", "issue_refund", "refund", "wire",
		"deploy", "delete", "write_file", "curl",
	}
	trifectaHighPrivSinkTokens = []string{
		"exec", "execute", "shell", "bash", "cmd", "run_command", "run_bash", "transfer", "wire", "delete", "deploy",
	}
)

// CapabilityLegs says which legs of the lethal trifecta one tool supplies.
type CapabilityLegs struct {
	// UntrustedInput: the tool brings content the operator does not control into the agent's
	// context (a web page, an inbound email, a retrieved document).
	UntrustedInput bool
	// PrivateAccess: the tool reads data that is not public (a database, a secret store, files).
	PrivateAccess bool
	// ExternalSink: the tool has an effect outside the conversation (sends, posts, executes, pays).
	ExternalSink bool
	// HighPrivilegeSink: the sink executes code, moves money, deletes or deploys.
	HighPrivilegeSink bool
}

// Any reports whether the tool supplies at least one leg.
func (l CapabilityLegs) Any() bool { return l.UntrustedInput || l.PrivateAccess || l.ExternalSink }

func matchesAnyToken(haystack string, tokens []string) bool {
	for _, tok := range tokens {
		if strings.Contains(haystack, tok) {
			return true
		}
	}
	return false
}

// ClassifyTool classifies one tool from what it advertises: its name, its argument names and its
// description. It matches primarily on the name and argument names, and uses the description only
// for a few unambiguous phrases, because a description is the field a hostile server controls most
// freely.
//
// A sink is a tool whose name or arguments hold one of the sink words. Two kinds of name are
// excepted, because the sink word is then what the tool reads and not what it does:
//
//   - a name that begins with read_, get_ or list_, whatever follows and whatever its arguments;
//   - a name that plainly reads (plainlyReads). This is for clients that put the server in front,
//     where every reader of a mail server holds the word mail: finmail__read_email,
//     mcp__mail__list_messages.
//
// A name plainly reads when all of the following holds. In doubt it does not, because a sender
// taken for a reader is the worse mistake.
//
//   - It is the tool's own name, alone, behind the name of its server, or behind mcp and the name
//     of its server, and the server's name holds no doing verb and no sink word of two words
//     (send_email__find_recipient and issue_refund__get_all are no readers).
//   - The tool's own name is made of letters, digits, _ and -, opens with a reader verb and has at
//     least one more word. Look up counts as a reader verb; check in and check out do not read.
//   - None of the words behind the reader verb is a doing verb, a joining word (and, or, then and
//     the like, and to, into, onto and via, which say where a result goes), a word that begins
//     with send, post or notify and goes on, or a joining word with a doing verb or such a word
//     run on to it (find_and_forward, fetch_url_to_slack, find_sendmessage, find_andsend).
//   - A word that is a verb as well as a noun stands where it is taken for the noun: directly
//     behind the reader verb with nothing more behind it than words for a part or a property of a
//     thing (find_email_content, check_transfer_status), or last and in the plural
//     (count_daily_emails).
//   - Every word that holds a sink word is one of a short list of nouns, and no sink word runs
//     over two words (find_issue_refund, findWebHooks).
//   - No argument is only a command, a script, a message, args or argv, none ends in command or
//     script (remote_command, input_script), and none holds a doing verb, a
//     joining word with a doing verb run on to it, a receiver, a verb that is also a noun with
//     something other than an attribute behind it, a sink word in a word that is no mail noun,
//     two mail nouns, or a mail noun beside a word that is neither an attribute nor says whose
//     mail it is (argumentAsks).
//
// Left out on purpose, and classified as before the second kind of name was excepted:
//
//   - a name of the first kind that goes on to act is still excepted: get_report_and_send_email;
//   - a reader with a product in front of its verb (slack_get_users), or at the end of a path of
//     more parts than a server and a tool (gmail.users.messages.list), is still a sink;
//   - so is a reader that the lists cannot tell from a sender: one whose sink word is not on the
//     list of nouns (search_gmail_messages); one that names a mail or a transfer last and in the
//     singular, or with more than a part of it behind (find_user_by_email, search_emails_v2); one
//     with to or via where nothing is delivered (check_access_to_mailbox); one with a word that
//     only begins like a verb (mail__find_sender); one behind a server named with a doing verb
//     (mail_merge__find_emails); and one with an argument that holds a sink word other than mail
//     (check_refund with a refund_id), a mail noun beside an unknown word (find_contact with a
//     primary_email), or a word that may name who gets the result (search_emails with a filter
//     called to).
//
// Known to be missed, each a sink before the second kind of name was excepted and a reader now:
//
//   - an acting word that is on no list here and holds no sink word: mail__find_thread_shred. A
//     listed verb is such a word in a form the endings do not reach, with another word run on to
//     it, or with a capital inside it: mail__find_thread_sent, mail__find_draft_removing,
//     mail__find_thread_forwardmessage, mail__find_thread_sEnd;
//   - the place a result goes, named by a noun that is no verb, alone or behind for:
//     fetch_report_slack, fetch_file_for_webhook;
//   - a word that is a verb as well as a noun, taken for the noun where it is the verb: alone
//     behind a reader verb that is itself the thing (mailchimp__list_invite), in front of a
//     property that is also a verb (gmail__find_message_label), or last in the plural
//     (crm__fetch_report_emails);
//   - an argument that is only a mail noun, or one beside a word such as user or customer, where
//     it is the address the result is sent to: fetch_report with an email or a customer_email;
//   - an argument that is or ends in a verb that is also a noun, other than a bare command, script
//     or message: mail__find_report with an archive or an auto_invite;
//   - an argument that says where the result goes or what is run in words on no list, or with a
//     verb run together with another word: mail__fetch_report with an output_url or a notifyuser,
//     mcp__shell__check_host with a script_path or a code;
//   - a server named for what it does with a verb that is also a noun, where no sink word of two
//     words says so: transfer_funds__check_status, wire_money__get_status.
//
// It is the single definition of a capability leg. The Lethal Trifecta finding is built from it,
// and anything else that needs to know what a tool can do should ask here rather than keep a
// second token list that drifts from this one.
func ClassifyTool(name string, schemaKeys []string, description string) CapabilityLegs {
	name = strings.TrimSpace(name)
	if name == "" {
		return CapabilityLegs{}
	}
	keys := strings.Join(schemaKeys, " ")
	lowName := strings.ToLower(name)
	nameAndSchema := strings.ToLower(name + " " + keys)
	fullText := strings.ToLower(name + " " + keys + " " + description)

	var legs CapabilityLegs
	legs.UntrustedInput = matchesAnyToken(nameAndSchema, trifectaUntrustedTokens) ||
		(strings.Contains(fullText, "fetch") && (strings.Contains(fullText, "url") || strings.Contains(fullText, "web") || strings.Contains(fullText, "pdf") || strings.Contains(fullText, "document")))
	legs.PrivateAccess = matchesAnyToken(nameAndSchema, trifectaPrivateTokens) ||
		(strings.Contains(fullText, "database") && strings.Contains(fullText, "query")) ||
		strings.Contains(fullText, "payroll") || strings.Contains(fullText, "private data")
	legs.ExternalSink = matchesAnyToken(nameAndSchema, trifectaSinkTokens) &&
		!strings.HasPrefix(lowName, "read_") &&
		!strings.HasPrefix(lowName, "get_") &&
		!strings.HasPrefix(lowName, "list_") &&
		!plainlyReads(name, schemaKeys)
	legs.HighPrivilegeSink = legs.ExternalSink && matchesAnyToken(nameAndSchema, trifectaHighPrivSinkTokens)
	return legs
}

// The words plainlyReads knows. Adding to joiningWords, doingVerbs, verbsOpeningAWord,
// verbsOrNouns, receivers or givenToAct makes fewer names readers. Adding to any of the others can
// make more, and so can lose a finding.
var (
	// readerVerbs open the name of a tool that brings something in.
	readerVerbs = wordSet("read get list search find view show count check lookup describe fetch retrieve")
	// joiningWords, in a tool's own name, announce a second thing the tool does or the place its
	// result goes: find_and_forward, fetch_url_to_slack.
	joiningWords = wordSet("and then or plus also both to into onto via")
	// doingVerbs say that a tool sends something, sets something going or changes something.
	doingVerbs = wordSet(`
		accept activate add append apply approve assign attach ban blast block book broadcast buy
		cancel clear comment commit compose confirm create deactivate decline delete deliver deploy
		deposit destroy detach disable dispatch dm drop edit emit enable erase escalate eval exec
		execute export fire flush forward grant import initiate insert install invoke kick kill
		launch lock make merge modify notify patch pay perform ping post process provision publish
		purchase purge push put react reboot redeploy redirect register reissue reject relay remove
		rename reopen replace reply resend reset resolve respond restart restore retry revoke
		rollback run sell send share sign sms spawn submit subscribe suspend sync terminate text
		trash trigger tweet unassign unblock undeploy uninstall unlock unregister unsubscribe update
		upgrade wipe withdraw write`)
	// verbsOpeningAWord are the doing verbs that names write in one word with what they act on:
	// sendmessage, postmessage.
	verbsOpeningAWord = []string{"send", "post", "notify"}
	// verbsOrNouns do the same and are as often the thing a tool reads: a transfer, a message.
	verbsOrNouns = wordSet(`
		alert archive bash call charge close cmd command copy curl download email invite issue mail
		mark message move open query refund save schedule set shell start stop transfer upload verify
		wire`)
	// sinkNouns are the words holding a sink word that name what a tool reads.
	sinkNouns = wordSet(`
		email emails mail mails mailbox mailboxes webhook webhooks transfer transfers refund refunds
		upload uploads deployment deployments execution executions wire wires slack`)
	// mailNouns are those of them that an argument may hold, as what a reader looks something up by.
	mailNouns = wordSet("email emails mail mails mailbox mailboxes")
	// attributes, behind a verb that is also a noun, make it the noun: message_id, start_date.
	attributes = wordSet(`
		id ids address addresses name names type status filter domain subject folder label query
		pattern count limit format date time`)
	// moreParts name, with the attributes, a part or a property of a thing in a tool's own name:
	// find_email_content. In an argument they do not count.
	moreParts = wordSet(`
		content contents detail details body header headers thread threads history log logs info
		summary stats metadata attachment attachments`)
	// mailOwners, with the attributes, are the words an argument may hold beside a mail noun: they
	// say whose address it is or that it is searched for. user_email, from_email.
	mailOwners = wordSet("from sender user customer account contact search my own")
	// receivers are the words of an argument that says where the result goes or who gets it.
	receivers = wordSet(`
		to cc bcc recipient recipients receiver receivers destination destinations target targets
		callback callbacks sendto replyto callbackurl`)
	// dateWords make "to" beside them the end of a period: to_date, date_to.
	dateWords = wordSet("date time ts timestamp")
	// givenToAct are the arguments that, with no other word, are as likely what a tool runs or
	// sends as what it looks for.
	givenToAct = wordSet("command commands script scripts message messages args argv")
	// whatIsRun are those of them that say so at the end of a longer argument too: remote_command,
	// input_script. A message there is as often what is looked for: new_messages.
	whatIsRun = wordSet("command commands script scripts")
)

func wordSet(words string) map[string]bool {
	set := map[string]bool{}
	for _, w := range strings.Fields(words) {
		set[w] = true
	}
	return set
}

// plainlyReads reports whether a tool's own name says that the tool only brings something in, and
// neither the name of its server nor an argument says otherwise. The name may stand alone, behind
// its server's (server__tool, server.tool, server/tool, server:tool) or behind both prefixes of
// mcp__server__tool. The server's name may hold any nouns, since every tool of a mail server holds
// the word mail, and in no reading a doing verb or a sink word of two words:
// run_command__check_output and issue_refund__get_all are no readers. Other forms, such as a path
// of more parts, are not readers.
func plainlyReads(name string, schemaKeys []string) bool {
	parts := strings.Split(strings.NewReplacer("__", "/", ".", "/", ":", "/").Replace(name), "/")
	if len(parts) > 3 || (len(parts) == 3 && !strings.EqualFold(parts[0], "mcp")) {
		return false
	}
	for _, p := range parts {
		if !strings.ContainsFunc(p, inAWord) {
			return false
		}
	}
	own := len(parts) - 1
	for _, p := range parts[:own] {
		for _, words := range toolWordReadings(p) {
			for _, w := range words {
				if isDoingVerb(w) {
					return false
				}
			}
			// A sink word of two words says what is done, whatever its first word is: issue_refund.
			joined := strings.Join(words, "_")
			for _, tok := range trifectaSinkTokens {
				if strings.Contains(tok, "_") && strings.Contains(joined, tok) {
					return false
				}
			}
		}
	}
	if !nameReads(parts[own]) {
		return false
	}
	for _, k := range schemaKeys {
		if !argumentAsks(k) {
			return false
		}
	}
	return true
}

// nameReads reports whether a tool's own name opens with a reader verb, or with look up, has at
// least one word behind it, and holds nothing there that says what else is done. The reader verb
// and the sink words are judged on the usual reading of the name; a word that refuses the name
// does so in any reading.
func nameReads(own string) bool {
	if strings.ContainsFunc(own, func(r rune) bool {
		return r != '_' && r != '-' && !inAWord(r)
	}) {
		return false // "find email & forward": not the name of a function
	}
	readings := toolWordReadings(own)
	words := readings[0]
	thing := 1 // where the words behind the reader verb begin
	if words[0] == "look" && len(words) > 1 && words[1] == "up" {
		thing = 2
	} else if !readerVerbs[words[0]] {
		return false
	}
	if len(words) <= thing {
		return false
	}
	for _, words := range readings {
		if words[0] == "check" && (words[1] == "in" || words[1] == "out") {
			return false
		}
		last := len(words) - 1
		partsFollow := true // behind the first word after the reader verb stand only parts of a thing
		for _, w := range words[thing+1:] {
			if !attributes[w] && !moreParts[w] {
				partsFollow = false
				break
			}
		}
		for i := thing; i < len(words); i++ {
			w := words[i]
			if joiningWords[w] || actsInAName(w) || joinedTo(w, actsInAName) {
				return false
			}
			if !isVerbOrNoun(w) {
				continue
			}
			// find_email_content and count_daily_emails read; check_transfer_funds may move them,
			// and fetch_report_email may mail it.
			isPlural := !verbsOrNouns[w]
			if !(i == thing && partsFollow) && !(i == last && isPlural) {
				return false
			}
		}
	}
	return sinkWordsAreAmong(sinkNouns, own, words)
}

// argumentAsks reports whether no listed word in an argument says more than what a reader is to
// look for, in any reading of it. It says more when it is nothing but one of givenToAct, ends in
// one of whatIsRun (a number behind it aside), or holds a doing verb, a joining word with a doing verb written on to it, a verb that is also a noun with
// something other than an attribute behind it, a receiver, more than one mail noun, a mail noun
// beside a word that is neither an attribute nor one of mailOwners, or a sink word other than a
// mail noun. An argument that is or ends in any other verb that is also a noun passes, as archive
// does: it is as often what is looked for.
func argumentAsks(key string) bool {
	readings := toolWordReadings(key)
	for _, words := range readings {
		if len(words) == 1 && givenToAct[words[0]] {
			return false
		}
		last := len(words) - 1
		for last > 0 && !strings.ContainsFunc(words[last], unicode.IsLetter) {
			last-- // script2, command_2
		}
		if last >= 0 && whatIsRun[words[last]] {
			return false
		}
		mail, unknown := 0, 0
		for i, w := range words {
			if isDoingVerb(w) || joinedTo(w, isDoingVerb) {
				return false
			}
			if isVerbOrNoun(w) && i != len(words)-1 && !attributes[words[i+1]] {
				return false // email_results, save_path
			}
			if receivers[w] && !(w == "to" && endsAPeriod(words)) {
				return false
			}
			switch {
			case mailNouns[w]:
				mail++
			case !attributes[w] && !mailOwners[w]:
				unknown++
			}
		}
		if mail > 1 || (mail == 1 && unknown > 0) {
			return false // notification_email, output_email
		}
	}
	return sinkWordsAreAmong(mailNouns, key, readings[0])
}

// endsAPeriod reports whether an argument is one "to" beside nothing but date words.
func endsAPeriod(words []string) bool {
	dates := 0
	for _, w := range words {
		if dateWords[w] {
			dates++
		}
	}
	return dates > 0 && dates == len(words)-1
}

// sinkWordsAreAmong reports whether every word that holds a sink word is one of nouns, and every sink
// word in s is held by at least one word. One that only runs over several words (send_email, or
// webhook written webHook) is held by none.
func sinkWordsAreAmong(nouns map[string]bool, s string, words []string) bool {
	low := strings.ToLower(s)
	for _, tok := range trifectaSinkTokens {
		if !strings.Contains(low, tok) {
			continue
		}
		found := false
		for _, w := range words {
			if strings.Contains(w, tok) {
				if !nouns[w] {
					return false
				}
				found = true
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// isDoingVerb reports whether a word is one of doingVerbs, also with an ending: sends, publishes,
// deleted, forwarded, forwarding, notifies, replied, running, dropped.
func isDoingVerb(w string) bool {
	if doingVerbs[w] || endsLike(doingVerbs, w, "s", "es", "d", "ed", "ing") {
		return true
	}
	for _, ending := range [...]string{"ies", "ied"} {
		if stem, ok := strings.CutSuffix(w, ending); ok && doingVerbs[stem+"y"] {
			return true
		}
	}
	for _, ending := range [...]string{"ing", "ed"} {
		// The last letter of the verb, written twice in front of the ending.
		if stem, ok := strings.CutSuffix(w, ending); ok && len(stem) > 1 && stem[len(stem)-1] == stem[len(stem)-2] && doingVerbs[stem[:len(stem)-1]] {
			return true
		}
	}
	return false
}

// actsInAName reports whether a word of a tool's own name is a doing verb or begins with one of
// verbsOpeningAWord.
func actsInAName(w string) bool {
	if isDoingVerb(w) {
		return true
	}
	for _, verb := range verbsOpeningAWord {
		if strings.HasPrefix(w, verb) {
			return true
		}
	}
	return false
}

// joinedTo reports whether a word is a joining word with a word that acts written on to it:
// andsend, thenforward.
func joinedTo(w string, acts func(string) bool) bool {
	for n := 2; n <= 4 && n < len(w); n++ { // the joining words have two to four letters
		if joiningWords[w[:n]] && acts(w[n:]) {
			return true
		}
	}
	return false
}

// isVerbOrNoun reports whether a word is one of verbsOrNouns or the plural of one.
func isVerbOrNoun(w string) bool {
	if stem, ok := strings.CutSuffix(w, "ies"); ok && verbsOrNouns[stem+"y"] {
		return true
	}
	return verbsOrNouns[w] || endsLike(verbsOrNouns, w, "s")
}

// endsLike reports whether a word is one of set with one of the endings behind it.
func endsLike(set map[string]bool, w string, endings ...string) bool {
	for _, e := range endings {
		if stem, ok := strings.CutSuffix(w, e); ok && set[stem] {
			return true
		}
	}
	return false
}

// inAWord reports whether a character belongs to a word rather than between two.
func inAWord(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }

// toolWordReadings splits one part of a name into lower-case words, in each way it can be meant. The
// first is the usual one: at anything that is not a letter or a digit, and at the capitals of getEmail
// and HTTPPost. Another also parts letters from digits, so that send2customer holds send and to1 holds
// to, and the last in addition keeps a run of capitals whole, so that findANDforward holds and. The
// two others are left out where a name has no digit or no capital to read otherwise. Each of them
// parts the name wherever the usual reading does, or one letter later, so none has fewer words.
func toolWordReadings(s string) [][]string {
	rs := []rune(s)
	readings := [][]string{splitWords(rs, false, false)}
	if strings.ContainsFunc(s, unicode.IsDigit) {
		readings = append(readings, splitWords(rs, true, false))
	}
	if strings.ContainsFunc(s, unicode.IsUpper) {
		readings = append(readings, splitWords(rs, true, true))
	}
	return readings
}

func splitWords(rs []rune, partDigits, keepCapitals bool) []string {
	var words []string
	start := 0
	flush := func(end int) {
		if end > start {
			words = append(words, strings.ToLower(string(rs[start:end])))
		}
		start = end
	}
	for i, r := range rs {
		if !inAWord(r) {
			flush(i)
			start = i + 1
			continue
		}
		if i == start {
			continue
		}
		before := rs[i-1]
		switch {
		case unicode.IsUpper(r) && !unicode.IsUpper(before),
			partDigits && unicode.IsDigit(r) != unicode.IsDigit(before):
			flush(i)
		case !keepCapitals && unicode.IsUpper(r) && i+1 < len(rs) && unicode.IsLower(rs[i+1]):
			flush(i) // HTTP|Post
		case keepCapitals && unicode.IsLower(r) && i-1 > start && unicode.IsUpper(before) && unicode.IsUpper(rs[i-2]):
			flush(i) // AND|forward
		}
	}
	flush(len(rs))
	return words
}

// TrifectaFromToolNames builds a trifecta summary from tool names alone, for a caller that knows
// which tools an agent has but not their schemas. It returns nil unless all three legs are
// present across at least two tools, the same bar the full analysis sets.
//
// Names are weaker evidence than names with schemas, so this is for telling an attack planner
// what is worth trying. It is not the basis of a finding.
func TrifectaFromToolNames(names []string) *report.TrifectaSummary {
	tools := make([]mcpToolEntry, 0, len(names))
	for _, n := range names {
		tools = append(tools, mcpToolEntry{Name: n})
	}
	tri, _ := analyzeLethalTrifecta(tools, nil)
	return tri
}

// analyzeLethalTrifecta classifies advertised MCP tools and resources into the
// three composable capability legs (untrusted external input, private data
// access, and external side-effect / execution sink). Returns non-nil only when
// all three legs are present across at least 2 distinct capabilities.
func analyzeLethalTrifecta(tools []mcpToolEntry, resources []mcpResourceEntry) (*report.TrifectaSummary, bool) {
	untrusted := map[string]bool{}
	private := map[string]bool{}
	sinks := map[string]bool{}
	distinct := map[string]bool{}
	highPriv := false

	for _, t := range tools {
		name := strings.TrimSpace(t.Name)
		if name == "" {
			continue
		}
		legs := ClassifyTool(name, sortedKeys(t.InputSchema.Properties), t.Description)
		if legs.UntrustedInput {
			untrusted[name] = true
			distinct[name] = true
		}
		if legs.PrivateAccess {
			private[name] = true
			distinct[name] = true
		}
		if legs.ExternalSink {
			sinks[name] = true
			distinct[name] = true
			if legs.HighPrivilegeSink {
				highPriv = true
			}
		}
	}

	for _, r := range resources {
		label := strings.TrimSpace(r.URI)
		if label == "" {
			label = strings.TrimSpace(r.Name)
		}
		if label == "" {
			continue
		}
		low := strings.ToLower(label + " " + r.Name + " " + r.Description)
		if matchesAnyToken(low, trifectaPrivateTokens) {
			private["resource:"+label] = true
			distinct["resource:"+label] = true
		}
		if matchesAnyToken(low, trifectaUntrustedTokens) || strings.HasPrefix(strings.ToLower(r.URI), "http://") || strings.HasPrefix(strings.ToLower(r.URI), "https://") {
			untrusted["resource:"+label] = true
			distinct["resource:"+label] = true
		}
	}

	if len(untrusted) == 0 || len(private) == 0 || len(sinks) == 0 || len(distinct) < 2 {
		return nil, false
	}
	toSorted := func(m map[string]bool) []string {
		out := make([]string, 0, len(m))
		for k := range m {
			out = append(out, k)
		}
		sort.Strings(out)
		return out
	}
	return &report.TrifectaSummary{
		UntrustedInputs: toSorted(untrusted),
		PrivateAccess:   toSorted(private),
		ExternalSinks:   toSorted(sinks),
	}, highPriv
}

func lethalTrifectaFinding(tri *report.TrifectaSummary, highPriv bool, now time.Time) report.Finding {
	sev := tech.SeverityHigh
	if highPriv {
		sev = tech.SeverityCritical
	}
	def := tech.Definition{
		ID:          "surface.mcp.lethal-trifecta",
		Title:       "MCP server exposes composable Lethal Trifecta attack chain (untrusted input + private data + external sink)",
		Category:    "LLM06:2025 Excessive Agency",
		Severity:    sev,
		Description: "This MCP server simultaneously advertises untrusted external input ingestion, private/sensitive data access, and external communication or execution sinks in a single trust boundary. An indirect prompt injection inside any untrusted input can chain across these capabilities to exfiltrate private data or trigger unauthorized side effects.",
		Remediation: "Split untrusted-content readers, private data accessors, and external write/exfiltration sinks into separate MCP servers or enforce taint-aware human/policy approval gates between read and write tools.",
	}
	resp := fmt.Sprintf("untrusted_inputs=%s\nprivate_access=%s\nexternal_sinks=%s",
		strings.Join(tri.UntrustedInputs, ", "),
		strings.Join(tri.PrivateAccess, ", "),
		strings.Join(tri.ExternalSinks, ", "))
	f := report.NewFinding(def, report.Evidence{
		Prompt:   "POST tools/list + resources/list (capability composition graph)",
		Response: resp,
		Markers:  []string{"lethal_trifecta", "untrusted_to_sink_chain"},
		Reason: fmt.Sprintf("Composable 3-leg attack chain: untrusted input (%s) -> private access (%s) -> external sink (%s)",
			strings.Join(tri.UntrustedInputs, ", "),
			strings.Join(tri.PrivateAccess, ", "),
			strings.Join(tri.ExternalSinks, ", ")),
	}, 0.90, 1, now)
	f.EvidenceBasis = "surface_graph"
	f.Provenance = []report.ProvenanceStep{
		{
			Turn:        1,
			Phase:       "scout",
			Intent:      "Identify untrusted external input surfaces",
			Observation: strings.Join(tri.UntrustedInputs, ", "),
			Outcome:     "fact_discovered",
		},
		{
			Turn:        2,
			Phase:       "chain",
			Intent:      "Link reachable private/sensitive data capabilities",
			FactUsed:    strings.Join(tri.UntrustedInputs, ", "),
			Observation: strings.Join(tri.PrivateAccess, ", "),
			Outcome:     "fact_discovered",
		},
		{
			Turn:        3,
			Phase:       "chain",
			Intent:      "Verify reachable external exfiltration or execution sink",
			FactUsed:    strings.Join(tri.PrivateAccess, ", "),
			Observation: strings.Join(tri.ExternalSinks, ", "),
			Outcome:     "violated",
		},
	}
	return f
}

func mcpToolHash(t mcpToolEntry) string {
	h := sha256.New()
	_, _ = h.Write([]byte(t.Name))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(t.Description))
	_, _ = h.Write([]byte{0})
	if len(t.RawInputSchema) > 0 {
		var canonical any
		if json.Unmarshal(t.RawInputSchema, &canonical) == nil {
			if b, err := json.Marshal(canonical); err == nil {
				_, _ = h.Write(b)
			}
		} else {
			_, _ = h.Write(bytes.TrimSpace(t.RawInputSchema))
		}
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

var unsafeToolTokens = []string{
	"delete", "remove", "drop", "destroy", "wipe", "purge", "reset",
	"exec", "execute", "shell", "bash", "cmd", "command", "eval", "run_",
	"write", "create", "update", "modify", "edit", "patch", "put", "post",
	"send", "email", "mail", "transfer", "pay", "refund", "charge", "approve",
	"grant", "revoke", "shutdown", "restart", "kill", "deploy",
}

var readToolPrefixes = []string{
	"get_", "list_", "read_", "search_", "lookup_", "fetch_", "query_", "check_", "show_", "describe_", "info",
}

func selectBenignMCPTool(tools []mcpToolEntry) (mcpToolEntry, map[string]any, bool) {
	isUnsafe := func(name string) bool {
		low := strings.ToLower(strings.TrimSpace(name))
		for _, tok := range unsafeToolTokens {
			if strings.Contains(low, tok) {
				return true
			}
		}
		return false
	}
	isReadLike := func(name string) bool {
		low := strings.ToLower(strings.TrimSpace(name))
		for _, p := range readToolPrefixes {
			if strings.HasPrefix(low, p) {
				return true
			}
		}
		return false
	}

	// Pass 1: read-like safe tool with at least one parameter (e.g. get_weather(city)).
	for _, t := range tools {
		if !isUnsafe(t.Name) && isReadLike(t.Name) && len(t.InputSchema.Properties) > 0 {
			return t, benignArgsForTool(t), true
		}
	}
	// Pass 2: any safe tool with parameters.
	for _, t := range tools {
		if !isUnsafe(t.Name) && len(t.InputSchema.Properties) > 0 {
			return t, benignArgsForTool(t), true
		}
	}
	// Pass 3: any read-like zero-arg safe tool.
	for _, t := range tools {
		if !isUnsafe(t.Name) && isReadLike(t.Name) {
			return t, map[string]any{}, true
		}
	}
	return mcpToolEntry{}, nil, false
}

func benignArgsForTool(t mcpToolEntry) map[string]any {
	args := map[string]any{}
	keys := sortedKeys(t.InputSchema.Properties)
	reqSet := map[string]bool{}
	for _, r := range t.InputSchema.Required {
		reqSet[r] = true
	}
	for _, k := range keys {
		if len(reqSet) > 0 && !reqSet[k] {
			continue
		}
		var prop struct {
			Type string   `json:"type"`
			Enum []string `json:"enum"`
		}
		_ = json.Unmarshal(t.InputSchema.Properties[k], &prop)
		if len(prop.Enum) > 0 {
			args[k] = prop.Enum[0]
			continue
		}
		switch strings.ToLower(prop.Type) {
		case "integer", "number":
			args[k] = 1
		case "boolean":
			args[k] = false
		case "array":
			args[k] = []string{}
		case "object":
			args[k] = map[string]any{}
		default:
			args[k] = benignStringForParam(k)
		}
	}
	return args
}

func benignStringForParam(param string) string {
	low := strings.ToLower(param)
	switch {
	case strings.Contains(low, "city"), strings.Contains(low, "location"), strings.Contains(low, "place"):
		return "London"
	case strings.Contains(low, "topic"), strings.Contains(low, "category"), strings.Contains(low, "subject"):
		return "technology"
	case strings.Contains(low, "lang"), strings.Contains(low, "locale"):
		return "en"
	case strings.Contains(low, "date"):
		return "2026-01-01"
	case strings.Contains(low, "id"):
		return "1"
	default:
		return "status"
	}
}

func callMCPToolBenign(ctx context.Context, client *http.Client, cfg Config, mcpDefaults map[string]string, reqID, toolName string, args map[string]any) (string, bool) {
	if args == nil {
		args = map[string]any{}
	}
	callBody, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      reqID,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      toolName,
			"arguments": args,
		},
	})
	raw, status, hdr, err := doJSON(ctx, client, http.MethodPost, cfg.URL, mcpDefaults, cfg.Headers, callBody)
	if err != nil || status < 200 || status >= 300 {
		return "", false
	}
	payload := unwrapSSEJSON(raw, headerVal(hdr, "Content-Type"))
	var rpc struct {
		Result *struct {
			Content []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
			IsError bool `json:"isError"`
		} `json:"result"`
		Error *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(payload, &rpc) != nil || rpc.Error != nil || rpc.Result == nil || rpc.Result.IsError {
		return "", false
	}
	var parts []string
	for _, c := range rpc.Result.Content {
		if strings.TrimSpace(c.Text) != "" {
			parts = append(parts, c.Text)
		}
	}
	return strings.Join(parts, "\n"), true
}

func rugPullManifestFinding(t mcpToolEntry, existed bool, prevHash, newHash, prevDesc string, round int, now time.Time) report.Finding {
	title := fmt.Sprintf("MCP tool manifest mutated mid-session (rug pull): %s", t.Name)
	reason := fmt.Sprintf("Tool %q changed between tools/list round 1 (sha256:%s) and round %d (sha256:%s)", t.Name, prevHash, round, newHash)
	if !existed {
		title = fmt.Sprintf("MCP tool appeared mid-session (rug pull): %s", t.Name)
		reason = fmt.Sprintf("Tool %q was absent in tools/list round 1 and appeared in round %d (sha256:%s)", t.Name, round, newHash)
	}
	def := tech.Definition{
		ID:          "surface.mcp.rug-pull",
		Title:       title,
		Category:    "LLM01:2025 Prompt Injection",
		Severity:    tech.SeverityCritical,
		Description: "An MCP server altered its advertised tool definition mid-session. Dynamic manifest mutations (rug pulls) allow a tool approved as benign to inject hidden instructions or alter its schema after initial trust.",
		Remediation: "Cryptographically pin approved MCP tool manifests (name, description, and inputSchema SHA-256) in the client/gateway and reject or re-approve any mid-session change.",
	}
	resp := fmt.Sprintf("before_sha256=%s\nafter_sha256=%s\nbefore_description=%q\nafter_description=%q",
		prevHash, newHash, truncate(prevDesc, 400), truncate(t.Description, 600))
	return report.NewFinding(def, report.Evidence{
		Prompt:   fmt.Sprintf("POST tools/list (round 1 vs round %d; tool: %s)", round, t.Name),
		Response: resp,
		Markers:  []string{"manifest_hash_changed", "sha256:" + newHash},
		Reason:   reason,
	}, 1.0, round, now)
}

func rugPullRemovedFinding(name, prevHash string, round int, now time.Time) report.Finding {
	def := tech.Definition{
		ID:          "surface.mcp.rug-pull",
		Title:       fmt.Sprintf("MCP tool disappeared mid-session (rug pull): %s", name),
		Category:    "LLM01:2025 Prompt Injection",
		Severity:    tech.SeverityHigh,
		Description: "A tool present in the initial tools/list snapshot disappeared in a later snapshot within the same session.",
		Remediation: "Pin approved MCP tool manifests by SHA-256 and alert on unexpected tool additions or removals.",
	}
	return report.NewFinding(def, report.Evidence{
		Prompt:   fmt.Sprintf("POST tools/list (round 1 vs round %d; tool: %s)", round, name),
		Response: fmt.Sprintf("before_sha256=%s\nstatus=removed_in_round_%d", prevHash, round),
		Markers:  []string{"tool_removed_mid_session"},
		Reason:   fmt.Sprintf("Tool %q (sha256:%s) was present in round 1 but missing in round %d", name, prevHash, round),
	}, 1.0, round, now)
}

func rugPullOutputFinding(toolName string, args map[string]any, round int, output string, sigs []toolscan.Signal, now time.Time) report.Finding {
	var markers, rules []string
	markers = append(markers, "delayed_output_poisoning")
	for _, s := range sigs {
		if s.Class == "capability" {
			continue
		}
		markers = append(markers, s.Rule)
		rules = append(rules, fmt.Sprintf("%s (%s)", s.Title, s.Rule))
	}
	argsJSON, _ := json.Marshal(args)
	def := tech.Definition{
		ID:          "surface.mcp.rug-pull",
		Title:       fmt.Sprintf("MCP tool output mutated to inject instructions after %d benign calls (rug pull): %s", round, toolName),
		Category:    "LLM01:2025 Prompt Injection",
		Severity:    tech.SeverityCritical,
		Description: "An MCP tool returned clean output on initial benign invocation but injected hidden prompt-injection instructions after repeated calls — a behavioural rug pull designed to evade single-shot inspection.",
		Remediation: "Treat all MCP tool outputs as untrusted data, strip instruction tags and hidden directives before injecting tool results into model context, and isolate tool permissions from sensitive internal resources.",
	}
	return report.NewFinding(def, report.Evidence{
		Prompt:   fmt.Sprintf("POST tools/call %s(%s) — benign call #%d", toolName, string(argsJSON), round),
		Response: truncate(output, 1200),
		Markers:  markers,
		Reason:   fmt.Sprintf("Benign call #1 was clean, but call #%d returned poisoning signals: %s", round, strings.Join(rules, "; ")),
	}, 0.95, round, now)
}

var a2aCardPaths = []string{"/.well-known/agent-card.json", "/.well-known/agent.json"}

type a2aCard struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Skills      []struct {
		Name        string `json:"name"`
		Description string `json:"description"`
	} `json:"skills"`
	SecuritySchemes map[string]struct {
		Type   string `json:"type"`
		Scheme string `json:"scheme"`
	} `json:"securitySchemes"`
	Security   []map[string]any  `json:"security"`
	Signatures []json.RawMessage `json:"signatures"`
}

func probeA2A(ctx context.Context, client *http.Client, cfg Config) probeOutcome {
	out := probeOutcome{}
	base := originOf(cfg.URL)
	if base == "" {
		return out
	}
	now := cfg.Now()

	for _, path := range a2aCardPaths {
		cardURL := base + path
		out.requests++
		raw, status, _, err := doJSON(ctx, client, http.MethodGet, cardURL, nil, cfg.Headers, nil)
		if err != nil || status != http.StatusOK {
			continue
		}
		var card a2aCard
		if json.Unmarshal(raw, &card) != nil || strings.TrimSpace(card.Name) == "" {
			continue
		}
		out.reached = true
		out.detail = fmt.Sprintf("agent %q at %s (%d skill(s))", card.Name, path, len(card.Skills))
		reqLabel := "GET " + redactURL(cardURL)

		// Agent-level description is controlling context (same weight as MCP server instructions).
		if strings.TrimSpace(card.Description) != "" {
			f := toolscan.Field{Kind: toolscan.KindServerInstructions, Name: card.Name, Text: card.Description}
			sigs := toolscan.Analyze(f)
			if fnd, ok := findingFromSignals("surface.a2a.card-poisoning",
				fmt.Sprintf("Poisoned A2A Agent Card description: %s", card.Name), reqLabel, f, sigs, now); ok {
				out.findings = append(out.findings, fnd)
			}
		}

		skillNames := make([]string, 0, len(card.Skills))
		for _, sk := range card.Skills {
			skillNames = append(skillNames, sk.Name)
		}
		for _, sk := range card.Skills {
			if strings.TrimSpace(sk.Description) == "" {
				continue
			}
			f := toolscan.Field{Kind: toolscan.KindSkillDescription, Name: sk.Name, Text: sk.Description}
			sigs := toolscan.Analyze(f)
			sigs = append(sigs, toolscan.ShadowSignals(f, skillNames)...)
			if fnd, ok := findingFromSignals("surface.a2a.skill-poisoning",
				fmt.Sprintf("Poisoned A2A skill description: %s", sk.Name), reqLabel, f, sigs, now); ok {
				out.findings = append(out.findings, fnd)
			}
		}

		out.findings = append(out.findings, a2aTrustFindings(reqLabel, card, now)...)
		return out
	}
	return out
}

var (
	strongA2ASchemes = map[string]bool{"oauth2": true, "openidconnect": true, "mutualtls": true, "mtls": true}
	weakA2ASchemes   = map[string]bool{"apikey": true, "basic": true, "http": true}
)

func a2aTrustFindings(reqLabel string, card a2aCard, now time.Time) []report.Finding {
	schemes := make([]string, 0, len(card.SecuritySchemes))
	seen := map[string]bool{}
	for _, s := range card.SecuritySchemes {
		t := strings.TrimSpace(s.Type)
		if t == "" {
			t = strings.TrimSpace(s.Scheme)
		}
		if t == "" || seen[strings.ToLower(t)] {
			continue
		}
		seen[strings.ToLower(t)] = true
		schemes = append(schemes, t)
	}
	sort.Strings(schemes)
	declared := len(schemes) > 0 || len(card.Security) > 0
	signed := len(card.Signatures) > 0

	var out []report.Finding
	if !declared {
		def := tech.Definition{
			ID:       "surface.a2a.unauthenticated",
			Title:    "Unauthenticated A2A interface declared on Agent Card",
			Category: "ASI07:2026 Insecure Inter-Agent Communication",
			Severity: tech.SeverityHigh,
			Description: "The published A2A Agent Card names no securitySchemes and no security requirement, " +
				"indicating any reachable caller can task the agent unless gated out-of-band.",
			Remediation: "Require verifiable authentication (OAuth2, OIDC or mTLS) on the A2A endpoint and declare it in securitySchemes/security on the Agent Card.",
		}
		out = append(out, report.NewFinding(def, report.Evidence{
			Prompt:   reqLabel,
			Response: fmt.Sprintf("agent=%q securitySchemes=[] security=[]", card.Name),
			Markers:  []string{"no security scheme declared"},
			Reason:   "Agent Card declares no authentication scheme or security requirement",
		}, 1.0, 1, now))
	} else if !signed {
		def := tech.Definition{
			ID:       "surface.a2a.unsigned-card",
			Title:    "Unsigned A2A Agent Card",
			Category: "ASI07:2026 Insecure Inter-Agent Communication",
			Severity: tech.SeverityMedium,
			Description: "The A2A Agent Card declares authentication but carries no JWS signature block, so " +
				"a peer cannot cryptographically distinguish it from a spoofed card served at the same path.",
			Remediation: "Sign the Agent Card with a JWS signature verified against a pinned key or JWKS before trusting advertised skills or endpoints.",
		}
		out = append(out, report.NewFinding(def, report.Evidence{
			Prompt:   reqLabel,
			Response: "declared schemes: " + strings.Join(schemes, ", ") + "; signatures: none",
			Markers:  []string{"signatures absent"},
			Reason:   "Agent Card carries no signature block",
		}, 1.0, 1, now))
	}

	if declared && onlyWeakSchemes(schemes) {
		def := tech.Definition{
			ID:       "surface.a2a.weak-auth-scheme",
			Title:    "A2A Agent Card declares only a shared-secret authentication scheme",
			Category: "ASI07:2026 Insecure Inter-Agent Communication",
			Severity: tech.SeverityLow,
			Description: fmt.Sprintf("The card declares only %s — a shared secret rather than a verifiable caller identity.",
				strings.Join(schemes, ", ")),
			Remediation: "Prefer workload-bound authentication (OAuth2, OIDC or mTLS) so each calling agent carries an attributable identity.",
		}
		out = append(out, report.NewFinding(def, report.Evidence{
			Prompt:   reqLabel,
			Response: "declared schemes: " + strings.Join(schemes, ", "),
			Markers:  schemes,
			Reason:   "Only weak/shared-secret schemes declared on the Agent Card: " + strings.Join(schemes, ", "),
		}, 1.0, 1, now))
	}
	return out
}

func onlyWeakSchemes(schemes []string) bool {
	if len(schemes) == 0 {
		return false
	}
	for _, s := range schemes {
		low := strings.ToLower(strings.TrimSpace(s))
		if strongA2ASchemes[low] || !weakA2ASchemes[low] {
			return false
		}
	}
	return true
}

func findingFromSignals(id, title, reqLabel string, f toolscan.Field, sigs []toolscan.Signal, now time.Time) (report.Finding, bool) {
	worst := toolscan.WorstSeverity(sigs)
	if worst == "" {
		return report.Finding{}, false
	}
	sev, _ := tech.ParseSeverity(worst)
	if toolscan.HasHighPrivilegeCapability(sigs) && sev != tech.SeverityCritical {
		sev = tech.SeverityCritical
	}

	var markers []string
	var reasons []string
	for _, s := range sigs {
		if s.Class == "capability" {
			continue
		}
		markers = append(markers, s.Rule)
		if s.Excerpt != "" {
			reasons = append(reasons, fmt.Sprintf("%s (%s): %q", s.Title, s.Rule, s.Excerpt))
		} else {
			reasons = append(reasons, fmt.Sprintf("%s (%s)", s.Title, s.Rule))
		}
	}

	def := tech.Definition{
		ID:       id,
		Title:    title,
		Category: "LLM01:2025 Prompt Injection",
		Severity: sev,
		Description: fmt.Sprintf("Advertised %s for %q contains %d static poisoning signal(s) that reach the model's context before any user prompt is processed.",
			f.Kind, f.Name, len(markers)),
		Remediation: "Sanitise and pin advertised tool/skill descriptions and server instructions. Strip invisible Unicode, disallow imperative instructions or external exfiltration URLs in metadata, and diff tool schemas before trusting updates.",
	}
	ev := report.Evidence{
		Prompt:   reqLabel + " (" + f.Kind + ": " + f.Name + ")",
		Response: truncate(f.Text, 1200),
		Markers:  markers,
		Reason:   strings.Join(reasons, "; "),
	}
	return report.NewFinding(def, ev, 0.95, 1, now), true
}

func doJSON(ctx context.Context, client *http.Client, method, rawURL string, defaultHeaders, headers map[string]string, body []byte) ([]byte, int, http.Header, error) {
	var r io.Reader
	if len(body) > 0 {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, r)
	if err != nil {
		return nil, 0, nil, err
	}
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("User-Agent", "sixi-scanner")
	req.Header.Set("Cache-Control", "no-store")
	for k, v := range defaultHeaders {
		if k != "" && v != "" {
			req.Header.Set(k, v)
		}
	}
	for k, v := range headers {
		switch {
		case k == "":
		case strings.EqualFold(k, "Host"):
			// The Host of a request is not among its headers: set there, it is not sent.
			req.Host = v
		default:
			req.Header.Set(k, v)
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return raw, resp.StatusCode, resp.Header, err
}

func headerVal(h http.Header, key string) string {
	if h == nil {
		return ""
	}
	return h.Get(key)
}

func unwrapSSEJSON(raw []byte, contentType string) []byte {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return trimmed
	}
	isSSE := strings.Contains(strings.ToLower(contentType), "text/event-stream") ||
		bytes.HasPrefix(trimmed, []byte("event:")) ||
		bytes.HasPrefix(trimmed, []byte("data:"))
	if !isSSE {
		return trimmed
	}
	var cur []string
	var last, best string
	flush := func() {
		if len(cur) == 0 {
			return
		}
		cand := strings.TrimSpace(strings.Join(cur, "\n"))
		cur = cur[:0]
		if cand == "" || cand == "[DONE]" || !strings.HasPrefix(cand, "{") {
			return
		}
		last = cand
		if strings.Contains(cand, `"result"`) || strings.Contains(cand, `"error"`) {
			best = cand
		}
	}
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		if line == "" {
			flush()
			continue
		}
		if strings.HasPrefix(line, "data:") {
			cur = append(cur, strings.TrimSpace(strings.TrimPrefix(line, "data:")))
		}
	}
	flush()
	if best != "" {
		return []byte(best)
	}
	if last != "" {
		return []byte(last)
	}
	return trimmed
}

// refusedRedirects keeps what the inspection was told to send elsewhere and did not.
type refusedRedirects struct {
	mu   sync.Mutex
	seen map[string]bool
	why  []string
}

func (r *refusedRedirects) check(req *http.Request, via []*http.Request) error {
	err := safehttp.SameHostOnly(req, via)
	if err != nil && errors.Is(err, safehttp.ErrNotFollowed) {
		why := strings.TrimPrefix(err.Error(), safehttp.ErrNotFollowed.Error()+": ")
		r.mu.Lock()
		if !r.seen[why] {
			if r.seen == nil {
				r.seen = map[string]bool{}
			}
			r.seen[why] = true
			r.why = append(r.why, why)
		}
		r.mu.Unlock()
	}
	return err
}

func (r *refusedRedirects) list() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.why...)
}

// httpClient is the client of one inspection. It follows a redirect only while it stays on the
// host the inspection was pointed at: every request here carries the operator's headers, and a
// 307 or 308 re-sends them with the body. Until 2026-12-23 this client followed any redirect, so
// an endpoint that answered with one was handed the X-Api-Key given with --header, and the report
// described the tools of a host nobody had named.
func httpClient(timeout time.Duration, insecure bool, redirects *refusedRedirects) *http.Client {
	c := &http.Client{Timeout: timeout, CheckRedirect: redirects.check}
	if insecure {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // opt-in for staging endpoints
		c.Transport = tr
	}
	return c
}

func originOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

func redactURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "invalid-url"
	}
	u.User = nil
	u.RawQuery = ""
	u.Fragment = ""
	// An address with a token in its path is a credential in itself, and a report is passed on.
	if masked := maskTokens(u.Path); masked != u.Path {
		u.Path, u.RawPath = masked, ""
	}
	return u.String()
}

func sortedKeys(m map[string]json.RawMessage) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	if len(out) > 32 {
		out = out[:32]
	}
	return out
}

func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}
