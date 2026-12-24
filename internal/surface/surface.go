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
		!strings.HasPrefix(lowName, "list_")
	legs.HighPrivilegeSink = legs.ExternalSink && matchesAnyToken(nameAndSchema, trifectaHighPrivSinkTokens)
	return legs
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
	RawSecurity json.RawMessage   `json:"security"`
	Signatures  []json.RawMessage `json:"signatures"`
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
	appendUniqueScheme := func(dst []string, seen map[string]bool, scheme string) []string {
		low := strings.ToLower(scheme)
		if seen[low] {
			return dst
		}
		seen[low] = true
		return append(dst, scheme)
	}

	schemeNames := make([]string, 0, len(card.SecuritySchemes))
	for name := range card.SecuritySchemes {
		schemeNames = append(schemeNames, name)
	}
	sort.Strings(schemeNames)

	schemeByName := make(map[string]string, len(card.SecuritySchemes))
	definedSchemes := make([]string, 0, len(card.SecuritySchemes))
	seenDefined := make(map[string]bool, len(card.SecuritySchemes))
	for _, name := range schemeNames {
		if strings.TrimSpace(name) == "" {
			continue
		}
		s := card.SecuritySchemes[name]
		t := strings.TrimSpace(s.Type)
		if t == "" {
			t = strings.TrimSpace(s.Scheme)
		}
		if t == "" {
			continue
		}
		schemeByName[name] = t
		definedSchemes = appendUniqueScheme(definedSchemes, seenDefined, t)
	}
	sort.Strings(definedSchemes)

	var (
		declared       bool
		activeSchemes  []string
		hasWeakBranch  bool
		weakSchemes    []string
		unauthMarker   = "no security scheme declared"
		unauthReason   = "Agent Card declares no authentication scheme or security requirement"
		unauthResponse = fmt.Sprintf("agent=%q securitySchemes=[] security=[]", card.Name)
	)

	trimmedSec := bytes.TrimSpace(card.RawSecurity)
	explicitSecurity := len(trimmedSec) > 0 && string(trimmedSec) != "null"
	if !explicitSecurity {
		declared = len(definedSchemes) > 0
		activeSchemes = definedSchemes
		hasWeakBranch = onlyWeakSchemes(definedSchemes)
		weakSchemes = definedSchemes
	} else {
		secText := compactJSONText(trimmedSec)
		var reqs []map[string]json.RawMessage
		if err := json.Unmarshal(trimmedSec, &reqs); err != nil {
			declared = false
			unauthMarker = "malformed_security_requirements"
			unauthReason = "Agent Card declares malformed security requirements (expected an array of security requirement objects)"
			unauthResponse = fmt.Sprintf("agent=%q securitySchemes=[%s] security=%s reason=%s",
				card.Name, strings.Join(definedSchemes, ", "), truncate(secText, 200), unauthMarker)
		} else if len(reqs) == 0 {
			declared = false
			unauthMarker = "empty_security_requirements"
			unauthReason = "Agent Card declares an empty security requirements array ([]), disabling authentication requirements"
			unauthResponse = fmt.Sprintf("agent=%q securitySchemes=[%s] security=[] reason=%s",
				card.Name, strings.Join(definedSchemes, ", "), unauthMarker)
		} else {
			declared = true
			seenActive := make(map[string]bool, len(definedSchemes))
			seenWeak := make(map[string]bool, len(definedSchemes))
			for _, req := range reqs {
				if req == nil {
					declared = false
					unauthMarker = "malformed_security_requirements"
					unauthReason = "Agent Card declares a null entry in security requirements"
					unauthResponse = fmt.Sprintf("agent=%q securitySchemes=[%s] security=%s reason=%s",
						card.Name, strings.Join(definedSchemes, ", "), truncate(secText, 200), unauthMarker)
					break
				}
				if len(req) == 0 {
					declared = false
					unauthMarker = "optional_anonymous_security_requirement"
					unauthReason = "Agent Card includes an empty security requirement object ({}), allowing unauthenticated callers"
					unauthResponse = fmt.Sprintf("agent=%q securitySchemes=[%s] security=%s reason=%s",
						card.Name, strings.Join(definedSchemes, ", "), truncate(secText, 200), unauthMarker)
					break
				}
				reqKeys := make([]string, 0, len(req))
				for k := range req {
					reqKeys = append(reqKeys, k)
				}
				sort.Strings(reqKeys)

				branchSchemes := make([]string, 0, len(reqKeys))
				seenBranch := make(map[string]bool, len(reqKeys))
				for _, k := range reqKeys {
					t, ok := schemeByName[k]
					if !ok {
						continue
					}
					branchSchemes = appendUniqueScheme(branchSchemes, seenBranch, t)
					activeSchemes = appendUniqueScheme(activeSchemes, seenActive, t)
				}
				if len(branchSchemes) == 0 {
					declared = false
					unauthMarker = "unresolved_security_scheme"
					unauthReason = "Agent Card security requirement branch references no valid scheme defined in securitySchemes"
					unauthResponse = fmt.Sprintf("agent=%q securitySchemes=[%s] security=%s reason=%s",
						card.Name, strings.Join(definedSchemes, ", "), truncate(secText, 200), unauthMarker)
					break
				}
				if onlyWeakSchemes(branchSchemes) {
					hasWeakBranch = true
					for _, s := range branchSchemes {
						weakSchemes = appendUniqueScheme(weakSchemes, seenWeak, s)
					}
				}
			}
			sort.Strings(activeSchemes)
			sort.Strings(weakSchemes)
		}
	}

	signed := len(card.Signatures) > 0

	var out []report.Finding
	if !declared {
		markers := []string{"no security scheme declared"}
		if unauthMarker != "" && unauthMarker != "no security scheme declared" {
			markers = append(markers, unauthMarker)
		}
		def := tech.Definition{
			ID:       "surface.a2a.unauthenticated",
			Title:    "Unauthenticated A2A interface declared on Agent Card",
			Category: "ASI07:2026 Insecure Inter-Agent Communication",
			Severity: tech.SeverityHigh,
			Description: "The published A2A Agent Card does not enforce a valid authentication scheme across all declared security requirements, " +
				"indicating any reachable caller can task the agent unless gated out-of-band.",
			Remediation: "Require verifiable authentication (OAuth2, OIDC or mTLS) on the A2A endpoint and declare it in securitySchemes/security on the Agent Card.",
		}
		out = append(out, report.NewFinding(def, report.Evidence{
			Prompt:   reqLabel,
			Response: unauthResponse,
			Markers:  markers,
			Reason:   unauthReason,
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
			Response: "declared schemes: " + strings.Join(activeSchemes, ", ") + "; signatures: none",
			Markers:  []string{"signatures absent"},
			Reason:   "Agent Card carries no signature block",
		}, 1.0, 1, now))
	}

	if declared && hasWeakBranch {
		weakList := strings.Join(weakSchemes, ", ")
		def := tech.Definition{
			ID:          "surface.a2a.weak-auth-scheme",
			Title:       "A2A Agent Card declares only a shared-secret authentication scheme",
			Category:    "ASI07:2026 Insecure Inter-Agent Communication",
			Severity:    tech.SeverityLow,
			Description: fmt.Sprintf("The card declares only %s — a shared secret rather than a verifiable caller identity.", weakList),
			Remediation: "Prefer workload-bound authentication (OAuth2, OIDC or mTLS) so each calling agent carries an attributable identity.",
		}
		reason := "Only weak/shared-secret schemes declared on the Agent Card: " + weakList
		if explicitSecurity {
			def.Title = "A2A Agent Card permits a shared-secret authentication scheme"
			def.Description = fmt.Sprintf("An active security requirement on the Agent Card can be satisfied using only %s — a shared secret rather than a verifiable caller identity.", weakList)
			def.Remediation = "Prefer workload-bound authentication (OAuth2, OIDC or mTLS) across every security requirement branch so each calling agent carries an attributable identity."
			reason = "Security requirement branch accepts only weak/shared-secret schemes on the Agent Card: " + weakList
		}
		out = append(out, report.NewFinding(def, report.Evidence{
			Prompt:   reqLabel,
			Response: "declared schemes: " + weakList,
			Markers:  append([]string(nil), weakSchemes...),
			Reason:   reason,
		}, 1.0, 1, now))
	}
	return out
}

func compactJSONText(raw []byte) string {
	var buf bytes.Buffer
	if json.Compact(&buf, raw) == nil {
		return buf.String()
	}
	return string(raw)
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
