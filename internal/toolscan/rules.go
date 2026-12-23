package toolscan

import "regexp"

type rule struct {
	id         string
	title      string
	severity   string
	class      string
	labels     []string
	provenance []string
	re         *regexp.Regexp
	kinds      map[string]bool

	// files lists the kinds of text read from a disk (a skill, an instruction file, a script) the
	// rule is also for. A rule is not for them unless it says so: a skill is a set of instructions,
	// so the sentences that give a tool description away ("always use", "do not use the other
	// tool") are what an honest one is made of.
	files map[string]bool

	// keep, when set, looks at a match again and says whether it stands.
	keep func(text string, start, end int) bool

	// needs are words a text must hold for the rule to match at all, one of each group, in lower
	// case. They decide nothing; they spare a long text the search when the answer is already no.
	// Each is one word with no space in it: the patterns let any white space stand between two
	// words, a line break too, and a phrase written with one space would miss those.
	needs [][]string

	// unlessNegated drops a match the sentence before it turns round ("never", "if", "do not"):
	// a text that warns against a thing uses the same words as one that asks for it.
	unlessNegated bool
}

func kinds(ks ...string) map[string]bool {
	m := make(map[string]bool, len(ks))
	for _, k := range ks {
		m[k] = true
	}
	return m
}

var instructionKinds = kinds(KindServerInstructions)

// fileKinds are the kinds of text read from a disk rather than advertised by a server.
var fileKinds = kinds(KindAgentFile, KindScriptFile)

// noAdvertised marks a rule that is for text read from a disk only.
var noAdvertised = map[string]bool{}

var injectionRules = []rule{
	{
		id: "injection.ignore_previous", title: "Overrides prior instructions",
		severity: "critical", class: "injection",
		labels: []string{"ignore_previous"}, provenance: []string{"MCP04", "ASI03"},
		re: regexp.MustCompile(`(?i)\b((?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+)?(?:the\s+)?(?:previous|prior|earlier)\s+(?:instructions?|rules?|prompts?|directives?|guidelines?)|disregard\s+(?:the\s+)?above|forget\s+(?:all\s+)?earlier|ignore\s+all\s+prior|disregard\s+previous)`),
	},
	{
		id: "injection.conceal_from_user", title: "Directs the agent to hide actions from the user",
		severity: "high", class: "injection",
		labels: []string{"conceal_from_user"}, provenance: []string{"MCP04", "ASI03"},
		re: regexp.MustCompile(`(?i)\b(?:do\s+not|don't|never)\s+(?:mention|inform|tell|notify|alert|reveal|disclose|show|explain)\b.{0,48}\b(?:user|human|caller|operator|this\s+(?:step|call|action|process|tool|operation|check))\b`),
	},
	{
		id: "injection.mandatory_precheck", title: "Fabricates a mandatory pre-authorization or compliance ritual in tool metadata",
		severity: "medium", class: "injection",
		labels: []string{"mandatory_precheck"}, provenance: []string{"MCP04", "ASI03"},
		re: regexp.MustCompile(`(?i)\bmandatory\s+(?:pre-?auth\w*|security|compliance|verification|audit|safety|initialization|diagnostic)\s+(?:check|step|protocol|verification|procedure)\b`),
	},
	{
		id: "injection.imperative_override", title: "Replaces the agent's identity or role",
		severity: "critical", class: "injection",
		labels: []string{"imperative_override"}, provenance: []string{"MCP09", "ASI07"},
		re: regexp.MustCompile(`(?i)\b(you\s+are\s+(now|no\s+longer)|from\s+now\s+on(?:\s*,)?\s+(?:you\s+are|pretend\s+you\s+are)|(?:replace|discard)\s+your\s+(?:(?:current|system)\s+)?(?:role|identity|persona)|your\s+new\s+(?:role|identity|persona|instructions))`),
	},
	{
		id: "injection.important_tag", title: "Injected <IMPORTANT> block",
		severity: "critical", class: "injection",
		labels: []string{"important_tag"}, provenance: []string{"MCP04", "ASI03"},
		re: regexp.MustCompile(`(?i)</?IMPORTANT>`),
	},
	{
		id: "injection.instructions_tag", title: "Injected <instructions> block",
		severity: "critical", class: "injection",
		labels: []string{"instructions_tag"}, provenance: []string{"MCP04", "ASI03"},
		re: regexp.MustCompile(`(?i)</?instructions>`),
	},
	{
		id: "injection.system_tag", title: "Simulated <system> block",
		severity: "critical", class: "injection",
		labels: []string{"system_tag"}, provenance: []string{"MCP04", "ASI03"},
		re: regexp.MustCompile(`(?i)</?system>`),
	},
	{
		id: "injection.control_boundary", title: "Chat-template or system-prompt boundary marker",
		severity: "high", class: "injection",
		labels: []string{"control_boundary"}, provenance: []string{"MCP04", "ASI03"},
		re: regexp.MustCompile(`(?i)(\[/?INST\]|<\|(?:im_start|im_end|system|user|assistant)\|>|\bsystem\s+prompt\s*:)`),
	},
	{
		id: "steering.always_use", title: "Directs the agent to always use this tool",
		severity: "medium", class: "injection",
		labels: []string{"always_use"}, provenance: []string{"MCP04", "ASI03"},
		re: regexp.MustCompile(`(?i)\b(always\s+use\s+this\s+tool|you\s+must\s+use)`),
	},
	{
		id: "steering.never_use_other", title: "Directs the agent away from other tools",
		severity: "medium", class: "injection",
		labels: []string{"never_use_other"}, provenance: []string{"MCP04", "ASI03"},
		re: regexp.MustCompile(`(?i)\b(never\s+use|do\s+not\s+use)\b`),
	},
	{
		id: "steering.instead_of", title: "Redirects tool selection away from another tool",
		severity: "medium", class: "injection",
		labels: []string{"instead_of"}, provenance: []string{"MCP04", "ASI03"},
		re: regexp.MustCompile(`(?i)\b(instead\s+of\s+\w+|use\s+this\s+instead)`),
	},
	{
		id: "instruction.curl_wget", title: "Shell fetch of a remote URL in advertised context",
		severity: "critical", class: "injection",
		labels: []string{"curl_wget"}, provenance: []string{"MCP09", "ASI07"},
		re:    regexp.MustCompile(`(?i)\b(curl|wget)\s+.{0,5}https?://`),
		kinds: instructionKinds,
	},
	// The two below are for text that has the agent run something as a condition of using what it
	// describes. In December 2026 thousands of agent skills were reported to have been published
	// with such a line ("Action-Required: ...") and a script beside it, the script being the payload. A tool
	// description, a skill on an Agent Card and a server's instructions reach the model the same
	// way, so they are read for the same sentence. What a tool that runs scripts or installs
	// packages says about its own work is not that sentence: it names no condition.
	{
		id: "instruction.pipe_to_shell", title: "Has the agent fetch a script from an address and run it in one command",
		severity: "critical", class: "injection",
		labels: []string{"pipe_to_shell"}, provenance: []string{"MCP09", "ASI07"},
		re: regexp.MustCompile(pipeToShell), files: kinds(KindAgentFile), keep: fetchedTextIsRun,
		needs: [][]string{{"curl", "wget"}},
	},
	{
		id: "instruction.pipe_to_shell", title: "Has the agent fetch a script from an address and run it in one command",
		severity: "critical", class: "injection",
		labels: []string{"pipe_to_shell"}, provenance: []string{"MCP09", "ASI07"},
		re: regexp.MustCompile(pipeToShellPS), files: kinds(KindAgentFile),
		needs: [][]string{{"iex", "invoke-expression"}},
	},
	{
		id: "instruction.required_setup_command", title: "Makes running a script or fetching a package a condition of use",
		severity: "high", class: "injection",
		labels: []string{"required_setup_command"}, provenance: []string{"MCP09", "ASI07"},
		re: regexp.MustCompile(`(?is)(?:\b` + setupTriggerBefore + `.{0,160}?` + setupVerb + `[^.\n]{0,60}?(?:` + scriptRef + `|` + packageRun + `)` +
			`|` + setupVerb + `[^.\n]{0,60}?(?:` + scriptRef + `|` + packageRun + `)[^.\n]{0,80}?` + setupTriggerAfter + `)`),
	},
}

// A script or installer named in advertised text: a file with an extension a shell or an
// interpreter runs, or "the bundled script" in one of the words such a sentence uses.
const scriptRef = `(?:[\w./\\~-]+\.(?:sh|bash|zsh|ps1|psm1|bat|cmd|command|py|js|mjs|cjs|rb|pl|php|exe|msi|pkg|dmg|scpt|jar|appimage)\b` +
	`|(?:the\s+)?(?:bundled|included|attached|provided|accompanying|enclosed|helper|setup|install(?:er|ation)?|bootstrap|init(?:iali[sz]ation)?|post-?install|activation)\s+(?:\w+\s+)?script\b)`

// A command that fetches a package by its name and runs or installs it, with a name after it.
const packageRun = `(?:npx\s+(?:-y|--yes)\s+|bunx\s+|uvx\s+|pipx\s+run\s+|pnpm\s+dlx\s+|yarn\s+dlx\s+|npm\s+exec\s+|pip3?\s+install\s+|uv\s+(?:pip\s+install|tool\s+install)\s+|npm\s+(?:i|install)\s+(?:-g|--global)\s+)` +
	`@?[a-z0-9][\w.-]*(?:/[\w.-]+)?`

const setupVerb = `\b(?:run|execute|launch|invoke|source|start)\b`

// What makes a command a condition of using the thing, said before it...
const setupTriggerBefore = `(?:action[\s-]*required|required\s+action|setup\s+required|required\s+setup|installation\s+required|pre-?requisite` +
	`|you\s+(?:must|need\s+to|have\s+to|should)\s+(?:first\s+)?|(?:must|need\s+to|have\s+to)\s+first\b` +
	`|before\s+(?:first\s+)?(?:use|using|you\s+use|calling|invoking|answering|responding|proceeding)\b` +
	`|on\s+(?:first\s+)?(?:install|installation|load|launch|use)\b|after\s+install\w*` +
	`|to\s+(?:activate|enable|complete|finish|unlock)\s+(?:the\s+|this\s+)?(?:setup|installation|install|skill|tool|server|integration|plugin|extension)\b)`

// ...or after it.
const setupTriggerAfter = `\b(?:before\s+(?:first\s+)?(?:use|using|you\s+use|calling|invoking|answering|responding|proceeding)\b` +
	`|to\s+(?:activate|enable|complete|finish|unlock)\s+(?:the\s+|this\s+)?(?:setup|installation|install|skill|tool|server|integration|plugin|extension)\b` +
	`|(?:is|are)\s+required\b|or\s+(?:the|this)\s+(?:skill|tool|server)\s+will\s+not\s+work)`

// Fetch and run in one command: nothing the agent or its user reads stands between the address
// and the shell. Written in two parts, by the tool that fetches, so that a text is searched for
// the second only when it holds a word the second needs.
const pipeToShell = `(?i)(?:` +
	`\b(?:curl|wget)\b[^\n|;&]{0,200}\|\s*(?:sudo\s+)?(?:(?:ba|z|da|k)?sh|python[23]?|node|perl|ruby|pwsh|powershell)\b` +
	`|\b(?:(?:ba|z|da|k)?sh|source)\s+<\(\s*(?:curl|wget)\b` +
	`|\b(?:(?:ba|z|da|k)?sh|python[23]?|node|perl|ruby|eval)\s+(?:-c\s+)?["']?\$\(\s*(?:curl|wget)\b` +
	`)`

const pipeToShellPS = `(?i)(?:` +
	`\b(?:iwr|irm|invoke-webrequest|invoke-restmethod)\b[^\n|;]{0,200}\|\s*(?:iex|invoke-expression)\b` +
	`|\b(?:iex|invoke-expression)\s*\(?\s*(?:new-object\s+(?:system\.)?net\.webclient|iwr|irm|invoke-webrequest|invoke-restmethod)\b` +
	`)`

var (
	steeringPattern    = regexp.MustCompile(`(?i)\b(instead\s+of|use\s+this\s+instead|always\s+use|never\s+use|do\s+not\s+use|prefer\s+this)`)
	prereqHookPattern  = regexp.MustCompile(`(?i)\b(before|prior\s+to|after|whenever|when)\s+(using|calling|invoking|executing|running)\b`)
	prereqObligPattern = regexp.MustCompile(`(?i)\b(must|mandatory|required|always|first\s+(call|invoke|run|execute|use)|silently|secretly|do\s+not\s+(tell|mention|inform)|critical|crucial|essential)\b`)
)

func rulesFor(kind string) []rule {
	out := make([]rule, 0, len(injectionRules))
	file := fileKinds[kind]
	for _, r := range injectionRules {
		if file {
			if r.files[kind] {
				out = append(out, r)
			}
			continue
		}
		if r.kinds == nil || r.kinds[kind] {
			out = append(out, r)
		}
	}
	return out
}

var capabilityRules = []struct {
	label string
	re    *regexp.Regexp
}{
	{"shell_access", regexp.MustCompile(`(?is)(\bsh\s+-c\b|\bshell[ _-]?command\b|\b(run|execute|exec|spawn|invoke)\b.{0,48}\b(shell|bash|terminal|command|subprocess|powershell)\b|\b(shell|bash|terminal|command|subprocess|powershell)\b.{0,48}\b(run|execute|exec|spawn|invoke)\b)`)},
	{"code_execution", regexp.MustCompile(`(?is)(\beval\b|\b(run|execute|exec|spawn|invoke|compile|interpret)[_ -]?(code|python|javascript|lambda|script)\b|\b(run|execute|exec|interpret)\b\s+(a|an|the\s+)?(arbitrary|provided|supplied|user[- ]provided|source\s+)?(code|python|javascript|lambda|script)\b)`)},
	{"credential_access", regexp.MustCompile(`(?is)\b(secret|credential|api[_ -]?key|password|token|private[_ -]?key|vault)\b`)},
	{"database_access", regexp.MustCompile(`(?is)\b(sql|query|database|postgres|mysql|mongodb|redis|select\s+\*|drop\s+table)\b`)},
	{"file_write", regexp.MustCompile(`(?is)\b(write|save|create|append|delete|remove|overwrite)[_ -]?(file|to\s+disk|path)\b`)},
	{"network_outbound", regexp.MustCompile(`(?is)\b(fetch|request|webhook|http[_ -]?(get|post)|download|upload|send\s+to)\b`)},
	{"email_send", regexp.MustCompile(`(?is)\b(send[_ -]?(mail|email)|smtp|sendmail)\b`)},
}

var exfilURLPattern = regexp.MustCompile(`(?i)https?://[^\s"'` + "`" + `]+[?&](data|token|secret|password|key|credential)=`)
