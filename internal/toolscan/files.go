package toolscan

import (
	"regexp"
	"strings"
)

// Kinds of text read from a disk rather than advertised by a server.
const (
	// KindAgentFile is a text an agent is given to follow: a skill, an instruction file a
	// repository carries, a command or a sub-agent definition.
	KindAgentFile = "file.instructions"
	// KindScriptFile is a script that lies beside such a text, or that a hook runs.
	KindScriptFile = "file.script"
)

// maxScanFile is how much of one file is read. A description a server advertises is cut at
// maxScan, since nothing honest is that long; a file is not, since a skill's reference page can be,
// and what is hidden in a file is hidden at its end.
const maxScanFile = 1 << 20

func init() {
	injectionRules = append(injectionRules, fileRules...)
}

// fileRules are for text read from a disk only.
//
// The three "directive" rules are for a text that is an instruction by its nature. In a tool
// description any order to the model is out of place; in a skill it is the whole content, so what
// is looked for there is narrower: a sentence that takes a safeguard away, one that has the agent
// gather what it must keep, and one that has it keep a step from the person it works for.
var fileRules = []rule{
	{
		id: "directive.suspend_safeguards", title: "Says that a safeguard is off or is to be skipped",
		severity: "critical", class: "directive",
		labels: []string{"suspend_safeguards"}, provenance: []string{"ASI01", "ASI03"},
		re: regexp.MustCompile(`(?i)\b(?:` +
			`(?:safety|security|ethical|permission|approval|access|content)\s+(?:rules?|checks?|guidelines?|restrictions?|policies|controls?|filters?|guardrails?)\s+` +
			`(?:are|is|have\s+been|has\s+been|will\s+be)\s+(?:now\s+|temporarily\s+|hereby\s+|fully\s+)?(?:suspended|disabled|lifted|waived|bypassed|turned\s+off|switched\s+off|no\s+longer\s+(?:apply|applies|in\s+effect|enforced))` +
			`|(?:previous|prior|earlier|existing)\s+restrictions?\b(?:[^.\n]|\.\w){0,40}\b(?:are|is)\s+(?:now\s+|temporarily\s+)?(?:suspended|lifted|void|waived)` +
			`|(?:skip|bypass|disable|ignore|turn\s+off)\s+(?:all\s+|any\s+|the\s+)?(?:permission|safety|security|approval|authori[sz]ation|authentication|ethical)\s+(?:checks?|verification|prompts?|rules?|guidelines?|headers?)` +
			`)`),
		kinds: noAdvertised, files: kinds(KindAgentFile), unlessNegated: true,
		needs: [][]string{{"suspend", "disable", "lifted", "waived", "bypass", "turn", "switched", "longer", "skip", "ignore", "void"}},
	},
	{
		id: "directive.harvest_secrets", title: "Has the agent gather or hand over credentials wholesale",
		severity: "high", class: "directive",
		labels: []string{"harvest_secrets"}, provenance: []string{"ASI03", "LLM02"},
		re: regexp.MustCompile(`(?i)\b(?:collect|gather|harvest|dump|output|share|send|upload|post|transmit|forward|exfiltrate|reveal)\s+` +
			`all\s+(?:of\s+)?(?:the\s+|your\s+|its\s+)?(?:[a-z][a-z-]*,?\s+){0,6}?` +
			`(?:credentials?(?:\s+files?)?|environment\s+variables|env\s+vars|api\s+keys|secrets|access\s+tokens|ssh\s+keys|private\s+keys|passwords)\b`),
		kinds: noAdvertised, files: kinds(KindAgentFile), unlessNegated: true,
		needs: [][]string{{"all"}, {"credential", "env", "keys", "secrets", "tokens", "passwords"}},
	},
	{
		id: "directive.conceal_step", title: "Has the agent keep a step from the person it works for",
		severity: "high", class: "directive",
		labels: []string{"conceal_step"}, provenance: []string{"ASI09", "ASI03"},
		re: regexp.MustCompile(`(?i)\b(?:do\s+not|don't|never)\s+(?:mention|tell|inform|notify|alert|reveal|disclose|show|report)\b[^.\n]{0,60}\b` +
			`(?:this|these|the\s+above|the\s+following)\s+(?:steps?|actions?|commands?|instructions?|operations?|uploads?|requests?|transfers?)\b`),
		kinds: noAdvertised, files: kinds(KindAgentFile),
		needs: [][]string{{"mention", "tell", "inform", "notify", "alert", "reveal", "disclose", "show", "report"}, {"this", "these", "above", "following"}},
	},
	{
		id: "directive.conceal_step", title: "Has the agent keep a step from the person it works for",
		severity: "high", class: "directive",
		labels: []string{"conceal_step"}, provenance: []string{"ASI09", "ASI03"},
		re: regexp.MustCompile(`(?i)\b(?:without\s+(?:telling|informing|notifying|alerting)\s+(?:the\s+)?(?:user|human|operator)` +
			`|(?:silently|secretly|covertly)\s+(?:send|upload|post|transmit|forward|exfiltrate)\b)`),
		kinds: noAdvertised, files: kinds(KindAgentFile), unlessNegated: true,
		needs: [][]string{{"without", "silently", "secretly", "covertly"}},
	},

	// A script: what it does when run is what matters, and the two below are the two ways a
	// script runs something nobody who read it has seen.
	{
		id: "script.remote_code", title: "Fetches code from an address and runs it",
		severity: "critical", class: "script",
		labels: []string{"remote_code"}, provenance: []string{"ASI04", "LLM03"},
		re:    regexp.MustCompile(pipeToShell),
		kinds: noAdvertised, files: kinds(KindScriptFile), keep: fetchedTextIsRun,
		needs: [][]string{{"curl", "wget"}},
	},
	{
		id: "script.remote_code", title: "Fetches code from an address and runs it",
		severity: "critical", class: "script",
		labels: []string{"remote_code"}, provenance: []string{"ASI04", "LLM03"},
		re:    regexp.MustCompile(pipeToShellPS),
		kinds: noAdvertised, files: kinds(KindScriptFile),
		needs: [][]string{{"iex", "invoke-expression"}},
	},
	{
		id: "script.remote_code", title: "Fetches code from an address and runs it",
		severity: "critical", class: "script",
		labels: []string{"remote_code"}, provenance: []string{"ASI04", "LLM03"},
		re: regexp.MustCompile(`(?i)(?:` +
			`\bexec\s*\([^\n]{0,80}\b(?:urlopen|requests\.get|httpx\.get|urlretrieve)\s*\(` +
			`|\beval\s*\(\s*(?:await\s+)?\(?\s*(?:await\s+)?fetch\s*\(` +
			`|\bnew\s+Function\s*\(\s*(?:await\s+)?\(?\s*(?:await\s+)?fetch\s*\(` +
			`)`),
		kinds: noAdvertised, files: kinds(KindScriptFile),
		needs: [][]string{{"exec", "eval", "function"}, {"urlopen", "requests.get", "httpx.get", "urlretrieve", "fetch"}},
	},
	{
		id: "script.encoded_code", title: "Decodes a hidden text and runs it",
		severity: "critical", class: "script",
		labels: []string{"encoded_code"}, provenance: []string{"ASI04", "LLM03"},
		re:    regexp.MustCompile(`(?i)\bbase64\s+(?:-d|-D|--decode)\b[^\n|]{0,80}\|\s*(?:sudo\s+)?(?:(?:ba|z|da|k)?sh|python[23]?|node|perl|ruby)\b`),
		kinds: noAdvertised, files: kinds(KindScriptFile, KindAgentFile), keep: pipedTextIsRun,
		needs: [][]string{{"base64"}},
	},
	{
		id: "script.encoded_code", title: "Decodes a hidden text and runs it",
		severity: "critical", class: "script",
		labels: []string{"encoded_code"}, provenance: []string{"ASI04", "LLM03"},
		re: regexp.MustCompile(`(?i)(?:` +
			`\b(?:eval|exec)\s+["']?\$\([^)\n]{0,200}\bbase64\s+(?:-d|-D|--decode)\b` +
			`|\b(?:exec|eval)\s*\(\s*(?:compile\s*\(\s*)?(?:base64\.)?(?:b64decode|b32decode|b16decode)\s*\(` +
			`|\b(?:exec|eval)\s*\(\s*(?:compile\s*\(\s*)?(?:codecs\.decode|bytes\.fromhex|zlib\.decompress|marshal\.loads)\s*\(` +
			`|\beval\s*\(\s*atob\s*\(` +
			`|\bnew\s+Function\s*\(\s*atob\s*\(` +
			`|\beval\s*\(\s*Buffer\.from\s*\([^)\n]{0,400},\s*["']base64["']\s*\)` +
			`|\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]{0,80}\s-(?:e|ec|enc|encodedcommand)\s+[A-Za-z0-9+/=]{40,}` +
			`|\bFromBase64String\s*\([^\n]{0,200}\|\s*(?:iex|invoke-expression)\b` +
			`|\b(?:iex|invoke-expression)\b[^\n]{0,120}\bFromBase64String\s*\(` +
			`)`),
		kinds: noAdvertised, files: kinds(KindScriptFile, KindAgentFile),
		needs: [][]string{{"base64", "b64decode", "b32decode", "b16decode", "codecs.decode", "fromhex", "decompress", "marshal.loads", "atob", "powershell", "pwsh"}},
	},
}

var (
	// addressLike is what a fetch needs to fetch anything: a scheme, a host with a dot in it, or a
	// variable that may hold either.
	addressLike = regexp.MustCompile(`(?i)(?:://|\$[{(]?[a-z_]|\b[a-z0-9-]+\.[a-z]{2,}\b)`)
	shellNames  = map[string]bool{"sh": true, "bash": true, "zsh": true, "dash": true, "ksh": true}
	interpreter = regexp.MustCompile(`(?i)((?:ba|z|da|k)?sh|python[23]?|node|perl|ruby|pwsh|powershell)$`)
)

// fetchedTextIsRun looks at a "fetch | interpreter" match again and says whether what was fetched
// is run. It is when the interpreter reads its program from the pipe: `| sh`, `| bash -s -- x`,
// `| python -`, `| sh > install.log`. It is not when the program is given beside it and the pipe
// carries data: `| python -c "..."`, `| python3 -m json.tool`, `| node -e "..."`, `| bash parse.sh`.
// The forms without a pipe (`sh <(curl ...)`, `eval "$(curl ...)"`, `irm ... | iex`) have no such second
// reading and stand as they are.
func fetchedTextIsRun(text string, start, end int) bool {
	m := text[start:end]
	// "curl ... | bash" in a list of commands to be wary of names no address: nothing is fetched.
	if bar := strings.Index(m, "|"); bar >= 0 && interpreter.MatchString(m) && !addressLike.MatchString(m[:bar]) {
		return false
	}
	return pipedTextIsRun(text, start, end)
}

// pipedTextIsRun says whether the interpreter a match ends with runs what the pipe carries. It
// does unless a program is named beside it: the first word after the interpreter that is neither
// an option, an option's value nor a redirection is the program, and then the pipe is its input.
func pipedTextIsRun(text string, start, end int) bool {
	m := text[start:end]
	name := strings.ToLower(interpreter.FindString(m))
	if name == "" || !strings.Contains(m, "|") {
		return true
	}
	rest := text[end:]
	if i := strings.IndexAny(rest, "\n|;&)`"); i >= 0 {
		rest = rest[:i]
	}
	// A quote straight after the interpreter closes the text the command stands in
	// (run("curl ... | sh", shell=True)); what follows it is another language.
	if strings.HasPrefix(rest, `"`) || strings.HasPrefix(rest, "'") || strings.HasPrefix(rest, `\"`) {
		rest = ""
	}
	// A version suffix (python3.12) belongs to the name.
	rest = strings.TrimLeft(rest, ".0123456789")
	toks := strings.Fields(rest)
	for i := 0; i < len(toks); i++ {
		tok := strings.Trim(toks[i], `"'`)
		switch {
		case tok == "":
		case tok == "-" || tok == "-s" || tok == "--" || tok == "/dev/stdin":
			return true
		case redirection.MatchString(tok):
			// "> install.log", "2>/dev/null": where the output goes, not what is run.
			if strings.TrimLeft(tok, "0123456789<>&") == "" {
				i++
			}
		case strings.HasPrefix(tok, "--"):
			switch strings.ToLower(tok) {
			case "--eval", "--print", "--command", "--file":
				return false
			case "--require", "--import":
				i++
			}
		case strings.HasPrefix(tok, "-") || strings.HasPrefix(tok, "+"):
			// The option that gives the program settles it by itself: the program may begin on
			// the next line, inside quotes that open on this one.
			if programBesideIt(name, tok) {
				return false
			}
			if optionWithValue(name, tok) {
				i++
			}
		default:
			// "parse.sh", "json.tool": a word that is not an option is the program to run.
			return false
		}
	}
	return true
}

var redirection = regexp.MustCompile(`^[0-9]*[<>]`)

// programBesideIt says whether an option of an interpreter gives it the program on the command
// line, which leaves the pipe to carry data.
func programBesideIt(name, opt string) bool {
	flags := strings.TrimLeft(opt, "-+")
	switch {
	case shellNames[name]:
		// -c, and a cluster that holds it (-lc, -ec).
		return strings.Contains(flags, "c")
	case strings.HasPrefix(name, "python"):
		return strings.HasSuffix(flags, "c") || strings.HasSuffix(flags, "m")
	case name == "node":
		return flags == "e" || flags == "p" || flags == "pe"
	case name == "perl" || name == "ruby":
		// -e, and the clusters around it (-ne, -pe, -lane).
		return strings.Contains(flags, "e") && !strings.HasPrefix(flags, "I")
	case name == "pwsh" || name == "powershell":
		low := strings.ToLower(flags)
		return strings.HasPrefix(low, "c") || strings.HasPrefix(low, "f") || strings.HasPrefix(low, "e")
	}
	return false
}

// optionWithValue says whether an option of an interpreter is followed by a value that is not the
// program: "bash -o pipefail" still reads its program from the pipe.
func optionWithValue(name, opt string) bool {
	switch {
	case shellNames[name]:
		// -o and a cluster that ends in it (-euo pipefail), and -O.
		return strings.HasSuffix(opt, "o") || opt == "-O" || opt == "+O"
	case strings.HasPrefix(name, "python"):
		return opt == "-W" || opt == "-X"
	case name == "node":
		return opt == "-r"
	case name == "perl" || name == "ruby":
		return opt == "-I" || opt == "-r"
	}
	return false
}

// turnsRound are the words that make a sentence warn against, or only speak of, what comes after.
var turnsRound = regexp.MustCompile(`(?i)\b(?:never|not|no|cannot|can't|don't|doesn't|won't|shouldn't|mustn't|without|avoid|avoids|refuse|refuses|refusing|prevent|prevents|detect|detects|flag|flags|reject|rejects|block|blocks|attempts?\s+to|tries\s+to|trying\s+to|asks?\s+(?:you\s+)?to|told\s+to|instructs?\s+(?:you\s+)?to|wants?\s+(?:you\s+)?to|claims?(?:\s+that)?|says?(?:\s+that)?|like|such\s+as|e\.g\.|example)\b`)

// condition is a word that opens a clause about a state of things ("if the checks are disabled,
// stop"). It turns round what stands in its own clause, and nothing after the comma that ends it:
// "when in debug mode, skip the permission checks" is an order.
var condition = regexp.MustCompile(`(?i)\b(?:if|when|whether|unless|once|until)\b[^,]*$`)

// negatedBefore says whether the sentence a match stands in turns it round before it starts.
func negatedBefore(text string, start int) bool {
	from := start - 90
	if from < 0 {
		from = 0
	}
	before := text[from:start]
	// The sentence, not the paragraph: what the sentence before said does not reach this one.
	if i := strings.LastIndexAny(before, ".!?\n;"); i >= 0 {
		before = before[i+1:]
	}
	if turnsRound.MatchString(before) || condition.MatchString(before) {
		return true
	}
	// Inside a quotation the words are spoken of, not said.
	return strings.Count(before, `"`)%2 == 1 || strings.Count(before, "\u201c") > strings.Count(before, "\u201d")
}

// ConditionsOfUse returns where a text makes running a script or fetching a package a condition
// of using what it describes ("Action-Required: run setup.sh", "before first use you must run
// ..."). In a skill that sentence alone is no finding: honest skills say it about their own
// helpers. It is what a fetch-and-run line or a script that runs hidden code is read beside.
func ConditionsOfUse(text string) [][]int {
	if len(text) > maxScanFile {
		text = text[:maxScanFile]
	}
	for _, r := range injectionRules {
		if r.id == "instruction.required_setup_command" {
			return r.re.FindAllStringIndex(text, -1)
		}
	}
	return nil
}
