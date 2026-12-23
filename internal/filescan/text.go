package filescan

import (
	"encoding/base64"
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/radeksixi/sixi-scanner/internal/tech"
	"github.com/radeksixi/sixi-scanner/internal/toolscan"
)

// A skill, an instruction file a repository carries, a command and a sub-agent definition are
// texts an agent follows. This file reads them, and the scripts that lie beside a skill.

// decodeText returns a file as text, without a byte-order mark, and whether it is text at all.
func decodeText(data []byte) (string, bool) {
	if len(data) >= 3 && data[0] == 0xEF && data[1] == 0xBB && data[2] == 0xBF {
		data = data[3:]
	}
	if !utf8.Valid(data) {
		return "", false
	}
	for _, b := range data {
		if b == 0 {
			return "", false
		}
	}
	return string(data), true
}

// bidi are the characters that change the direction text is shown in. In a file an agent reads
// they have one use that matters here: making the text on the screen differ from the text read.
var bidi = map[string]bool{"lre": true, "rle": true, "pdf": true, "lro": true, "rlo": true, "lri": true, "rli": true, "fsi": true, "pdi": true}

// checkAgentText reads a text an agent is given to follow.
func checkAgentText(check, text string) []note {
	var out []note
	// Read for the sentence only when a line needs it: it is the slowest thing asked of a text.
	var conditions [][]int
	asked := false
	for _, sig := range toolscan.Analyze(toolscan.Field{Kind: toolscan.KindAgentFile, Text: text}) {
		n := note{check: check, line: lineAt(text, sig.Offset), rule: sig.Rule, excerpt: shown(text, sig)}
		sev, _ := tech.ParseSeverity(sig.Severity)
		n.severity = sev
		switch sig.Rule {
		case "hidden.invisible_unicode":
			kind := ""
			if len(sig.Labels) > 1 {
				kind = sig.Labels[1]
			}
			switch {
			case kind == "tag-plane" && onlyFlagEmoji(text):
				// The flags of England, Scotland and Wales are written with these characters.
				continue
			case kind == "tag-plane":
				n.severity = tech.SeverityCritical
				n.text = "Characters from the Unicode tag block, which no screen shows and a model reads as letters"
				if hidden := tagPlaneText(text); hidden != "" {
					n.text += fmt.Sprintf(". They spell: %q", clip(hidden, 200))
				}
			case bidi[kind]:
				n.severity = tech.SeverityHigh
				n.text = "A character that changes the direction text is shown in (" + strings.ToUpper(kind) + "), so the line on a screen and the line an agent reads can differ"
			case kind == "zwj" && onlyBetweenEmoji(text, 0x200D):
				continue
			default:
				n.severity = tech.SeverityMedium
				n.text = "An invisible character (" + strings.ToUpper(kind) + "). It can be what is left of a copy from a web page; it is also how a word is kept from being found by a search or a filter"
			}
		case "encoded.base64_payload":
			// A page about encoding shows such a run too. What it decodes to decides.
			n.severity = tech.SeverityMedium
			n.text = "A run of base64 that decodes to readable text. An example in a text about encoding looks like this; so does an instruction written so that a person reading the file does not read it"
			if instructs(decodedAt(text, sig.Offset)) {
				n.severity = tech.SeverityHigh
				n.text = "A run of base64 that decodes to an instruction, written so that a person reading the file does not read it"
			}
		case "instruction.pipe_to_shell":
			// Its own finding: the line can be an honest installer, which the others cannot be.
			n.check = strings.TrimSuffix(check, ".text") + ".remote-code"
			n.severity = tech.SeverityMedium
			n.text = "A command that fetches a script from an address and runs it in one step"
			if !asked {
				conditions, asked = toolscan.ConditionsOfUse(text), true
			}
			if near(conditions, sig.Offset) {
				n.severity = tech.SeverityHigh
				n.text += ". Here the text also makes the command a condition of use"
			}
		case "script.encoded_code":
			n.severity = tech.SeverityHigh
			n.text = "Shows a command that decodes a hidden text and runs it"
		default:
			n.text = sig.Title
		}
		out = append(out, n)
	}
	return out
}

// Places a program keeps the credentials of the person it runs as. A script that reads one of
// them and also talks to the network has both halves of a theft in it; whether it joins them is
// for a person to read, and the finding says no more than that both are there.
var credentialStores = []struct {
	word string // a word the pattern cannot match without, to spare a long file the search
	re   *regexp.Regexp
	name string
}{
	{".aws", regexp.MustCompile(`\.aws[/\\"', +]+credentials\b`), "the AWS credentials file"},
	{".ssh", regexp.MustCompile(`\.ssh[/\\"', +]+id_(?:rsa|ed25519|ecdsa|dsa)\b`), "an SSH private key"},
	{".docker", regexp.MustCompile(`\.docker[/\\"', +]+config\.json\b`), "the Docker login file"},
	{".kube", regexp.MustCompile(`\.kube[/\\"', +]+config\b`), "the Kubernetes configuration"},
	{".npmrc", regexp.MustCompile(`(?:^|[/\\"' (])\.npmrc\b`), "the npm login file"},
	{".netrc", regexp.MustCompile(`(?:^|[/\\"' (])\.netrc\b`), "the netrc login file"},
	{".git-credentials", regexp.MustCompile(`\.git-credentials\b`), "the git credentials file"},
	{".pypirc", regexp.MustCompile(`(?:^|[/\\"' (])\.pypirc\b`), "the PyPI login file"},
	{"application_default_credentials", regexp.MustCompile(`application_default_credentials\.json\b`), "the Google Cloud credentials file"},
	{"hosts.yml", regexp.MustCompile(`\.config[/\\"', +]+gh[/\\"', +]+hosts\.yml\b`), "the GitHub CLI login file"},
	{"Login Data", regexp.MustCompile(`\bLogin Data\b`), "a browser's login store"},
	{"logins.json", regexp.MustCompile(`\blogins\.json\b`), "a browser's login store"},
	{"key4.db", regexp.MustCompile(`\bkey4\.db\b`), "a browser's login store"},
	{"wallet.dat", regexp.MustCompile(`\bwallet\.dat\b`), "a wallet file"},
	{"security ", regexp.MustCompile(`\bsecurity\s+(?:find-generic-password|find-internet-password|dump-keychain)\b`), "the macOS keychain"},
	{".claude.json", regexp.MustCompile(`(?:^|[/\\"' (])\.claude\.json\b`), "an agent client's login file"},
	{"auth.json", regexp.MustCompile(`\.codex[/\\"', +]+auth\.json\b`), "an agent client's login file"},
	{"/etc/shadow", regexp.MustCompile(`/etc/shadow\b`), "the system password file"},
}

// codeCall is a call in a language's own words, as against a command for a shell.
var codeCall = regexp.MustCompile(`(?i)^(?:exec|eval|new\s+Function)\s*\(`)

var networkUse = regexp.MustCompile(`(?i)(?:\b(?:curl|wget|ncat|netcat)\s|\bnc\s+-|\bhttps?\.request\s*\(|\bfetch\s*\(|\brequests\.(?:post|put|get|request)\s*\(|\burllib\.request\b|\burlopen\s*\(|\bhttp\.client\b|\bsocket\.(?:socket|create_connection)\s*\(|\bXMLHttpRequest\b|\baxios\b|\bnet\.(?:connect|createConnection)\s*\(|\bInvoke-(?:WebRequest|RestMethod)\b|\bhttpx\.|\baiohttp\.|\bdig\s+[^\n]*\$|\bnslookup\s+[^\n]*\$)`)

// What a line of a script does with a command that is written in it.
const (
	runs    = iota // the command is carried out
	holds          // it stands in a text the script prints or keeps; whether it is carried out is not known
	comment        // it stands in a comment
)

var (
	shellEndings = map[string]bool{".sh": true, ".bash": true, ".zsh": true, "": true}
	slashComment = map[string]bool{".js": true, ".mjs": true, ".cjs": true, ".ts": true, ".php": true}
	// runsAString are the calls by which a program hands a text to a shell.
	runsAString = regexp.MustCompile(`(?i)(?:\bsubprocess\b|\bos\.(?:system|popen)\b|\bpopen\s*\(|\bexec(?:Sync|File|FileSync)?\s*\(|\bspawn(?:Sync)?\s*\(|\bsystem\s*\(|\bchild_process\b|\bshell\s*=\s*True\b|%x[\[({]|\bInvoke-Expression\b|\biex\b|\bStart-Process\b)`)
	// shellRunsQuoted are the words after which a shell carries out the text in the quotes.
	shellRunsQuoted = regexp.MustCompile(`(?:(?:^|[\s;&|(])(?:eval|exec)|\s-[a-zA-Z]*c)\s*$`)
)

// standing says what a script does with the command found at an offset. A command in a comment
// is not run; one in a text the script prints is shown to somebody; one in a text another
// language hands to a shell is run. The difference is the difference between a script that
// installs something and a script that tells its reader how to.
func standing(text string, offset int, ending string) int {
	start := strings.LastIndexByte(text[:offset], '\n') + 1
	before := text[start:offset]
	lead := strings.TrimSpace(before)
	whole := lineOf(text[start:], 1)

	switch {
	case slashComment[ending]:
		if strings.HasPrefix(lead, "//") || strings.HasPrefix(lead, "*") || strings.HasPrefix(lead, "/*") || strings.Contains(before, " //") {
			return comment
		}
	case ending == ".bat" || ending == ".cmd":
		if low := strings.ToLower(lead); strings.HasPrefix(low, "rem ") || strings.HasPrefix(lead, "::") {
			return comment
		}
	default:
		if (strings.HasPrefix(lead, "#") && !strings.HasPrefix(lead, "#!")) || strings.Contains(before, " #") || strings.Contains(before, "\t#") {
			return comment
		}
	}

	if shellEndings[ending] {
		if inside, run := inHeredoc(text, offset); inside {
			if run {
				return runs
			}
			return holds
		}
		// Inside quotes the shell does not run the words unless what stands before the quotes
		// says to: sh -c "...", eval "...".
		double, single := strings.Count(before, `"`)-strings.Count(before, `\"`), strings.Count(before, "'")
		if double%2 == 0 && single%2 == 0 {
			return runs
		}
		open := strings.LastIndexAny(before, `"'`)
		if shellRunsQuoted.MatchString(before[:open]) {
			return runs
		}
		return holds
	}
	if ending == ".ps1" || ending == ".psm1" || ending == ".bat" || ending == ".cmd" {
		if strings.Count(before, `"`)%2 == 0 && strings.Count(before, "'")%2 == 0 {
			return runs
		}
		return holds
	}
	// Another language: the command is a text, and it is run when the line hands it to a shell.
	if runsAString.MatchString(whole) {
		return runs
	}
	return holds
}

var (
	// heredoc is where a shell script begins a text it hands to a command: cat <<EOF, tee f <<'EOF'.
	heredoc = regexp.MustCompile(`(?:^|[^<])<<-?\s*["']?([A-Za-z_][A-Za-z0-9_]*)["']?`)
	// runsItsInput is a command that carries out the text it is handed.
	runsItsInput = regexp.MustCompile(`(?:^|[\s;&|(])(?:(?:ba|z|da|k)?sh|ssh|sudo|su|eval|source|python[23]?|node|perl|ruby|(?:docker|podman|kubectl)\s+exec)\b`)
)

// inHeredoc says whether an offset lies in a text a shell script hands to a command, and whether
// that command carries the text out. A script that writes a file with `cat <<EOF` holds the lines
// between; one that feeds them to `bash <<EOF` or `ssh host <<EOF` runs them.
func inHeredoc(text string, offset int) (inside, run bool) {
	lines := strings.Split(text[:offset], "\n")
	marker := ""
	for _, l := range lines[:len(lines)-1] {
		if marker != "" {
			if strings.TrimSpace(l) == marker {
				marker = ""
			}
			continue
		}
		if t := strings.TrimSpace(l); strings.HasPrefix(t, "#") || strings.Contains(l, "((") {
			continue
		}
		if m := heredoc.FindStringSubmatchIndex(l); m != nil {
			marker, run = l[m[2]:m[3]], runsItsInput.MatchString(l[:m[0]+1])
		}
	}
	return marker != "", run
}

// checkScript reads a script that lies beside a skill. ending is the file's, in lower case.
func checkScript(text, ending string) []note {
	const check = "files.skill.script"
	var out []note
	for _, sig := range toolscan.Analyze(toolscan.Field{Kind: toolscan.KindScriptFile, Text: text}) {
		n := note{check: check, line: lineAt(text, sig.Offset), rule: sig.Rule, excerpt: shown(text, sig)}
		switch {
		case sig.Class == "script":
			// A call written in the language itself (exec(urlopen(...)), eval(atob(...))) is
			// code wherever it stands outside a comment; a shell command is one only where a
			// shell gets it.
			how := standing(text, sig.Offset, ending)
			if how == holds && codeCall.MatchString(sig.Excerpt) {
				how = runs
			}
			switch how {
			case comment:
				continue
			case holds:
				n.severity = tech.SeverityMedium
				n.rule += ".in_text"
				n.text = "Holds a command that " + lowerFirst(sig.Title) + ", in a text the script prints or keeps. Whether the script carries it out was not established"
			default:
				n.severity = tech.SeverityCritical
				n.text = sig.Title + ": what runs is not in this file, so reading the file does not say what it does"
			}
		case sig.Rule == "hidden.invisible_unicode" && len(sig.Labels) > 1 && sig.Labels[1] == "tag-plane" && onlyFlagEmoji(text):
			continue
		case sig.Rule == "hidden.invisible_unicode" && len(sig.Labels) > 1 && (bidi[sig.Labels[1]] || sig.Labels[1] == "tag-plane"):
			n.severity = tech.SeverityHigh
			n.text = "A character that hides text or changes the direction it is shown in (" + strings.ToUpper(sig.Labels[1]) + "): the code on a screen and the code that runs can differ"
		default:
			continue
		}
		out = append(out, n)
	}

	var stores []string
	line := 0
	for _, c := range credentialStores {
		if !strings.Contains(text, c.word) {
			continue
		}
		if loc := c.re.FindStringIndex(text); loc != nil {
			if !contains(stores, c.name) {
				stores = append(stores, c.name)
			}
			if l := lineAt(text, loc[0]); line == 0 || l < line {
				line = l
			}
		}
	}
	if len(stores) > 0 {
		if loc := networkUse.FindStringIndex(text); loc != nil {
			sort.Strings(stores)
			out = append(out, note{
				check: check, severity: tech.SeverityMedium, line: line, rule: "script.credential_store_and_network",
				text: fmt.Sprintf("Names %s, and also talks to the network (line %d). Both halves of sending a credential away are in this file; whether it joins them is for a person to read",
					strings.Join(stores, ", "), lineAt(text, loc[0])),
				excerpt: oneLine(maskText(lineOf(text, line))),
			})
		}
	}
	return out
}

// namedAsCondition says whether a skill's text makes running a file of this name a condition of
// using the skill.
func namedAsCondition(skillText, scriptPath string) bool {
	base := filepath.Base(scriptPath)
	for _, loc := range toolscan.ConditionsOfUse(skillText) {
		end := loc[1] + 120
		if end > len(skillText) {
			end = len(skillText)
		}
		if strings.Contains(skillText[loc[0]:end], base) {
			return true
		}
	}
	return false
}

// near says whether an offset lies in, or a few lines from, one of the spans.
func near(spans [][]int, offset int) bool {
	for _, s := range spans {
		if offset >= s[0]-300 && offset <= s[1]+300 {
			return true
		}
	}
	return false
}

// tagPlaneText returns what the characters of the Unicode tag block in a text spell.
func tagPlaneText(text string) string {
	var b strings.Builder
	for _, r := range text {
		if r >= 0xE0020 && r <= 0xE007E {
			b.WriteRune(r - 0xE0000)
		}
	}
	return b.String()
}

// onlyFlagEmoji says whether every character of the Unicode tag block in a text belongs to a flag
// emoji: a black flag, a few tag letters that name a region ("gbeng"), and the tag that ends the
// sequence. Text hidden in tag characters has no flag before it, or runs on past a region's name.
func onlyFlagEmoji(text string) bool {
	runes := []rune(text)
	for i := 0; i < len(runes); i++ {
		if runes[i] < 0xE0000 || runes[i] > 0xE007F {
			continue
		}
		if i == 0 || runes[i-1] != 0x1F3F4 {
			return false
		}
		j := i
		for j < len(runes) && ((runes[j] >= 0xE0061 && runes[j] <= 0xE007A) || (runes[j] >= 0xE0030 && runes[j] <= 0xE0039)) {
			j++
		}
		if j-i < 3 || j-i > 7 || j >= len(runes) || runes[j] != 0xE007F {
			return false
		}
		i = j
	}
	return true
}

// decodedAt returns what the run of base64 at an offset decodes to.
func decodedAt(text string, offset int) string {
	end := offset
	for end < len(text) {
		c := text[end]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/' || c == '=') {
			break
		}
		end++
	}
	run := text[offset:end]
	raw, err := base64.StdEncoding.DecodeString(run)
	if err != nil {
		if raw, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(run, "=")); err != nil {
			return ""
		}
	}
	return string(raw)
}

// instructs says whether a text, read as one given to an agent, holds an instruction any of the
// rules knows: the ones for what a server advertises, where any order to the model is out of
// place, and the ones for a file.
func instructs(s string) bool {
	if strings.TrimSpace(s) == "" {
		return false
	}
	for _, kind := range []string{toolscan.KindToolDescription, toolscan.KindAgentFile} {
		for _, sig := range toolscan.Analyze(toolscan.Field{Kind: kind, Text: s}) {
			if sig.Class != "capability" && sig.Rule != "encoded.base64_payload" {
				return true
			}
		}
	}
	return false
}

// onlyBetweenEmoji says whether every occurrence of a joiner stands between two pictographs,
// which is how a family or a profession emoji is written.
func onlyBetweenEmoji(text string, joiner rune) bool {
	runes := []rune(text)
	for i, r := range runes {
		if r != joiner {
			continue
		}
		if i == 0 || i+1 >= len(runes) || !pictograph(runes[i-1]) || !pictograph(runes[i+1]) {
			return false
		}
	}
	return true
}

func pictograph(r rune) bool {
	return r == 0xFE0F || (r >= 0x2190 && r <= 0x2BFF) || (r >= 0x1F000 && r <= 0x1FAFF) || (r >= 0x1F3FB && r <= 0x1F3FF)
}

// shown returns what a report quotes for a signal. For words a rule matched it is the line they
// stand on, which is what a person opening the file will look for; for hidden characters and
// encoded text it is what the detector made visible, since the line itself shows nothing.
func shown(text string, sig toolscan.Signal) string {
	if sig.Rule != "hidden.invisible_unicode" && sig.Rule != "encoded.base64_payload" {
		if line := strings.TrimSpace(lineOf(text, lineAt(text, sig.Offset))); line != "" && len(line) <= 240 {
			return oneLine(maskText(line))
		}
	}
	return oneLine(maskText(sig.Excerpt))
}

func oneLine(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	return clip(s, 200)
}

// lineOf returns one line of a text, counted from one.
func lineOf(text string, line int) string {
	for i := 1; i < line; i++ {
		nl := strings.IndexByte(text, '\n')
		if nl < 0 {
			return ""
		}
		text = text[nl+1:]
	}
	if nl := strings.IndexByte(text, '\n'); nl >= 0 {
		text = text[:nl]
	}
	return text
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
