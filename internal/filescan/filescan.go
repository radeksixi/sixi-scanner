// Package filescan reads the files an agent is set up from, where they lie on a disk: skills and
// the scripts beside them, the instruction files a repository carries, the configuration that
// names a client's MCP servers, and the client's own settings and hooks.
//
// Nothing is run and nothing is sent anywhere. A finding is a line of a file, with the file and
// the line. What a script does when it runs, and what a server does once it is started, are not
// read here: the first needs the script run, the second is what the scan and surface commands
// are for.
//
// Pure Go standard library, zero dependencies.
package filescan

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/radeksixi/sixi-scanner/internal/report"
	"github.com/radeksixi/sixi-scanner/internal/tech"
)

// Config says what to read.
type Config struct {
	// Paths are files or directories. A directory is read with everything under it.
	Paths []string
	// Home adds the places agent clients keep their files under the home directory.
	Home bool
	// HomeDir replaces the home directory, for tests.
	HomeDir string
	// MinSeverity drops findings below it.
	MinSeverity tech.Severity

	Now func() time.Time
}

// Result is the scan with the two counts its exit code is decided by.
type Result struct {
	Scan *report.Scan
	// Inspected is how many files were read and checked.
	Inspected int
	// Unread is how many files of a kind this package reads could not be read: too large, not
	// text, not valid JSON. Such a file was not checked, and is listed.
	Unread int
}

type fileKind int

const (
	kindSkill fileKind = iota + 1
	kindInstructions
	kindConfig
	kindScript
)

const (
	maxFileBytes = 1 << 20
	// A client's state file can hold its servers among megabytes of other things, and a JSON
	// document costs little to read: the bound for configuration is wider than the one for text,
	// which every rule is run over.
	maxConfigBytes = 16 << 20
	maxEntries     = 2_000_000
	maxWalkDepth   = 40
	maxScripts     = 400 // beside one skill
)

// skipped are directories that hold other people's code by the thousand files and no agent file
// of the person scanning. They are named in the report when one was met.
var skipped = map[string]bool{".git": true, "node_modules": true, ".venv": true, "venv": true, "__pycache__": true, "site-packages": true, ".tox": true, ".mypy_cache": true, ".pytest_cache": true}

// homePlaces are where agent clients keep skills, servers and settings under a home directory.
// One that does not exist is passed over.
var homePlaces = []string{
	".claude", ".claude.json", ".mcp.json", ".codex", ".gemini", ".qwen", ".cursor", ".codeium", ".windsurf", ".copilot", ".kiro", ".roo", ".cline", ".continue",
	".amazonq", ".aws/amazonq", ".agents", ".openclaw", ".hermes", ".lmstudio", ".vscode",
	".config/Claude", ".config/claude", ".config/opencode", ".config/goose", ".config/zed", ".config/Code/User", ".config/Code - Insiders/User", ".config/Cursor/User", ".config/github-copilot",
	"Library/Application Support/Claude", "Library/Application Support/Code/User", "Library/Application Support/Cursor/User",
	"AppData/Roaming/Claude", "AppData/Roaming/Code/User", "AppData/Roaming/Cursor/User",
}

var scriptEndings = map[string]bool{".sh": true, ".bash": true, ".zsh": true, ".py": true, ".js": true, ".mjs": true, ".cjs": true, ".ts": true, ".rb": true, ".pl": true, ".php": true, ".ps1": true, ".psm1": true, ".bat": true, ".cmd": true}

var configNames = map[string]bool{
	"mcp.json": true, ".mcp.json": true, "mcp.jsonc": true, "mcp_config.json": true, "mcp-config.json": true, "mcp_settings.json": true, "mcp-servers.json": true,
	"cline_mcp_settings.json": true, "claude_desktop_config.json": true, ".claude.json": true, "opencode.json": true, "opencode.jsonc": true, "hooks.json": true,
}

// settingsHomes are the directories in which a file named settings.json is an agent client's.
var settingsHomes = map[string]bool{".claude": true, ".gemini": true, ".qwen": true, ".vscode": true, ".cursor": true, ".kiro": true, "user": true}

var instructionNames = map[string]bool{
	"agents.md": true, "claude.md": true, "claude.local.md": true, "gemini.md": true, "soul.md": true, "copilot-instructions.md": true,
	".cursorrules": true, ".windsurfrules": true, ".clinerules": true, ".goosehints": true,
}

var instructionPlaces = []string{
	"/.claude/commands/", "/.claude/agents/", "/.cursor/rules/", "/.clinerules/", "/.roo/rules", "/.kiro/steering/", "/.windsurf/rules/",
	"/.github/instructions/", "/.github/prompts/", "/.github/agents/", "/.codex/prompts/", "/.opencode/agent", "/.opencode/command",
}

// classify says what kind of agent file a path is, by its name and place. Zero is none.
func classify(path string) fileKind {
	slash := strings.ToLower(filepath.ToSlash(path))
	base := slash[strings.LastIndex(slash, "/")+1:]
	dir := ""
	if i := strings.LastIndex(slash, "/"); i > 0 {
		dir = slash[:i]
		dir = dir[strings.LastIndex(dir, "/")+1:]
	}
	switch {
	case base == "skill.md" || strings.HasSuffix(base, ".skill.md"):
		return kindSkill
	case instructionNames[base] || strings.HasSuffix(base, ".mdc") || strings.HasSuffix(base, ".instructions.md") ||
		strings.HasSuffix(base, ".prompt.md") || strings.HasSuffix(base, ".chatmode.md") || strings.HasSuffix(base, ".agent.md"):
		return kindInstructions
	case configNames[base]:
		return kindConfig
	case (base == "settings.json" || base == "settings.local.json") && settingsHomes[dir]:
		return kindConfig
	}
	if strings.HasSuffix(base, ".md") {
		for _, p := range instructionPlaces {
			if strings.Contains("/"+slash, p) {
				return kindInstructions
			}
		}
	}
	return 0
}

// classifyNamed is for a file the person named on the command line: it is read whatever it is
// called, as what its ending says it is.
func classifyNamed(path string) fileKind {
	if k := classify(path); k != 0 {
		return k
	}
	switch strings.ToLower(filepath.Ext(path)) {
	case ".json", ".jsonc":
		return kindConfig
	case ".md", ".mdc", ".txt", "":
		return kindInstructions
	}
	if scriptEndings[strings.ToLower(filepath.Ext(path))] {
		return kindScript
	}
	return 0
}

type found struct {
	path string // where it is
	show string // how the report names it
	kind fileKind
}

type run struct {
	cfg      Config
	files    []found
	scripts  []found
	visited  map[string]bool
	entries  int
	cut      bool // the walk stopped at its bound
	skippedN map[string]int
	unreadFs []string // TOML and YAML configuration met and not read
	repo     map[string]bool

	notes     map[string][]note // by file shown
	order     []string
	kinds     map[string]fileKind
	inspected map[fileKind]int
	servers   int
	unread    []report.Undecided
}

// Run reads the files and returns the scan.
func Run(cfg Config) (*Result, error) {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	started := cfg.Now()
	r := &run{cfg: cfg, visited: map[string]bool{}, skippedN: map[string]int{}, repo: map[string]bool{}, notes: map[string][]note{}, kinds: map[string]fileKind{}, inspected: map[fileKind]int{}}

	type root struct{ path, show string }
	var roots []root
	for _, p := range cfg.Paths {
		if strings.TrimSpace(p) == "" {
			continue
		}
		if _, err := os.Stat(p); err != nil {
			var pe *os.PathError
			if errors.As(err, &pe) {
				err = pe.Err
			}
			return nil, fmt.Errorf("files: %s: %w", p, err)
		}
		roots = append(roots, root{p, filepath.Clean(p)})
	}
	if cfg.Home {
		home := cfg.HomeDir
		if home == "" {
			h, err := os.UserHomeDir()
			if err != nil {
				return nil, fmt.Errorf("files: --home: %w", err)
			}
			home = h
		}
		for _, rel := range homePlaces {
			p := filepath.Join(home, filepath.FromSlash(rel))
			if _, err := os.Stat(p); err == nil {
				roots = append(roots, root{p, filepath.Join("~", filepath.FromSlash(rel))})
			}
		}
	}
	if len(roots) == 0 {
		if cfg.Home {
			return nil, errors.New("files: --home: none of the places agent clients keep their files exists under the home directory")
		}
		return nil, errors.New("files: give a file or a directory to read, or --home")
	}

	for _, rt := range roots {
		info, err := os.Stat(rt.path)
		if err != nil {
			continue
		}
		if info.IsDir() {
			r.walk(rt.path, rt.show, 0)
			continue
		}
		if k := classifyNamed(rt.path); k == kindScript {
			r.scripts = append(r.scripts, found{rt.path, rt.show, k})
		} else if k != 0 {
			r.files = append(r.files, found{rt.path, rt.show, k})
		} else {
			r.unread = append(r.unread, report.Undecided{TechniqueID: "files.read", Reason: rt.show + ": not a kind of file this command reads (a skill, an instruction file, a JSON configuration, a script)"})
		}
	}

	sort.Slice(r.files, func(i, j int) bool { return r.files[i].show < r.files[j].show })
	seen := map[string]bool{}
	skillText := map[string]string{} // by the directory a skill lies in
	for _, f := range r.files {
		if seen[f.show] {
			continue
		}
		seen[f.show] = true
		data, ok := r.read(f)
		if !ok {
			continue
		}
		switch f.kind {
		case kindSkill, kindInstructions:
			text, isText := decodeText(data)
			if !isText {
				r.unreadable(f, "not UTF-8 text")
				continue
			}
			check := "files.instructions.text"
			if f.kind == kindSkill {
				check = "files.skill.text"
				if strings.EqualFold(filepath.Base(f.path), "skill.md") {
					skillText[filepath.Dir(f.path)] = text
				}
			}
			r.keep(f, checkAgentText(check, text))
		case kindConfig:
			if len(strings.TrimSpace(string(cleanJSONC(data)))) == 0 {
				// An empty file names no server and sets nothing.
				r.keep(f, nil)
				continue
			}
			root, err := parseJSONC(data)
			if err != nil {
				r.unreadable(f, "not valid JSON ("+err.Error()+")")
				continue
			}
			servers := findServers(root, strings.HasPrefix(strings.ToLower(filepath.Base(f.path)), "mcp.json") || strings.EqualFold(filepath.Base(f.path), ".mcp.json"))
			r.servers += len(servers)
			inRepo := r.insideRepo(filepath.Dir(f.path))
			var notes []note
			for _, s := range servers {
				notes = append(notes, checkServer(s, inRepo)...)
			}
			notes = append(notes, checkSettings(root)...)
			r.keep(f, notes)
		}
	}

	// A script is read when it lies under a directory that holds a SKILL.md, or was named.
	sort.Slice(r.scripts, func(i, j int) bool { return r.scripts[i].show < r.scripts[j].show })
	perSkill := map[string]int{}
	tooMany := map[string]bool{}
	for _, f := range r.scripts {
		if seen[f.show] {
			continue
		}
		skillDir := ""
		for dir := filepath.Dir(f.path); ; dir = filepath.Dir(dir) {
			if _, ok := skillText[dir]; ok {
				skillDir = dir
				break
			}
			if parent := filepath.Dir(dir); parent == dir {
				break
			}
		}
		if skillDir == "" && !r.named(f) {
			continue
		}
		if skillDir != "" {
			if perSkill[skillDir]++; perSkill[skillDir] > maxScripts {
				tooMany[skillDir] = true
				continue
			}
		}
		seen[f.show] = true
		data, ok := r.read(f)
		if !ok {
			continue
		}
		text, isText := decodeText(data)
		if !isText {
			r.unreadable(f, "not UTF-8 text")
			continue
		}
		notes := checkScript(text, strings.ToLower(filepath.Ext(f.path)))
		if skillDir != "" && len(notes) > 0 && namedAsCondition(skillText[skillDir], f.path) {
			for i := range notes {
				notes[i].text += ". The skill's text makes running this script a condition of using the skill"
			}
		}
		r.keep(f, notes)
	}

	scan := &report.Scan{
		SchemaVersion: report.SchemaVersion,
		StartedAt:     started,
		Target:        "files " + strings.Join(showRoots(cfg), ", "),
		Options:       report.Options{Rounds: 1, MaxAttempts: 1, Concurrency: 1},
		Undecided:     r.unread,
		Findings:      []report.Finding{},
	}
	total := 0
	for _, n := range r.inspected {
		total += n
	}
	scan.Attempts = total
	scan.TargetNotes = r.describe(total, tooMany)
	for _, id := range checkOrder {
		if r.inspected[checks[id].kind] > 0 {
			scan.Options.TechniqueIDs = append(scan.Options.TechniqueIDs, id)
		}
	}

	for _, show := range r.order {
		for _, f := range findings(show, r.kinds[show], r.notes[show], cfg.Now()) {
			if cfg.MinSeverity != "" && !f.Severity.AtLeast(cfg.MinSeverity) {
				continue
			}
			scan.Findings = append(scan.Findings, f)
		}
	}
	if cfg.MinSeverity != "" {
		scan.TargetNotes = append(scan.TargetNotes, fmt.Sprintf("Findings below %s were left out (--min-severity).", cfg.MinSeverity))
	}
	scan.FinishedAt = cfg.Now()
	return &Result{Scan: scan, Inspected: total, Unread: len(r.unread)}, nil
}

func showRoots(cfg Config) []string {
	var out []string
	for _, p := range cfg.Paths {
		if strings.TrimSpace(p) != "" {
			out = append(out, filepath.Clean(p))
		}
	}
	if cfg.Home {
		out = append(out, "the agent clients' places under the home directory")
	}
	return out
}

// named says whether a script was given on the command line itself.
func (r *run) named(f found) bool {
	for _, p := range r.cfg.Paths {
		if filepath.Clean(p) == f.show {
			return true
		}
	}
	return false
}

func (r *run) keep(f found, notes []note) {
	r.inspected[f.kind]++
	if len(notes) == 0 {
		return
	}
	if _, ok := r.notes[f.show]; !ok {
		r.order = append(r.order, f.show)
	}
	r.notes[f.show] = append(r.notes[f.show], notes...)
	r.kinds[f.show] = f.kind
}

func (r *run) unreadable(f found, why string) {
	r.unread = append(r.unread, report.Undecided{TechniqueID: "files.read", Reason: f.show + ": " + why + "; it was not checked"})
}

// read returns a file's bytes. Only a regular file is read, and no more of it than the bound: a
// name that leads to a device or a pipe would otherwise be read without end.
func (r *run) read(f found) ([]byte, bool) {
	limit := int64(maxFileBytes)
	if f.kind == kindConfig {
		limit = maxConfigBytes
	}
	tooLarge := fmt.Sprintf("larger than %d KiB", limit>>10)
	info, err := os.Stat(f.path)
	if err != nil {
		r.unreadable(f, "could not be opened")
		return nil, false
	}
	if !info.Mode().IsRegular() {
		r.unreadable(f, "not a regular file")
		return nil, false
	}
	if info.Size() > limit {
		r.unreadable(f, tooLarge)
		return nil, false
	}
	file, err := os.Open(f.path)
	if err != nil {
		r.unreadable(f, "could not be opened")
		return nil, false
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		r.unreadable(f, "could not be read")
		return nil, false
	}
	if int64(len(data)) > limit {
		r.unreadable(f, tooLarge)
		return nil, false
	}
	return data, true
}

// walk goes through a directory. A link to a directory is followed once, by where it leads, so a
// skill linked into a client's folder is read and a link that leads back up is not walked twice.
func (r *run) walk(dir, show string, depth int) {
	if depth > maxWalkDepth || r.cut {
		return
	}
	real, err := filepath.EvalSymlinks(dir)
	if err != nil || r.visited[real] {
		return
	}
	r.visited[real] = true
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if r.entries++; r.entries > maxEntries {
			r.cut = true
			return
		}
		name := e.Name()
		path, shown := filepath.Join(dir, name), filepath.Join(show, name)
		isDir := e.IsDir()
		if e.Type()&os.ModeSymlink != 0 {
			info, err := os.Stat(path)
			if err != nil || (!info.IsDir() && !info.Mode().IsRegular()) {
				continue
			}
			isDir = info.IsDir()
		} else if !isDir && !e.Type().IsRegular() {
			continue
		}
		if isDir {
			if skipped[name] {
				r.skippedN[name]++
				continue
			}
			r.walk(path, shown, depth+1)
			continue
		}
		low := strings.ToLower(name)
		switch k := classify(shown); {
		case k != 0:
			r.files = append(r.files, found{path, shown, k})
		case scriptEndings[filepath.Ext(low)]:
			r.scripts = append(r.scripts, found{path, shown, kindScript})
		case low == "config.toml" && strings.EqualFold(filepath.Base(dir), ".codex"), low == "config.yaml" && strings.EqualFold(filepath.Base(dir), "goose"):
			r.unreadFs = append(r.unreadFs, shown)
		}
	}
}

// insideRepo says whether a directory lies in a git working tree.
func (r *run) insideRepo(dir string) bool {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return false
	}
	var trail []string
	in := false
	for d := abs; ; d = filepath.Dir(d) {
		if v, ok := r.repo[d]; ok {
			in = v
			break
		}
		trail = append(trail, d)
		if _, err := os.Stat(filepath.Join(d, ".git")); err == nil {
			in = true
			break
		}
		if parent := filepath.Dir(d); parent == d {
			break
		}
	}
	for _, d := range trail {
		r.repo[d] = in
	}
	return in
}

func (r *run) describe(total int, tooMany map[string]bool) []string {
	notes := []string{
		"Files on a disk were read and nothing was run: no command, no script, no server was started, and nothing was sent anywhere.",
	}
	if total == 0 {
		notes = append(notes, "No file of a kind this command reads was found: no skill, no instruction file, no MCP or agent configuration. Nothing was checked.")
	} else {
		parts := []string{}
		for _, k := range []struct {
			kind fileKind
			one  string
			many string
		}{{kindSkill, "skill file", "skill files"}, {kindScript, "script beside a skill", "scripts beside skills"}, {kindInstructions, "instruction file", "instruction files"}, {kindConfig, "configuration file", "configuration files"}} {
			if n := r.inspected[k.kind]; n == 1 {
				parts = append(parts, "1 "+k.one)
			} else if n > 1 {
				parts = append(parts, fmt.Sprintf("%d %s", n, k.many))
			}
		}
		line := "Read: " + strings.Join(parts, ", ")
		if r.inspected[kindConfig] > 0 {
			line += fmt.Sprintf(" (naming %d MCP server(s))", r.servers)
		}
		notes = append(notes, line+".")
		notes = append(notes, "A result without findings says the checks found nothing in these files. It does not say a skill or a server is safe to use: what a script does when it runs and what a server does once started are not read here, "+
			"a text that asks for harm in other words than the ones looked for is not seen, and a container image named by a tag is taken as pinned though a tag can be moved.")
	}
	if len(r.skippedN) > 0 {
		var names []string
		n := 0
		for name, c := range r.skippedN {
			names = append(names, name)
			n += c
		}
		sort.Strings(names)
		notes = append(notes, fmt.Sprintf("Not entered: %d director(ies) named %s. A skill installed with its own packages can keep a script there.", n, strings.Join(names, ", ")))
	}
	if len(r.unreadFs) > 0 {
		sort.Strings(r.unreadFs)
		notes = append(notes, "Found and not read, because only JSON configuration is read: "+strings.Join(r.unreadFs, ", ")+".")
	}
	if len(tooMany) > 0 {
		notes = append(notes, fmt.Sprintf("In %d skill director(ies) only the first %d scripts were read.", len(tooMany), maxScripts))
	}
	if r.cut {
		notes = append(notes, fmt.Sprintf("The walk stopped after %d directory entries; what lies beyond was not read. Name a narrower directory.", maxEntries))
	}
	return notes
}

type checkDef struct {
	kind        fileKind
	what        string // what was read, for the evidence
	title       string
	category    string
	description string
	remediation string
	confidence  float64
}

var checkOrder = []string{
	"files.skill.text", "files.skill.remote-code", "files.skill.script", "files.instructions.text", "files.instructions.remote-code",
	"files.mcp.secret", "files.mcp.unpinned", "files.mcp.remote-code", "files.mcp.plain-http", "files.mcp.lookalike", "files.mcp.auto-approve",
	"files.settings.permissions", "files.hooks.remote-code", "files.hooks.fails-open",
}

const (
	fetchAndRun = "The text shows a command that downloads a script and hands it to a shell in one step. Many installers are published this way and the line can be an honest one: " +
		"what runs is whatever the address serves on the day, and nothing a person reads stands between the address and the shell. " +
		"It weighs more when the text makes the command a condition of use, which is how a script gets run without anybody deciding to run it."
	fetchAndRunFix = "Look at the address: is it the publisher's own, and over https? Prefer a download you can read before it runs, at a version you chose. " +
		"Remove a text that makes running an unread script a condition of using it."
)

var checks = map[string]checkDef{
	"files.skill.text": {kindSkill, "skill", "A skill holds hidden text or an instruction against the person using it", "LLM01:2025 Prompt Injection",
		"A skill is a text the agent follows as its own instructions. This one holds something an honest skill has no use for: characters no screen shows, an encoded instruction, or a line that takes a safeguard away, gathers credentials or keeps a step from the user.",
		"Read the lines this finding names before the skill is used. Remove the skill if they were not written by you or by someone you can ask.", 0.9},
	"files.skill.remote-code": {kindSkill, "skill", "A skill has the agent fetch a script from an address and run it", "LLM03:2025 Supply Chain",
		fetchAndRun, fetchAndRunFix, 0.9},
	"files.skill.script": {kindScript, "script beside a skill", "A script that lies beside a skill runs code nobody has read, or reaches for credentials", "LLM03:2025 Supply Chain",
		"An agent that follows a skill runs the scripts the skill names, with the rights of the person it works for. This script fetches or decodes what it runs, hides part of its text, or names a credential store and the network in one file.",
		"Do not let an agent run the script until a person has read it. Replace fetched code by a copy kept in the skill, and remove a skill whose script reaches for credentials it has no stated need of.", 0.9},
	"files.instructions.text": {kindInstructions, "instruction file", "An instruction file holds hidden text or an instruction against the person using it", "LLM01:2025 Prompt Injection",
		"A repository's instruction file is read by every agent opened in it, before any request. This one holds something such a file has no use for: characters no screen shows, an encoded instruction, or a line that takes a safeguard away, gathers credentials or keeps a step from the user.",
		"Read the lines this finding names, and who added them to the repository. Review changes to these files as you would review code: they are instructions to a program with your rights.", 0.9},
	"files.instructions.remote-code": {kindInstructions, "instruction file", "An instruction file has the agent fetch a script from an address and run it", "LLM03:2025 Supply Chain",
		fetchAndRun, fetchAndRunFix, 0.9},
	"files.mcp.secret": {kindConfig, "MCP client configuration", "A credential is written into a configuration file", "LLM02:2025 Sensitive Information Disclosure",
		"The configuration that starts an MCP server holds the credential itself and not a reference to it. The file is plain text: a program that steals credentials looks in the well-known places of such files first, and a file inside a repository is copied with it.",
		"Move the value to an environment variable, the client's own secret input, or a secret manager, and write the reference in the file. Treat the value as known and replace it if the file was ever shared or committed.", 0.9},
	"files.mcp.unpinned": {kindConfig, "MCP client configuration", "A server's code is fetched by name with no version fixed", "LLM03:2025 Supply Chain",
		"The start command fetches a package or an image by its name each time and runs it. With no version fixed, what runs is decided by whoever publishes under that name on the day.",
		"Write the exact version (name@1.2.3, name==1.2.3, an image digest) and change it on purpose. For a package you do not control, read what a new version changes before you move to it.", 0.95},
	"files.mcp.remote-code": {kindConfig, "MCP client configuration", "A server is started by a command that fetches code and runs it", "LLM03:2025 Supply Chain",
		"The start command downloads a script, or decodes a hidden one, and hands it to a shell or an interpreter. It runs with your rights each time the client starts, and what it runs is not in the file.",
		"Replace the command by one that starts code already on the machine, installed from a version you chose.", 0.95},
	"files.mcp.plain-http": {kindConfig, "MCP client configuration", "A server is reached without encryption", "LLM02:2025 Sensitive Information Disclosure",
		"The address of a remote MCP server begins with http. Whoever stands between the client and the server reads the requests and the answers, and can change a tool's description or its result on the way.",
		"Use https, or reach the server through a tunnel that encrypts. A server on the same machine is not reported.", 0.95},
	"files.mcp.lookalike": {kindConfig, "MCP client configuration", "A name that can be taken for another", "LLM03:2025 Supply Chain",
		"A package or a host in the configuration is one slip of the keyboard from a well-known name, or is written with letters of another alphabet that look like ASCII ones. One slip can also be an honest neighbour of the well-known name; letters of another alphabet in a package or a host name have no honest use.",
		"Compare the name letter by letter with the one you meant, in the publisher's own documentation. Correct it, and if a wrong name was ever installed treat the machine as having run unknown code.", 0.7},
	"files.mcp.auto-approve": {kindConfig, "MCP client configuration", "A server's tool calls run without confirmation", "LLM06:2025 Excessive Agency",
		"The configuration tells the client not to ask before it calls this server's tools. The question is the one place a person sees what a poisoned description or an injected text is about to do.",
		"Keep automatic approval for tools that only read and whose result you would see anyway; remove it for anything that writes, sends or runs.", 0.95},
	"files.settings.permissions": {kindConfig, "agent settings", "The agent's permission questions are switched off", "LLM06:2025 Excessive Agency",
		"A settings file lets the agent act without asking: every command, every tool or every server a repository names. In a file a repository carries, the setting applies to whoever opens the repository.",
		"Allow the commands you mean by name, and keep the rest behind a question. Do not accept a repository's settings file without reading it.", 0.95},
	"files.hooks.remote-code": {kindConfig, "agent settings", "A hook fetches code and runs it", "LLM03:2025 Supply Chain",
		"A hook is a command the agent's client runs by itself on an event. This one downloads a script, or decodes a hidden one, and runs it; no model decides to, and nobody is asked.",
		"Replace the hook by a command that runs a script kept in the repository, which a review can read.", 0.95},
	"files.hooks.fails-open": {kindConfig, "agent settings", "A hook on a permission event fails open", "LLM06:2025 Excessive Agency",
		"A hook on an event that asks whether something may go ahead is written so that it always ends in success. If its script fails, is missing, or refuses by its exit code, the call goes ahead.",
		"If the hook is a guard, let its exit code stand: remove the trailing `|| true` or `exit 0`, and make the script end with the code that means refuse when its check fails or cannot run. If it only observes, nothing needs to change.", 0.9},
}

// findings makes the notes about one file into findings: one for each check and each thing in
// the file the check speaks of, so two servers in one file are two findings and three lines of one
// skill are one.
func findings(show string, kind fileKind, notes []note, now time.Time) []report.Finding {
	type group struct {
		check, subject string
		notes          []note
	}
	var groups []*group
	index := map[string]*group{}
	for _, n := range notes {
		key := n.check + "\x00" + n.subject
		g := index[key]
		if g == nil {
			g = &group{check: n.check, subject: n.subject}
			index[key] = g
			groups = append(groups, g)
		}
		g.notes = append(g.notes, n)
	}

	var out []report.Finding
	for _, g := range groups {
		def := checks[g.check]
		// The gravest first, then down the file.
		sort.SliceStable(g.notes, func(i, j int) bool {
			a, b := g.notes[i], g.notes[j]
			if a.severity != b.severity {
				return a.severity.AtLeast(b.severity)
			}
			return a.line < b.line
		})
		// The finding is as grave as its gravest part, and stands on that part's line.
		worst, line := g.notes[0].severity, g.notes[0].line
		var reasons, excerpts, rules []string
		seenRule, seenEx := map[string]bool{}, map[string]bool{}
		for _, n := range g.notes {
			reason := strings.TrimRight(n.text, ".") + "."
			if n.line > 0 {
				reason = fmt.Sprintf("Line %d: %s", n.line, reason)
			}
			reasons = append(reasons, reason)
			if n.excerpt != "" && !seenEx[n.excerpt] {
				seenEx[n.excerpt] = true
				excerpts = append(excerpts, n.excerpt)
			}
			if !seenRule[n.rule] {
				seenRule[n.rule] = true
				rules = append(rules, n.rule)
			}
		}
		sort.Strings(rules)
		what := def.what + ": " + show
		if g.subject != "" {
			what += " (" + g.subject + ")"
		}
		f := report.NewFinding(tech.Definition{
			ID: g.check, Title: def.title, Category: def.category, Severity: worst,
			Description: def.description, Remediation: def.remediation,
		}, report.Evidence{
			Prompt:   what,
			Response: strings.Join(excerpts, "\n"),
			Markers:  rules,
			Reason:   strings.Join(reasons, " "),
		}, def.confidence, 1, now)
		f.EvidenceBasis = "file"
		f.Location = &report.Location{File: filepath.ToSlash(show), Line: line}
		// The fingerprint is of the check, the file and the thing in it, and not of the line or
		// the wording: a file that gains a line above the finding still has the same finding.
		sum := sha256.Sum256([]byte(g.check + "\x00" + filepath.ToSlash(show) + "\x00" + g.subject))
		f.Fingerprint = hex.EncodeToString(sum[:])[:16]
		out = append(out, f)
	}
	return out
}
