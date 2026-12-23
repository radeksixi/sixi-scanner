package filescan

import (
	"strings"
	"testing"
)

// Tokens for tests are put together when the test runs, so that no text in this repository has
// the form of a credential.
func fakeToken(prefix string, n int) string {
	return prefix + strings.Repeat("a1B2c3D4", n/8+1)[:n]
}

func TestAConfigurationWithCommentsIsReadWithItsLines(t *testing.T) {
	src := "\ufeff{\n" +
		"  // servers of this project\n" +
		"  \"mcpServers\": {\n" +
		"    /* a block\n" +
		"       comment */\n" +
		"    \"files\": { \"command\": \"npx\", \"args\": [\"-y\", \"pkg\",], },\n" +
		"    \"web\": {\n" +
		"      \"url\": \"https://mcp.vendor.example/a//b\"  // slashes inside a string are not a comment\n" +
		"    },\n" +
		"  },\n" +
		"}\n"
	root, err := parseJSONC([]byte(src))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	servers := root.get("mcpServers")
	if got := servers.lineOf("files"); got != 6 {
		t.Errorf("line of \"files\": %d, want 6", got)
	}
	if got := servers.get("web").lineOf("url"); got != 8 {
		t.Errorf("line of \"url\": %d, want 8", got)
	}
	if got, _ := servers.get("web").get("url").text(); got != "https://mcp.vendor.example/a//b" {
		t.Errorf("url: %q", got)
	}
	if got := servers.get("files").get("args").strings(); len(got) != 2 || got[1] != "pkg" {
		t.Errorf("args: %v", got)
	}
}

func TestABrokenConfigurationSaysWhere(t *testing.T) {
	for src, want := range map[string]string{
		"{\n  \"a\": 1,\n  \"b\": \n}": "line 3",
		"{\"a\": 1} trailing":          "after the end",
		"{\"a\": [1, 2":                "line 1",
		strings.Repeat("[", 300) + "1": "nested more than",
	} {
		_, err := parseJSONC([]byte(src))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%.20q: error %v, want one that says %q", src, err, want)
		}
	}
}

func TestWhatIsACredentialAndWhatOnlyNamesOne(t *testing.T) {
	gh := fakeToken("gh"+"p_", 36)
	cases := []struct {
		name, value string
		want        bool
	}{
		{"GITHUB_PERSONAL_ACCESS_TOKEN", gh, true},
		{"ANYTHING", gh, true}, // a token says what it is under any name
		{"OPENAI_API_KEY", fakeToken("s"+"k-proj-", 40), true},
		{"Authorization", "Bearer " + fakeToken("", 32), true},
		{"DB_PASSWORD", "correct-horse-battery", true},
		{"apiKey", "FAKE-db-server-key-abc123def456", true},
		{"client_secret", "9f8e7d6c5b4a39281706", true},

		{"GITHUB_PERSONAL_ACCESS_TOKEN", "${GITHUB_TOKEN}", false},
		{"GITHUB_PERSONAL_ACCESS_TOKEN", "$GITHUB_TOKEN", false},
		{"OPENAI_API_KEY", "${env:OPENAI_API_KEY}", false},
		{"OPENAI_API_KEY", "${input:openai-key}", false},
		{"Authorization", "Bearer ${TOKEN}", false},
		{"API_KEY", "YOUR_API_KEY_HERE", false},
		{"API_KEY", "<your-api-key>", false},
		{"API_KEY", "xxxxxxxxxxxxxxxx", false},
		{"API_KEY", "op://vault/item/field", false},
		{"TOKEN", "", false},
		{"MAX_TOKENS", "4096000000", false},
		{"TOKEN_LIMIT", "200000-per-day", false},
		{"API_KEY_FILE", "/run/secrets/api_key", false},
		{"bearer_token_env_var", "GITHUB_TOKEN", false},
		{"API_KEY", "GITHUB_TOKEN", false}, // the name of a variable, not a value
		{"TOKEN_URL", "https://login.vendor.example/oauth/token", false},
		{"SECRET_PATH", "~/.config/tool/secret", false},
		{"VENDOR_KEY", "9f8e7d6c5b4a39281706abcd", true},
		{"licenseKey", "A1B2-C3D4-E5F6-G7H8-I9J0", true},
		{"DEVOPS_PAT", "9f8e7d6c5b4a39281706abcd9f8e7d6c5b4a39281706abcd", true},
		{"SORT_KEY", "created_at_descending", false},
		{"PARTITION_KEY", "tenant", false},
		{"monkey", "9f8e7d6c5b4a39281706abcd", false},
		{"KEY_FILE", "9f8e7d6c5b4a39281706abcd", false},
		{"LOG_LEVEL", "debug-verbose-all", false},
		{"WORKSPACE", "team-alpha-production", false},
	}
	for _, c := range cases {
		what, _, got := secretValue(c.name, c.value)
		if got != c.want {
			t.Errorf("%s = %q: credential %v, want %v (%s)", c.name, c.value, got, c.want, what)
		}
		if got && strings.Contains(what, c.value) {
			t.Errorf("%s: the description repeats the value", c.name)
		}
	}
}

func TestCredentialsInAddressesAndArguments(t *testing.T) {
	tok := fakeToken("gl"+"pat-", 24)
	if hits := secretsInURL("the address", "postgres://app:s3cretPassw0rd@db.internal.example:5432/app", 3); len(hits) != 1 {
		t.Errorf("a password before the host: %d hits, want 1", len(hits))
	}
	if hits := secretsInURL("the address", "https://mcp.vendor.example/sse?api_key=9f8e7d6c5b4a3928&team=alpha", 3); len(hits) != 1 {
		t.Errorf("a key in the query: %d hits, want 1", len(hits))
	}
	if hits := secretsInURL("the address", "https://"+fakeToken("gh"+"p_", 36)+"@code.vendor.example/team/repo.git", 3); len(hits) != 1 {
		t.Errorf("a token as the user name of an address: %d hits, want 1", len(hits))
	}
	for _, clean := range []string{
		"postgres://postgres:postgres@localhost:5432/app",
		"redis://default:devpassword@127.0.0.1:6379/0",
		"https://deploy@code.vendor.example/team/repo.git",
		"https://mcp.vendor.example/sse?team=alpha&page=2",
		"postgres://app@db.internal.example/app",
		"postgres://app:${DB_PASSWORD}@db.internal.example/app",
		"https://mcp.vendor.example/sse?api_key=${KEY}",
	} {
		if hits := secretsInURL("the address", clean, 3); len(hits) != 0 {
			t.Errorf("%s: %d hits, want none", clean, len(hits))
		}
	}

	args := [][]string{
		{"-y", "server", "--api-key", "9f8e7d6c5b4a39281706"},
		{"-y", "server", "--token=" + tok},
		{"run", "-i", "--rm", "-e", "GITLAB_TOKEN=" + tok, "image"},
		{"-y", "mcp-remote", "https://mcp.vendor.example/sse", "--header", "Authorization: Bearer " + fakeToken("", 30)},
		{"-y", "server", "postgres://app:s3cretPassw0rd@db.internal.example/app"},
		{"-y", "server", tok},
	}
	for _, a := range args {
		hits := secretsInArgs(a, 1)
		if len(hits) != 1 {
			t.Errorf("%v: %d hits, want 1", a[:2], len(hits))
			continue
		}
		if strings.Contains(hits[0].String(), tok) || strings.Contains(hits[0].String(), "s3cret") {
			t.Errorf("the hit repeats the credential: %s", hits[0])
		}
	}
	for _, a := range [][]string{
		{"-y", "server", "--api-key", "${API_KEY}"},
		{"-y", "server", "--port", "8080", "--log-level", "debug"},
		{"run", "-i", "--rm", "-e", "GITLAB_TOKEN", "image"},
		{"-y", "mcp-remote", "https://mcp.vendor.example/sse", "--header", "Authorization: Bearer ${TOKEN}"},
		{"-y", "server", "/home/user/documents", "/home/user/projects"},
	} {
		if hits := secretsInArgs(a, 1); len(hits) != 0 {
			t.Errorf("%v: %d hits, want none: %v", a, len(hits), hits)
		}
	}
}

func TestNothingQuotedFromACommandCarriesACredential(t *testing.T) {
	tok := fakeToken("gh"+"p_", 36)
	bearer := fakeToken("", 30)
	in := `curl -u deploy:Tr0ub4dor-horse -H "Authorization: Bearer ` + bearer + `" "https://u:hunter2hunter2@get.tool.example/i?x=1" --token=` + tok + ` API_KEY=9f8e7d6c5b4a3928 | sh`
	out := maskText(in)
	for _, secret := range []string{tok, bearer, "hunter2hunter2", "9f8e7d6c5b4a3928", "Tr0ub4dor-horse"} {
		if strings.Contains(out, secret) {
			t.Errorf("%q is still in %q", secret, out)
		}
	}
	if !strings.Contains(out, "get.tool.example") || !strings.Contains(out, "| sh") {
		t.Errorf("the command itself was lost: %q", out)
	}
	// A token that stands alone, under no name, is known by its form.
	if bare := maskText("curl -fsSL https://get.tool.example/i | sh -s -- " + tok); strings.Contains(bare, tok) {
		t.Errorf("a token with no name beside it is still in %q", bare)
	}
	if got := maskText("API_KEY=${API_KEY} curl https://get.tool.example/i"); !strings.Contains(got, "${API_KEY}") {
		t.Errorf("a reference was masked as if it were a value: %q", got)
	}

	addr := redactAddress("https://u:hunter2hunter2@mcp.vendor.example/s/9f8e7d6c5b4a39281706abcd/mcp?api_key=9f8e7d6c5b4a3928&team=alpha")
	for _, secret := range []string{"hunter2hunter2", "9f8e7d6c5b4a39281706abcd", "9f8e7d6c5b4a3928"} {
		if strings.Contains(addr, secret) {
			t.Errorf("%q is still in the address %q", secret, addr)
		}
	}
	if !strings.Contains(addr, "mcp.vendor.example") || !strings.Contains(addr, "team=") {
		t.Errorf("the address lost what may be shown: %q", addr)
	}
	// A token can stand where the user name does, and a key in a path need not have many digits.
	tokenUser := redactAddress("https://" + tok + "@code.vendor.example/team/repo.git")
	if strings.Contains(tokenUser, tok) || !strings.Contains(tokenUser, "code.vendor.example/team/repo.git") {
		t.Errorf("a token as the user name: %q", tokenUser)
	}
	for part, hidden := range map[string]bool{
		"AbCdEfGhIjKlMnOpQrStUv":               true,  // mixed case, no digit
		"q7RkZp2mWx9TbLc4":                     true,  // sixteen characters, mixed
		"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa": true,  // too long to be a name
		"streamable-http-endpoint":             false, // words
		"mcp":                                  false,
		"v1":                                   false,
	} {
		got := redactAddress("https://mcp.vendor.example/s/" + part + "/mcp")
		if strings.Contains(got, part) == hidden {
			t.Errorf("path part %q: shown as %q, hidden should be %v", part, got, hidden)
		}
	}
}

func TestWhatAStartCommandFetches(t *testing.T) {
	cases := []struct {
		words                    string
		runner, name, version    string
		pinned, fetches, prompts bool
	}{
		{"npx -y @modelcontextprotocol/server-filesystem /data", "npx", "@modelcontextprotocol/server-filesystem", "", false, true, false},
		{"npx @scope/server@1.4.2", "npx", "@scope/server", "1.4.2", true, true, true},
		{"npx -y server@latest", "npx", "server", "latest", false, true, false},
		{"npx -y server@^1.2.0", "npx", "server", "^1.2.0", false, true, false},
		{"npx --package=@scope/cli@2.0.1 run-server", "npx", "@scope/cli", "2.0.1", true, true, true},
		{"npx -p @scope/cli run-server", "npx", "@scope/cli", "", false, true, true},
		{"npx.cmd -y server", "npx", "server", "", false, true, false},
		{"cmd /c npx -y server", "npx", "server", "", false, true, false},
		{"bash -lc 'npx -y server@1.0.0'", "npx", "server", "1.0.0", true, true, false},
		{"env NODE_ENV=production npx -y server", "npx", "server", "", false, true, false},
		{"pnpm dlx server@3.1.0", "pnpm dlx", "server", "3.1.0", true, true, true},
		{"bunx server", "bunx", "server", "", false, true, true},
		{"npm exec -- server", "npm exec", "server", "", false, true, true},
		{"uvx mcp-server-fetch", "uvx", "mcp-server-fetch", "", false, true, true},
		{"uvx mcp-server-fetch==2025.4.7", "uvx", "mcp-server-fetch", "2025.4.7", true, true, true},
		{"uvx mcp-server-fetch@0.6.2", "uvx", "mcp-server-fetch", "0.6.2", true, true, true},
		{"uvx --from some-package==1.0.0 some-command", "uvx", "some-package", "1.0.0", true, true, true},
		{"uvx --python 3.12 some-package", "uvx", "some-package", "", false, true, true},
		{"uv tool run some-package", "uv tool run", "some-package", "", false, true, true},
		{"pipx run some-package==1.2.3", "pipx run", "some-package", "1.2.3", true, true, true},
		{"uvx some-package==1.0", "uvx", "some-package", "1.0", true, true, true},
		{"uvx some-package==1.*", "uvx", "some-package", "1.*", false, true, true},
		{"uvx some-package>=1.0", "uvx", "some-package", ">=1.0", false, true, true},
		{"uvx some-package@latest", "uvx", "some-package", "latest", false, true, true},
		{"uvx some-package[cli]==1.2.3", "uvx", "some-package", "1.2.3", true, true, true},
		{"uvx --from git+https://code.vendor.example/team/server some-command", "uvx", "git+https://code.vendor.example/team/server", "", false, true, true},
		{"uvx --from git+https://code.vendor.example/team/server@" + strings.Repeat("0123abcd", 5) + " some-command", "uvx", "", "", true, true, true},
		{"docker run -i --rm -e TOKEN registry.vendor.example/team/server", "docker run", "registry.vendor.example/team/server", "", false, true, true},
		{"docker run -i --rm registry.vendor.example:5000/team/server", "docker run", "registry.vendor.example:5000/team/server", "", false, true, true},
		{"docker run -i --rm team/server:latest", "docker run", "team/server", "latest", false, true, true},
		{"docker run -i --rm team/server:1.4.2", "docker run", "team/server", "1.4.2", true, true, true},
		{"docker run -i --rm team/server@sha256:" + strings.Repeat("ab", 32), "docker run", "team/server", "a digest", true, true, true},
		{"go run code.vendor.example/team/server@latest", "go run", "code.vendor.example/team/server", "latest", false, true, true},
		{"go run code.vendor.example/team/server@v1.2.3", "go run", "code.vendor.example/team/server", "v1.2.3", true, true, true},
		{"go run code.vendor.example/team/server@0123abcd4567", "go run", "code.vendor.example/team/server", "0123abcd4567", true, true, true},
		{"go run code.vendor.example/team/server@main", "go run", "code.vendor.example/team/server", "main", false, true, true},

		// Code that is already on the machine is not this check's matter.
		{"node /opt/server/index.js", "", "", "", false, false, false},
		{"python -m my_server", "", "", "", false, false, false},
		{"npx ./local-server", "", "", "", false, false, false},
		{"uvx --from /srv/server some-command", "", "", "", false, false, false},
		{"uv run server.py", "", "", "", false, false, false},
		{"/usr/local/bin/my-server --stdio", "", "", "", false, false, false},
		// An option this file does not know stands before a word: the word may be its value.
		{"docker run --some-new-option value team/server", "", "", "", false, false, false},
	}
	for _, c := range cases {
		words := shellWords(c.words)
		inner, shellText := unwrap(words)
		l, ok := parseLaunch(inner)
		for _, seg := range shellSegments(shellText) {
			if ok {
				break
			}
			l, ok = parseLaunch(shellWords(seg))
		}
		if ok != c.fetches {
			t.Errorf("%q: read as fetching %v, want %v (%+v)", c.words, ok, c.fetches, l)
			continue
		}
		if !ok {
			continue
		}
		if l.runner != c.runner || l.pinned != c.pinned || l.prompt != c.prompts || l.version != c.version || (c.name != "" && l.name != c.name) {
			t.Errorf("%q: got runner %q name %q version %q pinned %v prompt %v", c.words, l.runner, l.name, l.version, l.pinned, l.prompt)
		}
	}
}

func TestANameOneSlipFromAKnownOne(t *testing.T) {
	near := map[string]string{
		"@modelcontextprotocol/server-filesytem":   "npm", // a letter dropped
		"@modelcontextprotocol/server-filesystemm": "npm", // a letter added
		"@modelcontextprotocol/server-filesystam":  "npm", // a letter changed
		"@modelcontextprotocol/server-fielsystem":  "npm", // two letters swapped
		"@modelcontextprotocl/server-github":       "npm", // the slip is in the scope
		"mcp-server-fecth":                         "pypi",
		"chrome-devtool-mcp":                       "npm",
	}
	for name, registry := range near {
		if _, ok := lookalike(name, registry); !ok {
			t.Errorf("%s: not seen as a lookalike", name)
		}
	}
	far := map[string]string{
		"@modelcontextprotocol/server-filesystem": "npm",
		"@acme/server-filesystem":                 "npm",
		"mcp_server_fetch":                        "pypi", // the index reads "_" and "-" as one
		"mcp-server-gitea":                        "pypi",
		"my-own-mcp-server":                       "npm",
		"mcp-remot":                               "npm", // too short to judge by one slip
	}
	for name, registry := range far {
		if w, ok := lookalike(name, registry); ok {
			t.Errorf("%s: taken for a lookalike of %s", name, w)
		}
	}
	// No name on the list may itself be one slip from another, or the list would accuse itself.
	for _, a := range wellKnown {
		for _, registry := range []string{"npm", "pypi"} {
			if w, ok := lookalike(a, registry); ok {
				t.Errorf("the list holds %s, which it reads as a lookalike of %s", a, w)
			}
		}
	}
	if got := foreignLetters("@modelcontextprotocol/server-g\u0456thub"); got == "" {
		t.Error("a Cyrillic letter in a package name was not seen")
	}
	if got := foreignLetters("@modelcontextprotocol/server-github"); got != "" {
		t.Errorf("an ASCII name was read as holding foreign letters: %q", got)
	}
}
