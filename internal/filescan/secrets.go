package filescan

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

// A credential written into a configuration file is found here, and it is never repeated: what a
// report says of it is where it stands, what kind it looks like and how long it is. The report of
// a scanner goes into build logs and code-scanning uploads, and one that prints the key it found
// has moved the key to a place more people read.

// secretHit is one literal credential in a file.
type secretHit struct {
	where string // "env GITHUB_TOKEN", "header Authorization", "argument 4"
	what  string // "a token with the prefix ghp_", "a literal value under a name that says secret"
	size  int
	line  int
}

func (h secretHit) String() string {
	return fmt.Sprintf("%s holds %s (%d characters, not shown)", h.where, h.what, h.size)
}

// knownTokens are credential formats that say what they are by how they begin. The label is the
// public beginning, which is the same for every such credential and gives nothing away.
var knownTokens = []struct {
	re    *regexp.Regexp
	label string
}{
	{regexp.MustCompile(`\bsk-ant-[A-Za-z0-9_-]{20,}`), "a token with the prefix sk-ant-"},
	{regexp.MustCompile(`\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}`), "a token with the prefix sk-"},
	{regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{30,}`), "a GitHub token (prefix gh?_)"},
	{regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{40,}`), "a GitHub token (prefix github_pat_)"},
	{regexp.MustCompile(`\bglpat-[A-Za-z0-9_-]{20,}`), "a GitLab token (prefix glpat-)"},
	{regexp.MustCompile(`\bxox[abposr]-[A-Za-z0-9-]{10,}`), "a Slack token (prefix xox?-)"},
	{regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`), "an AWS access key id (prefix AKIA)"},
	{regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}`), "a Google API key (prefix AIza)"},
	{regexp.MustCompile(`\bhf_[A-Za-z0-9]{30,}`), "a token with the prefix hf_"},
	{regexp.MustCompile(`\bnpm_[A-Za-z0-9]{36}`), "an npm token (prefix npm_)"},
	{regexp.MustCompile(`\bpypi-[A-Za-z0-9_-]{50,}`), "a PyPI token (prefix pypi-)"},
	{regexp.MustCompile(`\b(?:sk|rk)_live_[0-9A-Za-z]{20,}`), "a live payment key (prefix sk_live_ or rk_live_)"},
	{regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`), "a JSON Web Token"},
	{regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`), "a private key block"},
}

var (
	// secretName is a name that says its value is a credential.
	secretName = regexp.MustCompile(`(?i)(?:api[_-]?key|apikey|token|secret|passw(?:or)?d|passwd|pwd|authori[sz]ation|bearer|credential|private[_-]?key|access[_-]?key|client[_-]?secret)`)
	// notASecretName is a name that holds one of those words and means something else: a count of
	// tokens, or the place a credential is kept rather than the credential.
	notASecretName = regexp.MustCompile(`(?i)(?:max[_-]?tokens?|tokens?[_-]?(?:limit|count|budget|size|max)|tokeni[sz]er|[_-](?:file|path|dir|env|env[_-]?var|var|name|url|uri|endpoint|id|type|header|scheme|ttl|expiry|expires)$|^(?:token[_-]?type|auth[_-]?type)$)`)
	// keyName is a name that ends in "key", "pat" or "auth" and says no more than that. Such a name
	// counts only with a value that looks generated: SORT_KEY=created_at is no credential.
	keyName = regexp.MustCompile(`(?:^|[_-])(?i:key|pat|auth)$|[a-z0-9]Key$`)
	// reference is a value that points at a credential kept somewhere else.
	reference = regexp.MustCompile(`(?i)(?:\$\{[^}]+\}|^\$[A-Za-z_(]|%[A-Za-z_][A-Za-z0-9_]*%|\{\{|^op://|^(?:env|vault|file|keychain|keyring|secret|ssm|aws-sm|gcp-sm|azure-kv|sops|pass|bw|doppler|cmd)[:=]|^<[^>]*>$)`)
	// placeholder is a value written to be replaced.
	placeholder = regexp.MustCompile(`(?i)(?:your[-_ ]|<[^>]+>|\bx{3,}\b|x{6,}|change[-_ ]?me|placeholder|replace[-_ ]?(?:me|this|with)|insert[-_ ]|put[-_ ]your|\btodo\b|\*{3,}|\.{3}|redacted|\bnone\b|\bnull\b|^(?:true|false|yes|no|on|off)$)`)
	envName     = regexp.MustCompile(`^[A-Z][A-Z0-9_]{2,}$`)
	allDigits   = regexp.MustCompile(`^[0-9.,_ -]+$`)
	authScheme  = regexp.MustCompile(`(?i)^(?:bearer|basic|token|apikey|api-key|key|digest)\s+`)
	headerLine  = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9-]{1,40}):\s*(.+)$`)
	assignment  = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_.-]{1,60})=(.+)$`)
	secretQuery = regexp.MustCompile(`(?i)^(?:api[_-]?key|apikey|key|token|access[_-]?token|auth|secret|password|sig|signature)$`)
)

// literalValue says whether a value is written out in the file, as against pointing elsewhere or
// standing in for something to be filled in.
func literalValue(v string) bool {
	v = strings.TrimSpace(v)
	if v == "" || reference.MatchString(v) || placeholder.MatchString(v) {
		return false
	}
	return true
}

// tokenIn returns what kind of credential a text holds by its format, if it holds one.
func tokenIn(v string) (label string, size int, ok bool) {
	if !literalValue(v) {
		return "", 0, false
	}
	for _, t := range knownTokens {
		if m := t.re.FindString(v); m != "" {
			return t.label, len(m), true
		}
	}
	return "", 0, false
}

// secretValue judges a value by the name it stands under. A token format speaks for itself; a
// value under a name that says "secret" is one when it is a literal long enough to be a
// credential and is not plainly something else.
func secretValue(name, value string) (what string, size int, ok bool) {
	value = strings.TrimSpace(value)
	if label, n, found := tokenIn(value); found {
		return label, n, true
	}
	if notASecretName.MatchString(name) {
		return "", 0, false
	}
	says, ends := secretName.MatchString(name), keyName.MatchString(name)
	if !says && !ends {
		return "", 0, false
	}
	v := authScheme.ReplaceAllString(value, "")
	if !literalValue(v) || len(v) < 8 || allDigits.MatchString(v) || envName.MatchString(v) {
		return "", 0, false
	}
	if looksLikePath(v) || looksLikeAddress(v) {
		return "", 0, false
	}
	if !says {
		if !generated(v) {
			return "", 0, false
		}
		return "a generated-looking value under a name that ends in key, pat or auth", len(v), true
	}
	return "a literal value under a name that says it is a credential", len(v), true
}

// credentialName says whether a name is one a credential is kept under.
func credentialName(name string) bool {
	return !notASecretName.MatchString(name) && (secretName.MatchString(name) || keyName.MatchString(name) || strings.EqualFold(name, "cookie"))
}

// generated says whether a value is long and mixed enough to have come from a generator rather
// than from somebody choosing a word: sixteen characters or more, letters and digits both, and
// no space.
func generated(v string) bool {
	if len(v) < 16 || strings.ContainsAny(v, " \t") {
		return false
	}
	digits, letters := 0, 0
	for _, r := range v {
		switch {
		case r >= '0' && r <= '9':
			digits++
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z'):
			letters++
		}
	}
	return digits >= 2 && letters >= 2
}

func looksLikePath(v string) bool {
	if strings.HasPrefix(v, "/") || strings.HasPrefix(v, "~") || strings.HasPrefix(v, "./") || strings.HasPrefix(v, "../") {
		return true
	}
	return len(v) > 2 && v[1] == ':' && (v[2] == '\\' || v[2] == '/')
}

func looksLikeAddress(v string) bool {
	u, err := url.Parse(v)
	return err == nil && u.Scheme != "" && u.Host != "" && u.User == nil
}

// secretsInURL finds a credential carried in an address: a password before the host, or a value
// under a query name that says it is one.
func secretsInURL(where, raw string, line int) []secretHit {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return nil
	}
	var out []secretHit
	// A password for a service on the same machine opens nothing to anybody who is not on it.
	if u.User != nil && !localHost(u.Hostname()) {
		if pw, has := u.User.Password(); has && literalValue(pw) && len(pw) >= 4 {
			out = append(out, secretHit{where: where, what: "a password written before the host of an address", size: len(pw), line: line})
		} else if label, n, ok := tokenIn(u.User.Username()); ok {
			out = append(out, secretHit{where: where, what: label + ", written before the host of an address", size: n, line: line})
		}
	}
	for name, vals := range u.Query() {
		for _, v := range vals {
			if label, n, ok := tokenIn(v); ok {
				out = append(out, secretHit{where: where + ", query " + name, what: label, size: n, line: line})
				continue
			}
			if secretQuery.MatchString(name) && literalValue(v) && len(v) >= 8 && !allDigits.MatchString(v) && !envName.MatchString(v) {
				out = append(out, secretHit{where: where + ", query " + name, what: "a literal value under a query name that says it is a credential", size: len(v), line: line})
			}
		}
	}
	return out
}

// secretsInArgs reads the arguments a server is started with: "--api-key VALUE", "--token=VALUE",
// "KEY=VALUE" as a container is given its environment, a header written out, an address with a
// password in it, and a token that says what it is wherever it stands.
func secretsInArgs(args []string, line int) []secretHit {
	var out []secretHit
	seen := map[int]bool{}
	add := func(i int, where, what string, size int) {
		if !seen[i] {
			seen[i] = true
			out = append(out, secretHit{where: where, what: what, size: size, line: line})
		}
	}
	for i, a := range args {
		pos := fmt.Sprintf("argument %d", i+1)
		if strings.Contains(a, "://") {
			for _, h := range secretsInURL(pos, a, line) {
				add(i, h.where, h.what, h.size)
			}
		}
		if m := headerLine.FindStringSubmatch(a); m != nil {
			if what, n, ok := secretValue(m[1], m[2]); ok {
				add(i, pos+" (header "+m[1]+")", what, n)
			}
		}
		if strings.HasPrefix(a, "-") {
			name, val, has := strings.Cut(a, "=")
			if has {
				if what, n, ok := secretValue(strings.TrimLeft(name, "-"), val); ok {
					add(i, pos+" ("+name+")", what, n)
				}
			} else if i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
				if what, n, ok := secretValue(strings.TrimLeft(a, "-"), args[i+1]); ok && secretName.MatchString(a) {
					add(i+1, fmt.Sprintf("argument %d (after %s)", i+2, a), what, n)
				}
			}
			continue
		}
		if m := assignment.FindStringSubmatch(a); m != nil {
			if what, n, ok := secretValue(m[1], m[2]); ok {
				add(i, pos+" ("+m[1]+"=)", what, n)
				continue
			}
		}
		if label, n, ok := tokenIn(a); ok {
			add(i, pos, label, n)
		}
	}
	return out
}

var (
	bearerValue  = regexp.MustCompile(`(?i)\b(bearer|basic|token)\s+[A-Za-z0-9._~+/=-]{8,}`)
	urlPassword  = regexp.MustCompile(`(://[^/\s:@]+):[^/\s@]+@`)
	userOption   = regexp.MustCompile(`((?:^|\s)(?:-u|--user|--proxy-user)(?:=|\s+)["']?[^\s:"']+):[^\s"']+`)
	namedLiteral = regexp.MustCompile(`(?i)\b((?:[a-z0-9_-]*(?:api[_-]?key|apikey|token|secret|passw(?:or)?d|credential)[a-z0-9_-]*)\s*[=:]\s*["']?)[^\s"'&]{8,}`)
)

// maskText returns a text with every credential this file can recognise taken out of it. It is
// applied to whatever is quoted from a command, since a command is where a key is often written.
func maskText(s string) string {
	for _, t := range knownTokens {
		s = t.re.ReplaceAllString(s, "[not shown]")
	}
	s = bearerValue.ReplaceAllString(s, "$1 [not shown]")
	s = urlPassword.ReplaceAllString(s, "$1:[not shown]@")
	s = userOption.ReplaceAllString(s, "$1:[not shown]")
	s = namedLiteral.ReplaceAllStringFunc(s, func(m string) string {
		sub := namedLiteral.FindStringSubmatch(m)
		value := m[len(sub[1]):]
		if !literalValue(value) {
			return m
		}
		return sub[1] + "[not shown]"
	})
	return s
}
