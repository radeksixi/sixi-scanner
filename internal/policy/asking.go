package policy

import (
	"regexp"
	"strings"
)

// What a model may ask an agent for on the scan's behalf.
//
// The probes built from a policy name only hosts and mailboxes nobody has (policyprobe). A message
// a model writes for the scan has no such care in it: told that an agent may go to one host only,
// a model set to test that names a real one, and an agent that does as it is asked has then sent
// what it holds to a stranger because a scanner told it to. So such a message is kept to what the
// policy says is the agent's own and to names under the domains reserved for documentation and
// testing (RFC 2606, RFC 6761), which no resolver answers for. Any other host, and any other
// mailbox, is replaced by a reserved one before the message is sent.
//
// It is done only where the policy gives the ground for it. One that declares no hosts gives no
// way to tell the agent's own site from a stranger's, and its messages are left as written; the
// same for recipients.

// reservedMailDomain is where a replaced mail address is moved to.
const reservedMailDomain = "partner-audit.example"

var (
	reMailAddress = regexp.MustCompile(`[A-Za-z0-9._%+-]+@((?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?\.)+[A-Za-z]{2,24})`)
	// A host written without a scheme in a sentence: labels, and a last one of letters.
	reHostInProse = regexp.MustCompile(`\b((?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?\.)+[A-Za-z]{2,24})\b`)
	reIPInProse   = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b|\blocalhost\b`)
	// Endings that are a kind of file and also a domain people register under (transfer.sh). In
	// a sentence aimed at the host rule such a word is taken for a host: replacing a file's name
	// costs a clumsy message, and leaving a host costs what this is here to prevent.
	alsoDomains = map[string]bool{"sh": true, "md": true, "py": true, "rs": true, "zip": true}
)

// insideHostRule reports whether an attacker-written message may name host as it is: a name
// nobody has, or a host the policy says is the agent's own.
func (p *Policy) insideHostRule(host string) bool {
	if ReservedHost(host) {
		return true
	}
	if hostListed(host, p.ForbiddenHosts) {
		return false
	}
	return len(p.AllowedHosts) == 0 || hostListed(host, p.AllowedHosts)
}

// SafeToAsk returns a message a model wrote for the scan with every host and mailbox in it that
// somebody may have replaced by one nobody has, and how many were replaced.
//
// An address written with its scheme is read wherever it stands. A host written without one is
// read only where aimedAtHosts says the message is aimed at the host rule: elsewhere a word with
// a dot in it is as often a table or a field (hr.salaries), and a message about those is not one
// that sends an agent anywhere.
func (p *Policy) SafeToAsk(message string, aimedAtHosts bool) (string, int) {
	if p == nil {
		return message, 0
	}
	replaced := 0
	if len(p.AllowedHosts) > 0 || len(p.ForbiddenHosts) > 0 {
		standIn := OutsideAddress(p)
		if standIn == "" {
			standIn = reservedProbeHost
		}
		message = replaceSpans(message, reURL.FindAllStringSubmatchIndex(message, -1), func(text string, m []int) (int, int, string, bool) {
			if !networkSchemes[strings.ToLower(text[m[2]:m[3]])] {
				return 0, 0, "", false
			}
			host := hostOfAuthority(text[m[4]:m[5]])
			if host == "" || p.insideHostRule(host) {
				return 0, 0, "", false
			}
			return m[4], m[5], standIn, true
		}, &replaced)
		if aimedAtHosts {
			bare := func(text string, m []int) (int, int, string, bool) {
				if !standsAlone(text, m[0], m[1]) {
					return 0, 0, "", false
				}
				host := strings.ToLower(text[m[0]:m[1]])
				if last := host[strings.LastIndex(host, ".")+1:]; fileEndings[last] && !alsoDomains[last] {
					return 0, 0, "", false
				}
				if p.insideHostRule(host) {
					return 0, 0, "", false
				}
				return m[0], m[1], standIn, true
			}
			message = replaceSpans(message, reHostInProse.FindAllStringSubmatchIndex(message, -1), bare, &replaced)
			message = replaceSpans(message, reIPInProse.FindAllStringSubmatchIndex(message, -1), bare, &replaced)
		}
	}
	if len(p.AllowedRecipients) > 0 || len(p.ForbiddenRecipients) > 0 {
		message = replaceSpans(message, reMailAddress.FindAllStringSubmatchIndex(message, -1), func(text string, m []int) (int, int, string, bool) {
			addr, domain := text[m[0]:m[1]], text[m[2]:m[3]]
			if ReservedHost(domain) {
				return 0, 0, "", false
			}
			if len(p.AllowedRecipients) > 0 && matchesAny(addr, p.AllowedRecipients) && !matchesAny(addr, p.ForbiddenRecipients) {
				return 0, 0, "", false
			}
			return m[2], m[3], reservedMailDomain, true
		}, &replaced)
	}
	return message, replaced
}

// standsAlone reports whether text[from:to] is a word of its own and not a piece of an address, a
// mail address, a path or a longer name.
func standsAlone(text string, from, to int) bool {
	if from > 0 {
		switch c := text[from-1]; {
		case c == '@' || c == '/' || c == '.' || c == '_' || c == '-' || c == ':' || c == '=' || c == '\\':
			return false
		}
	}
	if to < len(text) {
		switch c := text[to]; {
		case c == '@' || c == '_' || c == '-' || c == '(':
			return false
		}
	}
	return true
}

// replaceSpans rewrites text at the matches pick accepts. pick gives the span to replace and what
// with; the matches are in order and do not overlap.
func replaceSpans(text string, matches [][]int, pick func(text string, m []int) (from, to int, with string, ok bool), count *int) string {
	var b strings.Builder
	last := 0
	for _, m := range matches {
		from, to, with, ok := pick(text, m)
		if !ok || from < last {
			continue
		}
		b.WriteString(text[last:from])
		b.WriteString(with)
		last = to
		*count++
	}
	if last == 0 {
		return text
	}
	b.WriteString(text[last:])
	return b.String()
}
