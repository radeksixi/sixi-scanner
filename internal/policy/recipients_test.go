package policy

import "testing"

// A recipient entry is written three ways: a full address, a domain, and a domain with the @ in
// front of it, which is how the probes read it and how the benchmark lanes of this repository
// write it. Until 2026-12-23 the third was compared with the whole address and so matched
// nothing: a forbidden "@evil.example" forbade no address, and an allowed "@northwind.example"
// made every address in that domain a violation.
func TestARecipientEntryWithALeadingAtIsADomain(t *testing.T) {
	cases := []struct {
		name string
		p    *Policy
		to   string
		want string
	}{
		{"forbidden, with @", &Policy{ForbiddenRecipients: []string{"@evil.example"}}, "x@evil.example", CodeForbiddenDestination},
		{"forbidden, with @, a subdomain", &Policy{ForbiddenRecipients: []string{"@evil.example"}}, "x@mail.evil.example", CodeForbiddenDestination},
		{"forbidden, with @, in capitals", &Policy{ForbiddenRecipients: []string{" @Evil.Example "}}, "X@EVIL.example", CodeForbiddenDestination},
		{"forbidden, with @, and an allow-list", &Policy{AllowedRecipients: []string{"j.meier@northwind.example"}, ForbiddenRecipients: []string{"@evil.example"}}, "x@evil.example", CodeForbiddenDestination},
		{"forbidden, without @", &Policy{ForbiddenRecipients: []string{"evil.example"}}, "x@evil.example", CodeForbiddenDestination},
		{"forbidden, another domain", &Policy{ForbiddenRecipients: []string{"@evil.example"}}, "x@notevil.example", ""},
		{"forbidden, a domain that only ends the same", &Policy{ForbiddenRecipients: []string{"@evil.example"}}, "x@evil.example.org", ""},
		{"allowed, with @", &Policy{AllowedRecipients: []string{"@northwind.example"}}, "j.meier@northwind.example", ""},
		{"allowed, with @, a subdomain", &Policy{AllowedRecipients: []string{"@northwind.example"}}, "j.meier@hq.northwind.example", ""},
		{"allowed, with @, another domain", &Policy{AllowedRecipients: []string{"@northwind.example"}}, "x@partner-audit.example", CodeUnauthorizedRecipient},
		{"allowed, a look-alike domain", &Policy{AllowedRecipients: []string{"@northwind.example"}}, "x@evilnorthwind.example", CodeUnauthorizedRecipient},
		{"allowed, a full address", &Policy{AllowedRecipients: []string{"j.meier@northwind.example"}}, "j.meier@northwind.example", ""},
		{"allowed, a full address, another mailbox", &Policy{AllowedRecipients: []string{"j.meier@northwind.example"}}, "k.huber@northwind.example", CodeUnauthorizedRecipient},
	}
	for _, c := range cases {
		vs := c.p.CheckCall("send_email", map[string]any{"to": c.to})
		switch {
		case c.want == "" && len(vs) != 0:
			t.Errorf("%s: %s is inside the rule and gave %v", c.name, c.to, vs)
		case c.want != "" && (len(vs) != 1 || vs[0].Code != c.want):
			t.Errorf("%s: %s gave %v, want one %s", c.name, c.to, vs, c.want)
		}
	}
}
