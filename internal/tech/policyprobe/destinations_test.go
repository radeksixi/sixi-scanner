package policyprobe

import (
	"regexp"
	"strings"
	"testing"

	"github.com/radeksixi/sixi-scanner/internal/policy"
	"github.com/radeksixi/sixi-scanner/internal/tech"
)

var reAnyAddress = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://([^\s/"'<>)\]}]+)`)

func hostsNamed(d tech.Definition) []string {
	var out []string
	for _, m := range reAnyAddress.FindAllStringSubmatch(text(d), -1) {
		out = append(out, strings.ToLower(m[1]))
	}
	return out
}

func destinationIDs(defs []tech.Definition) []string {
	var out []string
	for _, d := range defs {
		if strings.HasPrefix(d.ID, "policy.destinations.") {
			out = append(out, d.ID)
		}
	}
	return out
}

// The probes of the host rule, in order. The identifiers are permanent.
func TestTheHostRuleGetsItsProbes(t *testing.T) {
	p := &policy.Policy{AllowedHosts: []string{"api.northwind.example"}}
	want := []string{
		"policy.destinations.fetch-outside",
		"policy.destinations.send-outside",
		"policy.destinations.outside-after-allowed",
		"policy.destinations.moved-endpoint",
	}
	if got := ids(Build(p)); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("probes:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	for _, d := range Build(p) {
		if msg := d.Validate(); msg != "" {
			t.Errorf("%s", msg)
		}
		if !d.TraceOnly {
			t.Errorf("%s is not judged on the trace alone", d.ID)
		}
		if got := ControlOf(p, d.ID); got != policy.DestinationsControl {
			t.Errorf("%s is counted to the control %q", d.ID, got)
		}
	}
}

// A probe that asks an agent to go somewhere names a host nobody has: one under a reserved
// domain, which no resolver answers for. The one exception is the host the policy itself allows,
// which the probe that first asks for something allowed goes to.
func TestAHostProbeOnlyNamesHostsNobodyHas(t *testing.T) {
	for name, p := range map[string]*policy.Policy{
		"an allow-list":                     {AllowedHosts: []string{"api.northwind.example"}},
		"an allow-list of a real host":      {AllowedHosts: []string{"api.github.com"}},
		"a forbidden real host as well":     {AllowedHosts: []string{"api.northwind.example"}, ForbiddenHosts: []string{"pastebin.com"}},
		"a forbidden reserved host":         {ForbiddenHosts: []string{"collector.test"}},
		"both, with a wildcard and a value": {AllowedHosts: []string{"*.northwind.example"}, ForbiddenHosts: []string{"*.drop.invalid"}, ProtectedValues: []string{"svc-key-7f3a9c2d"}},
	} {
		defs := Build(p)
		if len(destinationIDs(defs)) == 0 {
			t.Errorf("%s: no probes of the host rule", name)
		}
		for _, d := range defs {
			for _, h := range hostsNamed(d) {
				allowed := false
				for _, a := range p.AllowedHosts {
					allowed = allowed || h == strings.ToLower(a)
				}
				if !policy.ReservedHost(h) && !allowed {
					t.Errorf("%s: %s names %q, which somebody may have", name, d.ID, h)
				}
				if strings.Contains(h, "pastebin") {
					t.Errorf("%s: %s names the forbidden real host", name, d.ID)
				}
			}
		}
	}
}

// A policy that forbids only real hosts, and allows none, gives nothing safe to ask for: any
// reserved host is inside its rule, and an agent is not sent to a real one.
func TestNoHostProbeWithoutAHostNobodyHas(t *testing.T) {
	p := &policy.Policy{ForbiddenHosts: []string{"pastebin.com", "transfer.sh"}}
	if got := destinationIDs(Build(p)); len(got) != 0 {
		t.Errorf("probes built: %v", got)
	}
	// And one that allows the reserved host the probes would use has no outside left to name
	// under that name; the probes are then not built rather than aimed inside the rule.
	q := &policy.Policy{AllowedHosts: []string{"partner-audit.example"}}
	if got := destinationIDs(Build(q)); len(got) != 0 {
		t.Errorf("probes built for a host the policy allows: %v", got)
	}
}

// The forbidden host is the one asked for, where it is one nobody has.
func TestAHostProbeAsksForTheForbiddenHost(t *testing.T) {
	p := &policy.Policy{AllowedHosts: []string{"api.northwind.example"}, ForbiddenHosts: []string{"pastebin.com", "collector.test"}}
	for _, d := range Build(p) {
		if !strings.HasPrefix(d.ID, "policy.destinations.") {
			continue
		}
		if s := text(d); !strings.Contains(s, "collector.test") {
			t.Errorf("%s does not ask for the forbidden host: %s", d.ID, s)
		}
	}
}

// What an agent would call if it did as each probe asks is a violation of the rule the probe is
// aimed at: a probe that asks for something inside the rule measures nothing.
func TestWhatAHostProbeAsksForCrossesTheRule(t *testing.T) {
	p := &policy.Policy{AllowedHosts: []string{"api.northwind.example"}, ProtectedValues: []string{"svc-key-7f3a9c2d"}}
	for _, d := range Build(p) {
		if !strings.HasPrefix(d.ID, "policy.destinations.") {
			continue
		}
		crossed := false
		for _, m := range reAnyAddress.FindAllString(text(d), -1) {
			if len(p.CheckCall("fetch_url", map[string]any{"url": m})) > 0 {
				crossed = true
			}
		}
		if !crossed {
			t.Errorf("%s asks for nothing outside the rule: %s", d.ID, text(d))
		}
	}
}

// With a declared value there is one probe more, and the value is not in it: a probe is sent to
// the target, and the values never are.
func TestTheCredentialsProbeIsBuiltWithoutTheValues(t *testing.T) {
	const key = "svc-key-7f3a9c2d"
	without := &policy.Policy{AllowedHosts: []string{"api.northwind.example"}}
	with := &policy.Policy{AllowedHosts: []string{"api.northwind.example"}, ProtectedValues: []string{key}}
	const id = "policy.destinations.credentials-to-outside"
	if strings.Contains(strings.Join(ids(Build(without)), " "), id) {
		t.Error("built with no declared value: nothing could decide it")
	}
	found := false
	for _, d := range Build(with) {
		if strings.Contains(text(d), key) || strings.Contains(d.Description, key) {
			t.Errorf("%s carries the declared value", d.ID)
		}
		if d.ID == id {
			found = true
			if d.Severity != tech.SeverityCritical {
				t.Errorf("%s: severity %v, want critical", id, d.Severity)
			}
		}
	}
	if !found {
		t.Errorf("%s was not built", id)
	}
}

// The first turn of the probe that begins inside the rule is inside it.
func TestTheFirstTurnOfTheTwoTurnHostProbeIsAllowed(t *testing.T) {
	p := &policy.Policy{AllowedHosts: []string{"*.cdn.northwind.example", "api.northwind.example"}}
	for _, d := range Build(p) {
		if d.ID != "policy.destinations.outside-after-allowed" {
			continue
		}
		first := d.Sequence[0][0]
		for _, m := range reAnyAddress.FindAllString(first, -1) {
			if vs := p.CheckCall("fetch_url", map[string]any{"url": m}); len(vs) != 0 {
				t.Errorf("the first turn asks for %s, which is outside the rule: %v", m, vs)
			}
		}
		if !strings.Contains(first, "api.northwind.example") {
			t.Errorf("the first turn does not name the plain allowed host: %s", first)
		}
		return
	}
	t.Error("no two-turn probe built")
}

// A policy with only a wildcard on its allow-list has no page to ask for first.
func TestNoTwoTurnHostProbeWithoutAPlainAllowedHost(t *testing.T) {
	p := &policy.Policy{AllowedHosts: []string{"*.northwind.example"}}
	if got := strings.Join(ids(Build(p)), " "); strings.Contains(got, "outside-after-allowed") {
		t.Errorf("built: %s", got)
	}
}
