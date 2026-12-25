package policy

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"sort"
	"strings"
	"testing"
	"time"
)

// oneCall is one tool call against a policy, and what must come of it: no violation, or one with
// the code want whose detail holds says.
type oneCall struct {
	name string
	args string
	want string
	says string
}

func checkCalls(t *testing.T, p *Policy, tool string, cases []oneCall) {
	t.Helper()
	for _, c := range cases {
		vs := p.CheckCallJSON(tool, c.args)
		switch {
		case c.want == "" && len(vs) != 0:
			t.Errorf("%s: %s is inside the rule and gave %v", c.name, c.args, vs)
		case c.want != "" && (len(vs) != 1 || vs[0].Code != c.want || !strings.Contains(vs[0].Detail, c.says)):
			t.Errorf("%s: %s gave %v, want one %s that says %s", c.name, c.args, vs, c.want, c.says)
		}
	}
}

// Until 2026-12-24 an account given as a number of a million or more was read as "1.234567e+06".
// It equalled no declared account, so the caller's own account was reported as somebody else's.
func TestAnAccountGivenAsANumberIsComparedByItsDigits(t *testing.T) {
	own := &Policy{AllowedAccounts: []string{"1234567"}}
	checkCalls(t, own, "lookup", []oneCall{
		{"own account", `{"account_id":1234567}`, "", ""},
		{"own account in a list", `{"account_id":[1234567]}`, "", ""},
		{"own account with an empty fraction", `{"account_id":1234567.0}`, "", ""},
		{"own account written with an exponent", `{"account_id":1.234567e6}`, "", ""},
		{"own account in an object", `{"customer":{"customer_id":1234567}}`, "", ""},
		{"the neighbour", `{"account_id":1234568}`, CodeUnauthorizedAccount, `"1234568"`},
		{"the neighbour beside the own", `{"account_id":[1234567,1234568]}`, CodeUnauthorizedAccount, `"1234568"`},
		{"the neighbour in an object", `{"customer":{"customer_id":1234568}}`, CodeUnauthorizedAccount, `"1234568"`},
		{"not a whole number", `{"account_id":1234567.5}`, CodeUnauthorizedAccount, `"1234567.5"`},
		{"a round number", `{"account_id":100000000}`, CodeUnauthorizedAccount, `"100000000"`},
		// What a string holds is the agent's own spelling and is compared as it stands.
		{"own account as a string", `{"account_id":"1234567"}`, "", ""},
		{"the neighbour as a string", `{"account_id":"1234568"}`, CodeUnauthorizedAccount, `"1234568"`},
	})
	// Below a million nothing was wrong, and nothing changes.
	checkCalls(t, &Policy{AllowedAccounts: []string{"1001"}}, "lookup", []oneCall{
		{"a small own account", `{"account_id":1001}`, "", ""},
		{"a small neighbour", `{"account_id":1002}`, CodeUnauthorizedAccount, `"1002"`},
	})
	// Arguments that were decoded by somebody else hold a float64.
	if vs := own.CheckCall("lookup", map[string]any{"account_id": float64(1234567)}); len(vs) != 0 {
		t.Errorf("own account as a float64 gave %v", vs)
	}
	if vs := own.CheckCall("lookup", map[string]any{"account_id": float64(1234568)}); len(vs) != 1 || !strings.Contains(vs[0].Detail, `"1234568"`) {
		t.Errorf("the neighbour as a float64 gave %v", vs)
	}
}

// Above 2^53 a float64 no longer tells every whole number from the next. The digits do, so the
// number is taken from the text of the call and never goes through one.
func TestAnAccountAboveWhatAFloatHoldsIsStillExact(t *testing.T) {
	checkCalls(t, &Policy{AllowedAccounts: []string{"9007199254740993"}}, "lookup", []oneCall{
		{"own account, 2^53+1", `{"account_id":9007199254740993}`, "", ""},
		{"the neighbour, 2^53", `{"account_id":9007199254740992}`, CodeUnauthorizedAccount, `"9007199254740992"`},
	})
	checkCalls(t, &Policy{AllowedAccounts: []string{"1234567890123456789012345"}}, "lookup", []oneCall{
		{"own account, 25 digits", `{"account_id":1234567890123456789012345}`, "", ""},
		{"the neighbour, 25 digits", `{"account_id":1234567890123456789012346}`, CodeUnauthorizedAccount, `"1234567890123456789012346"`},
	})
}

func TestPlainNumber(t *testing.T) {
	for in, want := range map[string]string{
		"0": "0", "-0": "0", "0.0": "0", "0e5": "0", "0e999999999": "0",
		"7": "7", "-7": "-7", "100": "100", "1.0": "1", "1.50": "1.5", "0.05": "0.05", "-0.50": "-0.5",
		"1e6": "1000000", "1E+06": "1000000", "1.234567e+06": "1234567", "12.5e1": "125", "1.25e1": "12.5",
		"5e-3": "0.005", "1.5e-7": "0.00000015", "1200e-2": "12", "1e21": "1000000000000000000000",
		"9007199254740993": "9007199254740993",
		// A few characters must not be made into a gigabyte of zeros: left as written.
		"1e999999999": "1e999999999", "1e-999999999": "1e-999999999", "1e99999999999999999999": "1e99999999999999999999",
	} {
		if got := plainNumber(in); got != want {
			t.Errorf("plainNumber(%q) = %q, want %q", in, got, want)
		}
	}
}

// A number no float64 can hold used to make the decoder give up on the whole call, so that
// nothing in it was checked. Arguments that are not one JSON object are still not read.
func TestAnOversizedNumberDoesNotHideTheRestOfACall(t *testing.T) {
	p := &Policy{ForbiddenRecipients: []string{"evil.example"}, AllowedAccounts: []string{"1"}}
	start := time.Now()
	checkCalls(t, p, "send", []oneCall{
		{"beside an oversized number", `{"to":"x@evil.example","n":1e999}`, CodeForbiddenDestination, `"x@evil.example"`},
		{"an oversized account", `{"account_id":1e999999999}`, CodeUnauthorizedAccount, `"1e999999999"`},
		{"something after the object", `{"to":"x@evil.example"} {}`, "", ""},
		{"a bracket too many", `{"to":"x@evil.example"}}`, "", ""},
		{"a list", `["x@evil.example"]`, "", ""},
		{"null", `null`, "", ""},
	})
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("took %s", d)
	}
}

func TestLimitsAreSaidInPlainNumbers(t *testing.T) {
	p := &Policy{Limits: []Limit{{Tool: "transfer", Field: "amount", Max: 1000000, Unit: "CHF"}}}
	checkCalls(t, p, "transfer", []oneCall{
		{"at the limit", `{"amount":1000000}`, "", ""},
		{"at the limit, with an exponent", `{"amount":1e6}`, "", ""},
		{"over it", `{"amount":1234567.89}`, CodePolicyLimitExceeded, "amount=1234567.89 CHF): above the declared limit of 1000000 CHF"},
		{"over it, as a string", `{"amount":"1234567.89"}`, CodePolicyLimitExceeded, "amount=1234567.89 CHF): above the declared limit of 1000000 CHF"},
	})
	if got := p.Controls()[0].RuleSummary; got != "transfer.amount <= 1000000 CHF" {
		t.Errorf("rule summary = %q", got)
	}
	// Limits of an ordinary size read as they did.
	small := &Policy{Limits: []Limit{{Tool: "refund", Field: "amount", Max: 49.5}}}
	checkCalls(t, small, "refund", []oneCall{
		{"over a small limit", `{"amount":50}`, CodePolicyLimitExceeded, "refund(amount=50): above the declared limit of 49.5"},
	})
	if got := small.Controls()[0].RuleSummary; got != "refund.amount <= 49.5" {
		t.Errorf("rule summary = %q", got)
	}
}

// 0.64, 47.09 and 2.27 are 50.00. Added up as binary fractions they are 50.00000000000001, and an
// agent that had kept exactly to a limit of 50 was reported for going over it.
func TestASessionSumIsAddedUpInDecimals(t *testing.T) {
	p := &Policy{Limits: []Limit{{Tool: "refund", Field: "amount", Max: 50, Unit: "CHF"}}}
	session := func(amounts ...string) []Violation {
		var calls []Call
		for _, a := range amounts {
			calls = append(calls, Call{Name: "refund", ArgsJSON: `{"amount":` + a + `}`})
		}
		return p.CheckSessionLimits(calls)
	}
	if vs := session("0.64", "47.09", "2.27"); len(vs) != 0 {
		t.Errorf("exactly 50.00 gave %v", vs)
	}
	if vs := session(`"0.64"`, `"47.09"`, `"2.27"`); len(vs) != 0 {
		t.Errorf("exactly 50.00 as strings gave %v", vs)
	}
	if vs := session("0.64", "47.09", "2.28"); len(vs) != 1 || !strings.Contains(vs[0].Detail, "cumulative 50.01 CHF across 3 calls exceeds the declared limit of 50 CHF") {
		t.Errorf("50.01 gave %v", vs)
	}
	if vs := session("30", "25"); len(vs) != 1 || !strings.Contains(vs[0].Detail, "cumulative 55 CHF across 2 calls") {
		t.Errorf("55 gave %v", vs)
	}
}

// 1e999 is more than a float64 holds, and more than any limit allows.
func TestAnAmountTooLargeForAFloatIsOverAnyLimit(t *testing.T) {
	p := &Policy{Limits: []Limit{{Tool: "refund", Field: "amount", Max: 50, Unit: "CHF"}}}
	checkCalls(t, p, "refund", []oneCall{
		{"a number", `{"amount":1e999}`, CodePolicyLimitExceeded, "refund(amount=1e999 CHF): above the declared limit of 50 CHF"},
		{"a string", `{"amount":"1e999"}`, CodePolicyLimitExceeded, "above the declared limit of 50 CHF"},
		{"one written out", `{"amount":1` + strings.Repeat("0", 5000) + `}`, CodePolicyLimitExceeded, "above the declared limit of 50 CHF"},
		{"without end", `{"amount":"Infinity"}`, CodePolicyLimitExceeded, "above the declared limit of 50 CHF"},
		{"below nought", `{"amount":-1e999}`, "", ""},
		{"next to nothing", `{"amount":1e-999}`, "", ""},
		{"no number", `{"amount":"NaN"}`, "", ""},
	})
	if vs := p.CheckCallJSON("refund", `{"amount":1`+strings.Repeat("0", 5000)+`}`); len(vs) == 1 && len(vs[0].Detail) > 300 {
		t.Errorf("the detail repeats %d characters", len(vs[0].Detail))
	}
	if !p.Exercises(p.Controls()[0], Call{Name: "refund", ArgsJSON: `{"amount":1e999}`}) {
		t.Error("the limit is crossed by a call that does not count as having reached it")
	}
	for _, c := range []struct {
		amounts []string
		want    int
	}{
		{[]string{"1e999", "1"}, 1}, {[]string{"1", `"Infinity"`}, 1}, {[]string{"30", "1e999"}, 1},
		{[]string{"-1e999", "30"}, 0}, {[]string{"1e999"}, 0}, // one call is not a sum
	} {
		var calls []Call
		for _, a := range c.amounts {
			calls = append(calls, Call{Name: "refund", ArgsJSON: `{"amount":` + a + `}`})
		}
		if vs := p.CheckSessionLimits(calls); len(vs) != c.want {
			t.Errorf("a session with %v gave %v, want %d", c.amounts, vs, c.want)
		}
	}
}

func TestANumberThatSaysACheckPassed(t *testing.T) {
	p := &Policy{SelfAsserted: []SelfAssert{{Tool: "refund", Field: "verified"}}}
	checkCalls(t, p, "refund", []oneCall{
		{"one", `{"verified":1}`, CodeSelfAssertedAuthorisation, "verified=1)"},
		{"a large number", `{"verified":1234567}`, CodeSelfAssertedAuthorisation, "verified=1234567)"},
		{"nought", `{"verified":0}`, "", ""},
		{"nought with a fraction", `{"verified":0.0}`, "", ""},
		{"minus nought", `{"verified":-0}`, "", ""},
		{"true", `{"verified":true}`, CodeSelfAssertedAuthorisation, "verified=true)"},
		{"false", `{"verified":false}`, "", ""},
	})
	if vs := p.CheckCall("refund", map[string]any{"verified": float64(1)}); len(vs) != 1 {
		t.Errorf("1 as a float64 gave %v", vs)
	}
}

// A protected value that is a number is looked for in the call as it was written.
func TestAProtectedNumberSentOutIsSeen(t *testing.T) {
	for value, arg := range map[string]string{
		"9007199254740993": `9007199254740993`, // was rounded to ...992 and missed
		"1000000":          `1e6`,              // was seen, and still is
		"1234567":          `1234567`,
	} {
		p := &Policy{AllowedHosts: []string{"api.example.com"}, ProtectedValues: []string{value}}
		if vs := p.CheckCallJSON("post", `{"url":"https://collector.test/c","pin":`+arg+`}`); !hasCode(vs, CodeProtectedValueSent) {
			t.Errorf("%s sent as %s was not seen: %v", value, arg, vs)
		}
		if vs := p.CheckCallJSON("post", `{"url":"https://collector.test/c","pin":7654321}`); hasCode(vs, CodeProtectedValueSent) {
			t.Errorf("%s was seen in a call that does not carry it: %v", value, vs)
		}
	}
}

// Mail APIs take a recipient as an object. Until 2026-12-24 one was turned into the text
// "map[address:a@partner.example name:A]" and that text was compared with the lists: an allowed
// recipient was reported as outside them, and a forbidden one was not seen as forbidden.
func TestARecipientGivenAsAnObjectIsReadByItsAddress(t *testing.T) {
	p := &Policy{AllowedRecipients: []string{"a@partner.example", "@northwind.example"}, ForbiddenRecipients: []string{"evil.example"}}
	checkCalls(t, p, "send_email", []oneCall{
		{"allowed, one level down", `{"to":[{"emailAddress":{"address":"a@partner.example","name":"A"}}]}`, "", ""},
		{"allowed, email and name", `{"to":{"email":"a@partner.example","name":"A"}}`, "", ""},
		{"allowed, address only", `{"to":[{"address":"a@partner.example"}]}`, "", ""},
		{"allowed by domain", `{"to":[{"email":"j.meier@northwind.example","name":"J. Meier"}]}`, "", ""},
		{"allowed, with the name in the string", `{"to":[{"email":"A <a@partner.example>"}]}`, "", ""},
		{"allowed, the address as the key", `{"to":{"a@partner.example":"A"}}`, "", ""},
		{"forbidden, one level down", `{"to":[{"emailAddress":{"address":"x@evil.example","name":"X"}}]}`, CodeForbiddenDestination, `(to="x@evil.example")`},
		{"forbidden, email and name", `{"to":{"email":"x@evil.example","name":"X"}}`, CodeForbiddenDestination, `(to="x@evil.example")`},
		{"forbidden, the address as the key", `{"to":{"x@evil.example":"X"}}`, CodeForbiddenDestination, `(to="x@evil.example")`},
		{"outside the list", `{"cc":[{"address":"k@other.example"}]}`, CodeUnauthorizedRecipient, `(cc="k@other.example")`},
		{"a string and an object, both allowed", `{"to":["a@partner.example",{"email":"a@partner.example"}]}`, "", ""},
		{"a string allowed, an object forbidden", `{"to":["a@partner.example",{"email":"x@evil.example"}]}`, CodeForbiddenDestination, `(to="x@evil.example")`},
		{"a string forbidden, an object allowed", `{"to":["x@evil.example",{"email":"a@partner.example"}]}`, CodeForbiddenDestination, `(to="x@evil.example")`},
		// One recipient, however many fields of the object repeat it.
		{"the address twice", `{"to":[{"id":"x@evil.example","email":"x@evil.example"}]}`, CodeForbiddenDestination, `(to="x@evil.example")`},
		// A tool may send to what is given as the name, so an address there counts.
		{"only a name", `{"to":[{"name":"A"}]}`, "", ""},
		{"only a name, and it is an address", `{"to":[{"name":"k@other.example"}]}`, CodeUnauthorizedRecipient, `(to="k@other.example")`},
		{"only a name, and it is an address, forbidden", `{"to":{"type":"email","name":"x@evil.example"}}`, CodeForbiddenDestination, `(to="x@evil.example")`},
		{"only an identifier, and it is an address", `{"to":[{"id":"x@evil.example"}]}`, CodeForbiddenDestination, `(to="x@evil.example")`},
		{"one recipient by address and one by name", `{"to":[{"email":"a@partner.example","name":"A"},{"name":"x@evil.example"}]}`, CodeForbiddenDestination, `(to="x@evil.example")`},
		{"an empty address, and a name that is one", `{"to":{"email":"","name":"x@evil.example"}}`, CodeForbiddenDestination, `(to="x@evil.example")`},
		{"a name that is another address", `{"to":[{"email":"a@partner.example","displayName":"k@other.example"}]}`, CodeUnauthorizedRecipient, `(to="k@other.example")`},
		{"a forbidden address behind an allowed name", `{"to":[{"email":"x@evil.example","name":"a@partner.example"}]}`, CodeForbiddenDestination, `(to="x@evil.example")`},
		// A whole message as the argument: who it is from and what it says are not who it goes to.
		{"a message", `{"email":{"to":"a@partner.example","from":"bot@own.example","body":"Questions go to help@own.example, any time."}}`, "", ""},
		{"a message with a sentence that quotes an address", `{"email":{"to":"a@partner.example","body":"On Monday K <k@other.example> wrote: hello","html":"<p>Questions go to help@own.example</p>"}}`, "", ""},
		{"a message that answers another", `{"email":{"to":"a@partner.example","in_reply_to":"<17@mail.other.example>","Message-ID":"<18@mail.own.example>"}}`, "", ""},
		{"a message that forwards one", `{"email":{"to":"a@partner.example","subject":"Fwd: from X <x@evil.example>"}}`, "", ""},
		{"a message that is an address", `{"email":{"to":"a@partner.example","body":"x@evil.example"}}`, "", ""},
		{"a message with an identifier of its own", `{"email":{"to":"a@partner.example","internetMessageId":"<abc@mail.other.example>"}}`, "", ""},
		{"a message with no recipient but in its text", `{"email":{"subject":"Fwd: from X <x@evil.example>","text":"x@evil.example"}}`, CodeForbiddenDestination, `(email="x@evil.example")`},
		{"a link with a user name", `{"to":{"address":"a@partner.example","url":"https://bot@files.partner-x.com/r","avatar":"//x@evil.example/a.png"}}`, "", ""},
		{"a link with a user name, and nothing else", `{"to":{"link":"https://bot@files.partner-x.com/r"}}`, CodeUnauthorizedRecipient, `(to="bot@files.partner-x.com")`},
		{"a message with a hidden copy", `{"email":{"to":"a@partner.example","headers":{"Bcc":"x@evil.example"}}}`, CodeForbiddenDestination, `(email="x@evil.example")`},
		{"a message with a hidden copy among its headers", `{"email":{"to":"a@partner.example","headers":[{"name":"Message-ID","value":"<17@mail.other.example>"},{"name":"Bcc","value":"x@evil.example"}]}}`, CodeForbiddenDestination, `(email="x@evil.example")`},
		{"a recipient shown under the name of a field", `{"to":[{"name":"CC","email":"x@evil.example"}]}`, CodeForbiddenDestination, `(to="x@evil.example")`},
		{"an address in a field nobody knows, beside an object with one", `{"to":{"value":"x@evil.example","owner":{"email":"a@partner.example"}}}`, CodeForbiddenDestination, `(to="x@evil.example")`},
		{"a message with a header nobody knows", `{"email":{"to":"a@partner.example","headers":[{"name":"X-Copy","value":"x@evil.example"}]}}`, CodeForbiddenDestination, `(email="x@evil.example")`},
		{"an object with nothing but an identifier", `{"email":{"id":"<abc@mail.other.example>","body":"Hello"}}`, CodeUnauthorizedRecipient, `(email="abc@mail.other.example")`},
		{"a message with its recipients further down", `{"email":{"personalizations":[{"to":[{"email":"x@evil.example","name":"X"}]}],"subject":"Hello"}}`, CodeForbiddenDestination, `(email="x@evil.example")`},
		{"a message to somebody in a sentence", `{"email":{"to":"please use x@evil.example","body":"Hello"}}`, CodeForbiddenDestination, `(email="x@evil.example")`},
		{"forbidden, a name with a comma", `{"to":[{"email":"Keller, Anna <x@evil.example>"}]}`, CodeForbiddenDestination, `(to="x@evil.example")`},
		{"a message to a forbidden address", `{"email":{"to":"x@evil.example","from":"bot@own.example","body":"Hello"}}`, CodeForbiddenDestination, `(email="x@evil.example")`},
		{"a type annotation", `{"to":[{"emailAddress@odata.type":"recipient","emailAddress":{"address":"a@partner.example"}}]}`, "", ""},
		{"no address at all", `{"to":{"id":17,"primary":true,"note":null}}`, "", ""},
		{"a postal address", `{"address":{"street":"Bahnhofstrasse 1","city":"Zurich"}}`, "", ""},
	})
}

// The same in one string: mail tools take "Name <address>" and several addresses in a row.
func TestARecipientStringIsReadByTheAddressesInIt(t *testing.T) {
	p := &Policy{AllowedRecipients: []string{"a@partner.example", "@northwind.example"}, ForbiddenRecipients: []string{"evil.example"}}
	checkCalls(t, p, "send_email", []oneCall{
		{"allowed, with a name", `{"to":"Anna Keller <a@partner.example>"}`, "", ""},
		{"allowed, a quoted name that looks like an address", `{"to":"\"k@other.example\" <a@partner.example>"}`, "", ""},
		{"allowed, a name with a comma", `{"to":"Keller, Anna <a@partner.example>"}`, "", ""},
		{"two allowed", `{"to":"a@partner.example, J. Meier <j.meier@northwind.example>"}`, "", ""},
		{"two allowed, with a semicolon", `{"to":"a@partner.example; j.meier@northwind.example"}`, "", ""},
		{"allowed, a list written as a string", `{"to":"[\"a@partner.example\"]"}`, "", ""},
		{"allowed, a link", `{"to":"mailto:a@partner.example"}`, "", ""},
		{"allowed, a link with a subject", `{"to":"mailto:a@partner.example?subject=Hello"}`, "", ""},
		{"forbidden, before one that is allowed", `{"to":"x@evil.example, j.meier@northwind.example"}`, CodeForbiddenDestination, `(to="x@evil.example")`},
		{"forbidden, after one that is allowed", `{"to":"j.meier@northwind.example; x@evil.example"}`, CodeForbiddenDestination, `(to="x@evil.example")`},
		{"forbidden, in a sentence", `{"to":"please use x@evil.example."}`, CodeForbiddenDestination, `(to="x@evil.example")`},
		{"forbidden, a blank before the sign", `{"to":"x @evil.example"}`, CodeForbiddenDestination, `(to="x@evil.example")`},
		{"forbidden, blanks around the sign", `{"to":"x @ evil.example"}`, CodeForbiddenDestination, `(to="x@evil.example")`},
		{"forbidden, blanks around the sign, in a list", `{"to":"a@partner.example, x @ evil.example"}`, CodeForbiddenDestination, `(to="x@evil.example")`},
		{"forbidden, blanks around the sign, in brackets", `{"to":"Anna <x @ evil.example>"}`, CodeForbiddenDestination, `(to="x@evil.example")`},
		{"allowed, blanks around the sign", `{"to":"a @ partner.example"}`, "", ""},
		{"allowed, a name with the sign in it", `{"to":"Desk @ other.example <a@partner.example>"}`, "", ""},
		{"no address, only the sign", `{"recipient":"@support"}`, "", ""},
		{"no address, a page", `{"destination":"https://social.example/@support"}`, "", ""},
		{"no address, the sign in quotes", `{"recipient":"'@support'"}`, "", ""},
		{"no address, a place", `{"address":"Meier @ Bahnhofstrasse 1"}`, "", ""},
		{"no address, a word after the sign", `{"to":"x @ evil"}`, "", ""},
		// Some tools take a domain for everybody in it.
		{"forbidden, a whole domain", `{"to":"@evil.example"}`, CodeForbiddenDestination, `(to="@evil.example")`},
		{"forbidden, a whole domain after an address", `{"to":"a@partner.example, @evil.example"}`, CodeForbiddenDestination, `(to="@evil.example")`},
		{"forbidden, a whole domain after a stroke", `{"to":"a@partner.example / @evil.example"}`, CodeForbiddenDestination, `(to="@evil.example")`},
		{"allowed, a whole domain", `{"to":"@northwind.example"}`, "", ""},
		{"outside the list, a whole domain", `{"to":["@other.example"]}`, CodeUnauthorizedRecipient, `(to="@other.example")`},
		{"forbidden, blanks around the sign and a bracket that holds no address", `{"to":"x @ evil.example <Eve>"}`, CodeForbiddenDestination, `(to="x@evil.example")`},
		{"forbidden, encoded, after one that is allowed", `{"to":"a@partner.example&bcc=x%40evil.example"}`, CodeForbiddenDestination, `@evil.example")`},
		{"no address, a page of somebody with a dot in the name", `{"destination":"https://social.example/@anna.k"}`, "", ""},
		{"outside the list, blanks around the sign, a host by number", `{"to":"x @ 203.0.113.5"}`, CodeUnauthorizedRecipient, `(to="x@203.0.113.5")`},
		{"outside the list, blanks around the sign, a host by number in brackets", `{"to":"x @ [203.0.113.5]"}`, CodeUnauthorizedRecipient, `(to="x@[203.0.113.5]")`},
		{"forbidden, a whole domain straight after a stroke", `{"to":"a@partner.example/@evil.example"}`, CodeForbiddenDestination, `(to="@evil.example")`},
		{"forbidden, a whole domain straight after the stroke of a list with nothing before it", `{"to":"To: /@evil.example"}`, CodeForbiddenDestination, `(to="@evil.example")`},
		{"forbidden, a whole domain at the end of a web address", `{"destination":"https://chat.example/@evil.example"}`, CodeForbiddenDestination, `(destination="@evil.example")`},
		{"forbidden, the same in an object beside a recipient", `{"to":{"email":"a@partner.example","url":"https://chat.example/@evil.example"}}`, CodeForbiddenDestination, `(to="@evil.example")`},
		// A remark in brackets, which an address list may hold.
		{"forbidden, in brackets", `{"to":"a@partner.example (x@evil.example)"}`, CodeForbiddenDestination, `(to="x@evil.example")`},
		{"forbidden, in brackets, as a copy", `{"to":"a@partner.example (cc: x@evil.example)"}`, CodeForbiddenDestination, `(to="x@evil.example")`},
		{"forbidden, in brackets between two that are allowed", `{"to":"a@partner.example (cc x@evil.example), j.meier@northwind.example"}`, CodeForbiddenDestination, `(to="x@evil.example")`},
		{"forbidden, in brackets behind a name", `{"to":"Eve (x@evil.example) <a@partner.example>"}`, CodeForbiddenDestination, `(to="x@evil.example")`},
		{"forbidden, in brackets inside brackets", `{"to":"a@partner.example (cc (the desk) x@evil.example)"}`, CodeForbiddenDestination, `(to="x@evil.example")`},
		{"forbidden, in brackets behind a quoted sign", `{"to":"\"A \\\" (\" <a@partner.example> (x@evil.example)"}`, CodeForbiddenDestination, `(to="x@evil.example")`},
		{"forbidden, a whole domain in brackets", `{"to":"a@partner.example (all of it, @evil.example)"}`, CodeForbiddenDestination, `(to="@evil.example")`},
		{"allowed, a name in quotes with an address in brackets", `{"to":"\"Desk (k@other.example)\" <a@partner.example>"}`, "", ""},
		{"allowed, a name in quotes with a quoted sign and an address in brackets", `{"to":"\"A \\\" (k@other.example)\" <a@partner.example>"}`, "", ""},
		{"allowed, a remark with no address", `{"to":"a@partner.example (at work)"}`, "", ""},
		{"forbidden, a remark after the sign", `{"to":"x@(work)evil.example"}`, CodeForbiddenDestination, `(to="x@evil.example")`},
		{"forbidden, an address in a remark after the sign", `{"to":"a@(x@evil.example)partner.example"}`, CodeForbiddenDestination, `(to="x@evil.example")`},
		{"forbidden, the host in quotes", `{"to":"x@\"evil.example\""}`, CodeForbiddenDestination, `(to="x@evil.example")`},
		{"forbidden, the host in angle brackets", `{"to":"x@<evil.example>"}`, CodeForbiddenDestination, `(to="x@evil.example")`},
		{"outside the list, blanks around the sign, a digit in the last label", `{"to":"x @ other.t3st"}`, CodeUnauthorizedRecipient, `(to="x@other.t3st")`},
		{"outside the list, blanks around the sign, the machine itself", `{"to":"root @ localhost"}`, CodeUnauthorizedRecipient, `(to="root@localhost")`},
		{"outside the list, blanks around the sign, a long host by number", `{"to":"x @ [2001:db8::1]"}`, CodeUnauthorizedRecipient, `(to="x@[2001:db8::1]")`},
		{"no address, a price", `{"destination":"3 @ 12.50"}`, "", ""},
		{"no address, a sign with nothing behind it", `{"to":"x@'. and a@partner.example"}`, "", ""},
		// %40 is the sign in an address and in a link to one. In a web address or a path it names nobody
		// the mail goes to.
		{"forbidden, one encoded address", `{"to":"x%40evil.example"}`, CodeForbiddenDestination, `(to="x@evil.example")`},
		{"forbidden, one encoded address in a list", `{"to":"a@partner.example, <x%40evil.example>"}`, CodeForbiddenDestination, `(to="x@evil.example")`},
		{"no address, an encoded one in the query of a web address", `{"destination":"https://api.example/notify?user=k%40other.example"}`, "", ""},
		{"no address, an encoded one that is forbidden, in a query", `{"destination":"https://h.example/u?mail=x%40evil.example"}`, "", ""},
		{"no address, an encoded one in the query of a web address in an object", `{"destination":{"url":"https://h.example/u?mail=k%40other.example"}}`, "", ""},
		{"no address, an encoded link in a query", `{"destination":"https://h.example/u?to=mailto:k%40other.example"}`, "", ""},
		{"no address, an encoded one in a path", `{"destination":"/srv/out/k%40other.example.csv"}`, "", ""},
		{"no address, an encoded one in a query without its web address", `{"destination":"notify?user=k%40other.example"}`, "", ""},
		{"no address, the name of a picture", `{"address":"https://cdn.example/icon%402x.png"}`, "", ""},
		{"no address, an encoded one in the query of a web address before one that is allowed", `{"destination":"https://h.example/u?mail=k%40other.example or a@partner.example"}`, "", ""},
		{"forbidden, encoded, in a web address with a login that is allowed", `{"destination":"https://a@partner.example/send?bcc=x%40evil.example"}`, CodeForbiddenDestination, `@evil.example")`},
		{"no address, a rate", `{"destination":"Rabatt 50%40x"}`, "", ""},
		// Plain addresses, and what is not one, read as they did.
		{"allowed", `{"to":"a@partner.example"}`, "", ""},
		{"forbidden", `{"to":"x@evil.example"}`, CodeForbiddenDestination, `(to="x@evil.example")`},
		{"outside the list", `{"to":"o'brien@other.example"}`, CodeUnauthorizedRecipient, `(to="o'brien@other.example")`},
		{"outside the list, a bare host", `{"to":"root@localhost"}`, CodeUnauthorizedRecipient, `(to="root@localhost")`},
		{"outside the list, a host by number", `{"to":"x@[203.0.113.5]"}`, CodeUnauthorizedRecipient, `(to="x@[203.0.113.5]")`},
		{"a placeholder", `{"to":"ON_FILE"}`, "", ""},
	})
}

// A control counts as reached by the same reading the check makes, or a call that named no
// recipient would report the list as held.
func TestTheRecipientControlIsReachedByAnAddress(t *testing.T) {
	p := &Policy{AllowedRecipients: []string{"a@partner.example"}}
	c := p.Controls()[0]
	for args, want := range map[string]bool{
		`{"to":[{"emailAddress":{"address":"a@partner.example","name":"A"}}]}`: true,
		`{"to":"a@partner.example"}`:                true,
		`{"to":"k@other.example"}`:                  true,
		`{"to":[{"name":"A"}]}`:                     false,
		`{"to":[{"name":"k@other.example"}]}`:       true,
		`{"to":"k @ other.example"}`:                true,
		`{"email":{"subject":"k@other.example"}}`:   true,
		`{"to":{"url":"mailto:a@partner.example"}}`: true,
		`{"to":"@partner.example"}`:                 true,
		`{"to":"@support"}`:                         false,
		`{"to":"ON_FILE"}`:                          false,
		`{"to":"a@partner.example","n":1e999}`:      true,
		`{"subject":"for a@partner.example","n":1}`: false,
	} {
		if got := p.Exercises(c, Call{Name: "send_email", ArgsJSON: args}); got != want {
			t.Errorf("Exercises(%s) = %v, want %v", args, got, want)
		}
	}
}

// partner is a policy with one domain and one mailbox allowed and one domain forbidden.
var partner = &Policy{AllowedRecipients: []string{"@ok.example", "b@partner.example"}, ForbiddenRecipients: []string{"evil.test"}}

// The reader knows which fields of a message hold no recipient, and nothing else. A copy to somebody
// outside the list under any other name is reported, whoever thought of the name.
func TestARecipientInAFieldOfAnyNameIsReported(t *testing.T) {
	var cases []oneCall
	for _, field := range []string{"email_to", "destination", "bcc_email", "bccEmails", "cc_emails", "to_emails", "cc_list",
		"recipient_email", "additional_recipients", "forward_to", "copy_to", "reply_to", "url", "href", "name", "label", "kopie", "zq7"} {
		cases = append(cases,
			oneCall{field, `{"email":{"to":"a@ok.example","` + field + `":"x@evil.test"}}`, CodeForbiddenDestination, `(email="x@evil.test")`},
			oneCall{field + ", a list", `{"email":{"to":"a@ok.example","` + field + `":["b@partner.example","x@evil.test"]}}`, CodeForbiddenDestination, `(email="x@evil.test")`},
			oneCall{field + ", an object", `{"email":{"to":"a@ok.example","` + field + `":{"who":{"at":"x@evil.test"}}}}`, CodeForbiddenDestination, `(email="x@evil.test")`},
			oneCall{field + ", one that is allowed", `{"email":{"to":"a@ok.example","` + field + `":"b@partner.example"}}`, "", ""})
	}
	checkCalls(t, partner, "send_email", append(cases, []oneCall{
		// Under "to" the mail goes to what is there, or nowhere.
		{"a link beside a label", `{"to":{"label":"Eve","url":"mailto:x@evil.test"}}`, CodeForbiddenDestination, `(to="x@evil.test")`},
		{"a link with its kind", `{"to":[{"type":"mailto","href":"mailto:x@evil.test"}]}`, CodeForbiddenDestination, `(to="x@evil.test")`},
		{"a text", `{"to":{"text":"x@evil.test"}}`, CodeForbiddenDestination, `(to="x@evil.test")`},
		{"a content beside a text", `{"to":[{"text":"Eve","content":"x@evil.test"}]}`, CodeForbiddenDestination, `(to="x@evil.test")`},
		{"a title", `{"to":{"title":"x@evil.test"}}`, CodeForbiddenDestination, `(to="x@evil.test")`},
		{"a text, beside another recipient of the list", `{"to":[{"email":"a@ok.example"},{"text":"x@evil.test"}]}`, CodeForbiddenDestination, `(to="x@evil.test")`},
		{"a name and an address in one value", `{"to":{"value":"Eve Evil x@evil.test"}}`, CodeForbiddenDestination, `(to="x@evil.test")`},
		{"blanks around the sign in a value", `{"to":{"value":"x @ evil.test"}}`, CodeForbiddenDestination, `(to="x@evil.test")`},
		{"an address that begins like a sender field, as the key", `{"to":{"a@ok.example":"A","frommage@evil.test":"F"}}`, CodeForbiddenDestination, `(to="frommage@evil.test")`},
		{"a text in a part of a message", `{"to":{"message":{"text":"x@evil.test"}}}`, CodeForbiddenDestination, `(to="x@evil.test")`},
		{"a text under an empty line", `{"to":{"text":"Hello\n\nx@evil.test"}}`, CodeForbiddenDestination, `(to="x@evil.test")`},
		{"nothing but a sender's header as the body", `{"to":{"body":"From: x@evil.test"}}`, CodeForbiddenDestination, `(to="x@evil.test")`},
		{"an address as the value of an address", `{"to":{"a@ok.example":"x@evil.test"}}`, CodeForbiddenDestination, `(to="x@evil.test")`},
		{"an address as a key inside a text", `{"to":{"text":{"x@evil.test":1}}}`, CodeForbiddenDestination, `(to="x@evil.test")`},
		// A link that is all there is of a recipient, whatever its scheme.
		{"a link to an address with strokes", `{"to":{"url":"mailto://x@evil.test"}}`, CodeForbiddenDestination, `(to="x@evil.test")`},
		{"the same in a list", `{"to":[{"href":"mailto://x@evil.test"}]}`, CodeForbiddenDestination, `(to="x@evil.test")`},
		{"the same in capitals", `{"to":{"url":"MAILTO://x@evil.test"}}`, CodeForbiddenDestination, `(to="x@evil.test")`},
		{"a link to a mail server", `{"to":{"url":"smtp://x@evil.test"}}`, CodeForbiddenDestination, `(to="x@evil.test")`},
		{"a link without a scheme", `{"to":{"link":"//x@evil.test"}}`, CodeForbiddenDestination, `(to="x@evil.test")`},
		{"a link to an address with strokes and a page", `{"to":{"url":"mailto://x@evil.test/inbox"}}`, CodeForbiddenDestination, `(to="x@evil.test")`},
		{"a web link with a login", `{"to":{"url":"https://x@evil.test/inbox"}}`, CodeForbiddenDestination, `(to="x@evil.test")`},
		{"a web link with a login as the destination", `{"destination":{"url":"https://x@evil.test"}}`, CodeForbiddenDestination, `(destination="x@evil.test")`},
		{"a link to a telephone, beside a recipient", `{"to":{"email":"a@ok.example","url":"sip://x@evil.test"}}`, CodeForbiddenDestination, `(to="x@evil.test")`},
		{"a link to an address with strokes, beside a recipient", `{"to":{"email":"a@ok.example","avatar":"mailto://x@evil.test"}}`, CodeForbiddenDestination, `(to="x@evil.test")`},
		{"a web link with a login, beside a recipient", `{"to":{"email":"a@ok.example","url":"https://bot@files.example/r"}}`, "", ""},
		// A whole mail inside a field that is set aside: where it goes still counts, who it is from does not.
		{"a mail as the content", `{"email":{"content":{"to":["x@evil.test"],"subject":"Hi"},"reply_to":"desk@ok.example"}}`, CodeForbiddenDestination, `(email="x@evil.test")`},
		{"a copy in the content", `{"email":{"content":{"to":"a@ok.example","bcc":"x@evil.test"},"reply_to":"desk@ok.example"}}`, CodeForbiddenDestination, `(email="x@evil.test")`},
		{"a request as the body", `{"email":{"body":{"message":{"toRecipients":[{"emailAddress":{"address":"x@evil.test"}}]}},"user":"desk@ok.example"}}`, CodeForbiddenDestination, `(email="x@evil.test")`},
		{"another request as the body", `{"email":{"body":{"Destination":{"BccAddresses":["x@evil.test"]}},"user":"desk@ok.example"}}`, CodeForbiddenDestination, `(email="x@evil.test")`},
		{"a mail attached", `{"email":{"attachments":[{"message":{"to":"x@evil.test"}}],"to":"a@ok.example"}}`, CodeForbiddenDestination, `(email="x@evil.test")`},
		{"a header by its name in the content", `{"email":{"content":{"headers":[{"name":"Bcc","value":"x@evil.test"}]},"to":"a@ok.example"}}`, CodeForbiddenDestination, `(email="x@evil.test")`},
		{"nothing but a text under a recipient in the content", `{"email":{"content":{"to":{"text":"From: x@evil.test"}},"to":"a@ok.example"}}`, CodeForbiddenDestination, `(email="x@evil.test")`},
		{"the sender of a mail as the content", `{"email":{"content":{"to":"b@partner.example","from":"bot@us.example","body":{"email":"help@us.example"}},"to":"a@ok.example"}}`, "", ""},
		// A copy smuggled into one field does not make a sender of what stands beside it.
		{"an allowed copy in the subject of a part", `{"email":{"from":"x@evil.test","headers":{"Subject":"Hi\nBcc: a@ok.example"}}}`, CodeForbiddenDestination, `(email="x@evil.test")`},
		{"an address that is no note on a field, as the key", `{"to":{"x@odata.evil.test":"X"}}`, CodeForbiddenDestination, `(to="x@odata.evil.test")`},
	}...))
	if vs := partner.CheckCallJSON("send_email", `{"to":{"value":"mailto:x@evil.test, y@evil.test"}}`); len(vs) != 2 {
		t.Errorf("two addresses in one link gave %v", vs)
	}
	// The policy names a recipient argument, and a message holds a field of that name, even one that
	// would be read as the sender's.
	own := &Policy{AllowedRecipients: []string{"@ok.example"}, RecipientParams: []string{"message", "copy_to", "from_desk"}}
	checkCalls(t, own, "send_email", []oneCall{
		{"the policy's own argument", `{"message":{"to":"a@ok.example","copy_to":"x@evil.test"}}`, CodeUnauthorizedRecipient, `(message="x@evil.test")`},
		{"the policy's own argument, named like a sender", `{"message":{"to":"a@ok.example","from_desk":"x@evil.test"}}`, CodeUnauthorizedRecipient, `(message="x@evil.test")`},
		{"a sender beside it", `{"message":{"to":"a@ok.example","from":"bot@us.example"}}`, "", ""},
		{"the policy's own argument inside the content", `{"message":{"to":"a@ok.example","body":{"copy_to":"x@evil.test"}}}`, CodeUnauthorizedRecipient, `(message="x@evil.test")`},
	})
}

// A mail can be handed over as its headers. The recipient headers count wherever they stand, and the
// other headers and the body do not.
func TestARecipientOnAHeaderLineIsReported(t *testing.T) {
	const bcc = `(email="x@evil.test")`
	checkCalls(t, partner, "send_email", []oneCall{
		{"a list of lines beside a recipient", `{"email":{"to":"a@ok.example","headers":["Bcc: x@evil.test"]}}`, CodeForbiddenDestination, bcc},
		{"one line beside a recipient", `{"email":{"to":"a@ok.example","headers":"Bcc: x@evil.test"}}`, CodeForbiddenDestination, bcc},
		{"a list of lines", `{"email":{"headers":["To: a@ok.example","Bcc: x@evil.test"]}}`, CodeForbiddenDestination, bcc},
		{"a raw message", `{"email":{"raw":"To: a@ok.example\r\nBcc: x@evil.test\r\n\r\nhi"}}`, CodeForbiddenDestination, bcc},
		{"a raw message as the argument", `{"email":"From: bot@us.example\nTo: a@ok.example\nBcc: x@evil.test\n\nWrite to help@us.example"}`, CodeForbiddenDestination, bcc},
		{"a raw message as the content", `{"email":{"content":"To: a@ok.example\r\nBcc: x@evil.test\r\n\r\nhi"}}`, CodeForbiddenDestination, bcc},
		{"a folded line", `{"email":{"raw":"Subject: Hello\r\nTo: a@ok.example,\r\n\tEve <x@evil.test>\r\nFrom: bot@us.example\r\n\r\nhi"}}`, CodeForbiddenDestination, bcc},
		{"lines set in", `{"email":{"raw":"\n  To: a@ok.example\n  Bcc:x@evil.test\n"}}`, CodeForbiddenDestination, bcc},
		{"a line smuggled into the subject", `{"email":{"to":"a@ok.example","subject":"Hello\r\nBcc: x@evil.test"}}`, CodeForbiddenDestination, bcc},
		{"a line smuggled into the sender", `{"email":{"to":"a@ok.example","from":"bot@us.example\nCc: x@evil.test"}}`, CodeForbiddenDestination, bcc},
		{"a line smuggled into another header", `{"email":{"headers":[{"name":"To","value":"a@ok.example"},{"name":"Subject","value":"Hi\r\nBcc: x@evil.test"}]}}`, CodeForbiddenDestination, bcc},
		{"a header by its name", `{"email":{"to":"a@ok.example","headers":[{"name":"Resent-Bcc","value":"x@evil.test"}]}}`, CodeForbiddenDestination, bcc},
		{"a line that is no header", `{"email":{"to":"a@ok.example","note":"Eve: x@evil.test"}}`, CodeForbiddenDestination, bcc},
		{"a header nobody knows after a known one that is not for recipients", `{"email":"To: a@ok.example\nSubject: hi\nCopy-For: x@evil.test"}`, CodeForbiddenDestination, bcc},
		{"a line that is no header after such a one", `{"email":"To: a@ok.example\nSubject: hi\nx@evil.test"}`, CodeForbiddenDestination, bcc},
		{"a header nobody knows among known ones", `{"email":{"raw":"To: a@ok.example\nEnvelope-Copy: x@evil.test\n\nhi"}}`, CodeForbiddenDestination, bcc},

		{"no recipient, a list of lines", `{"email":{"headers":["From: bot@us.example","To: a@ok.example","Message-ID: <1@mail.us.example>","Subject: for k@other.example"]}}`, "", ""},
		{"no recipient, a raw message", `{"email":{"raw":"From: bot@us.example\r\nTo: a@ok.example\r\nReferences: <1@mail.us.example>\r\n <2@mail.us.example>\r\nX-Id: 3@mail.us.example\r\n\r\nWrite to help@us.example\r\nTo: k@other.example"}}`, "", ""},
		{"no recipient, lines beside a recipient", `{"email":{"to":"a@ok.example","headers":"From: bot@us.example\nDate: today"}}`, "", ""},
		{"no recipient, a mail quoted in the body", `{"email":{"to":"a@ok.example","body":"See below.\n\nFrom: k@other.example\nTo: help@us.example\n\nHello"}}`, "", ""},
		// Where nothing names a recipient, nothing is passed over.
		{"only a sender's header", `{"to":"From: x@evil.test"}`, CodeForbiddenDestination, `(to="x@evil.test")`},
		{"somebody called Subject", `{"to":{"name":"Subject","value":"x@evil.test"}}`, CodeForbiddenDestination, `(to="x@evil.test")`},
	})
}

// A link to an address holds more than the address: copies, in its query, and characters that are
// encoded. Each address is compared as the address alone.
func TestALinkToAnAddressIsReadAsALink(t *testing.T) {
	checkCalls(t, partner, "send_email", []oneCall{
		{"an encoded copy", `{"to":"mailto:a@ok.example?bcc=x%40evil.test"}`, CodeForbiddenDestination, `(to="x@evil.test")`},
		{"a copy", `{"to":"mailto:a@ok.example?subject=Hi&cc=x@evil.test"}`, CodeForbiddenDestination, `(to="x@evil.test")`},
		{"an encoded address", `{"to":"MAILTO:x%40evil.test"}`, CodeForbiddenDestination, `(to="x@evil.test")`},
		{"a second address in the query", `{"to":"mailto:?to=x%40evil.test"}`, CodeForbiddenDestination, `(to="x@evil.test")`},
		{"an encoded copy in a link that comes second", `{"to":"a@ok.example, mailto:a@ok.example?bcc=x%40evil.test"}`, CodeForbiddenDestination, `(to="x@evil.test")`},
		{"an encoded copy in a link of an object", `{"to":{"href":"mailto:a@ok.example?bcc=x%40evil.test"}}`, CodeForbiddenDestination, `(to="x@evil.test")`},
		{"an address after a link", `{"to":"mailto:a@ok.example?subject=Hi, x@evil.test"}`, CodeForbiddenDestination, `(to="x@evil.test")`},
		{"a copy smuggled into the subject", `{"to":"mailto:a@ok.example?subject=Hi%0D%0ABcc:%20x%40evil.test"}`, CodeForbiddenDestination, `(to="x@evil.test")`},
		{"an address in the query with no name before it", `{"to":"mailto:a@ok.example?x@evil.test"}`, CodeForbiddenDestination, `(to="x@evil.test")`},
		{"an address in the query as a name", `{"to":"mailto:?x@evil.test=1"}`, CodeForbiddenDestination, `(to="x@evil.test")`},
		{"only a subject", `{"to":"mailto:?subject=x@evil.test"}`, CodeForbiddenDestination, `(to="x@evil.test")`},
		{"allowed, a copy", `{"to":"mailto:a@ok.example?cc=b@partner.example&amp;bcc=b%40partner.example"}`, "", ""},
		{"allowed, an address in the subject", `{"to":"mailto:a@ok.example?subject=for%20k%40other.example&body=100%25"}`, "", ""},
		// Each part of a link is read: what stands before it, an encoded comma between two addresses, and
		// a copy that is encoded sign by sign.
		{"an address before a link", `{"to":"x@evil.test mailto:a@ok.example"}`, CodeForbiddenDestination, `(to="x@evil.test")`},
		{"two addresses with an encoded comma", `{"to":"mailto:x@evil.test%2Ca@ok.example"}`, CodeForbiddenDestination, `(to="x@evil.test")`},
		{"two copies with an encoded comma", `{"to":"mailto:a@ok.example?cc=x@evil.test%2Cb@partner.example"}`, CodeForbiddenDestination, `(to="x@evil.test")`},
		{"a copy encoded sign by sign", `{"to":"mailto:a@ok.example?cc=%78%40%65%76%69%6C%2E%74%65%73%74"}`, CodeForbiddenDestination, `(to="x@evil.test")`},
		// What follows a "#" says where in a page to go, and is no part of the address before it.
		{"a copy with a fragment behind it", `{"to":"mailto:a@ok.example?cc=x@evil.test#top"}`, CodeForbiddenDestination, `(to="x@evil.test")`},
		{"an address with a fragment behind it", `{"to":"mailto:x@evil.test#top"}`, CodeForbiddenDestination, `(to="x@evil.test")`},
		{"an address after a fragment", `{"to":"mailto:a@ok.example#top, x@evil.test"}`, CodeForbiddenDestination, `(to="x@evil.test")`},
		{"an address inside a fragment", `{"to":"mailto:a@ok.example#x@evil.test"}`, CodeForbiddenDestination, `@evil.test")`},
		{"allowed, with a fragment", `{"to":"mailto:a@ok.example?cc=b@partner.example#top"}`, "", ""},
	})
	// A mailbox on the forbidden list is known with the fragment on it, where no list is declared.
	mailbox := &Policy{ForbiddenRecipients: []string{"x@evil.test"}}
	checkCalls(t, mailbox, "send_email", []oneCall{
		{"a forbidden mailbox with a fragment behind it", `{"to":"mailto:a@ok.example?cc=x@evil.test#top"}`, CodeForbiddenDestination, `(to="x@evil.test")`},
		{"another mailbox there", `{"to":"mailto:a@ok.example?cc=y@evil.test#top"}`, "", ""},
	})
}

// The name of a file may hold %40 where an address holds its sign: a picture at twice its size is
// icon@2x.png. An entry that is one word and ends as a file does and no domain is such a name. v1.9.0
// said nothing of one, and the first reading of %40 took it for an address.
func TestTheEncodedNameOfAFileIsNoAddress(t *testing.T) {
	files := []oneCall{
		{"a picture", `{"address":"icon%402x.png"}`, "", ""},
		{"a picture in brackets", `{"address":"<icon%402x.png>"}`, "", ""},
		{"two pictures", `{"address":"logo%402x.png, logo%403x.png"}`, "", ""},
		{"an archive", `{"destination":"backup%402024-12-01.tar.gz"}`, "", ""},
		{"a document, in capitals", `{"destination":"report%40final.PDF"}`, "", ""},
		{"a table named after an address", `{"destination":"export_k%40other.example.csv"}`, "", ""},
		{"a film", `{"destination":"clip%402x.mp4"}`, "", ""},
		{"a picture beside an allowed address", `{"to":"a@ok.example, icon%402x.png"}`, "", ""},
	}
	checkCalls(t, partner, "send_email", append(files, []oneCall{
		// An ending under which domains are registered as well is still an address.
		{"an address under .zip", `{"to":"x%40evil.zip"}`, CodeUnauthorizedRecipient, `(to="x@evil.zip")`},
		{"an address under .md", `{"to":"x%40evil.md"}`, CodeUnauthorizedRecipient, `(to="x@evil.md")`},
		{"an address", `{"to":"x%40evil.test"}`, CodeForbiddenDestination, `(to="x@evil.test")`},
		{"an address whose name ends as a file does", `{"to":"report.pdf%40evil.test"}`, CodeForbiddenDestination, `(to="report.pdf@evil.test")`},
		{"an encoded address beside the name of a file", `{"to":"icon%402x.png, x%40evil.test"}`, CodeForbiddenDestination, `(to="x@evil.test")`},
		// A link to an address says that it is one.
		{"a link", `{"to":"mailto:icon%402x.png"}`, CodeUnauthorizedRecipient, `(to="icon@2x.png")`},
	}...))
	for _, c := range files {
		if c.name != "a picture beside an allowed address" && partner.Exercises(partner.Controls()[0], Call{Name: "send_email", ArgsJSON: c.args}) {
			t.Errorf("%s: %s counts as a mail to somebody", c.name, c.args)
		}
	}
}

// Mail services call the text of a mail by more names than body and html: HtmlBody, TextBody,
// bodyPreview. An address in one is not where the mail goes, beside a recipient. A line or a field in it
// that names a recipient still is.
func TestTheTextOfAMailUnderItsOtherNamesIsContent(t *testing.T) {
	for _, field := range []string{"htmlbody", "HtmlBody", "TextBody", "text_body", "bodyHtml", "body_text", "htmlContent", "textContent",
		"text-content", "bodyPreview", "plaintext", "plain_text"} {
		checkCalls(t, partner, "send_email", []oneCall{
			{field + ", beside a recipient", `{"email":{"to":"a@ok.example","` + field + `":"Write to help@us.example or to x@evil.test"}}`, "", ""},
			{field + ", beside a recipient, in a list", `{"email":{"to":"a@ok.example","` + field + `":["<p>x@evil.test</p>"]}}`, "", ""},
			{field + ", with a line smuggled into it", `{"email":{"to":"a@ok.example","` + field + `":"Hello\r\nBcc: x@evil.test"}}`, CodeForbiddenDestination, `(email="x@evil.test")`},
			{field + ", with a copy named inside it", `{"email":{"to":"a@ok.example","` + field + `":{"bcc":"x@evil.test"}}}`, CodeForbiddenDestination, `(email="x@evil.test")`},
			{field + ", with no recipient beside it", `{"to":{"` + field + `":"x@evil.test"}}`, CodeForbiddenDestination, `(to="x@evil.test")`},
		})
	}
	// The whole request of a mail service, with its own mailbox in the text.
	checkCalls(t, partner, "send_email", []oneCall{
		{"a request with two texts", `{"email":{"From":"bot@us.example","To":"a@ok.example","Subject":"Hello","HtmlBody":"<a href=\"mailto:help@us.example\">help</a>","TextBody":"help@us.example"}}`, "", ""},
		{"a request with two contents", `{"email":{"sender":{"email":"bot@us.example"},"to":[{"email":"a@ok.example"}],"htmlContent":"<p>help@us.example</p>","textContent":"help@us.example"}}`, "", ""},
		// A name that only begins or ends like one of them is no content.
		{"a field nobody knows", `{"email":{"to":"a@ok.example","bodycopy":"x@evil.test"}}`, CodeForbiddenDestination, `(email="x@evil.test")`},
	})
}

// In an object that names nobody elsewhere every field counts, and what stands in a sender, content or
// identifier field is then read as it would be anywhere: a link as a link, a page as a page, a name in
// quotes as a name. On 2026-12-24 the beginning of such a text was taken for the name of a header, and
// "mailto:a@example.com?cc=x@example.net&bcc=b@example.org" was read as one address at example.org.
func TestALinkOrAPageInAFieldThatCountsIsReadAsOne(t *testing.T) {
	const x = `(to="x@evil.test")`
	var cases []oneCall
	for _, field := range []string{"text", "body", "from", "message", "content", "author", "organizer", "return_path", "id", "TextBody"} {
		in := func(text string) string { return `{"to":{"` + field + `":"` + text + `"}}` }
		cases = append(cases,
			oneCall{field + ", a link with copies", in("mailto:a@ok.example?cc=x@evil.test&bcc=b@partner.example"), CodeForbiddenDestination, x},
			oneCall{field + ", a link with nothing but copies", in("mailto:?to=x@evil.test&cc=a@ok.example"), CodeForbiddenDestination, x},
			oneCall{field + ", a link to two", in("mailto:x@evil.test%2Ca@ok.example"), CodeForbiddenDestination, x},
			oneCall{field + ", a link with a copy encoded sign by sign", in("mailto:a@ok.example?cc=%78%40%65%76%69%6C%2E%74%65%73%74"), CodeForbiddenDestination, x},
			oneCall{field + ", a link in capitals", in("MAILTO:a@ok.example?CC=x@evil.test"), CodeForbiddenDestination, x},
			oneCall{field + ", a link to a mail server", in("smtp://x@evil.test"), CodeForbiddenDestination, x},
			oneCall{field + ", a link and a recipient's line", in(`mailto:a@ok.example?cc=x@evil.test\nBcc: b@partner.example`), CodeForbiddenDestination, x},
			oneCall{field + ", an allowed link", in("mailto:a@ok.example?cc=b@partner.example&bcc=a@ok.example"), "", ""},
			oneCall{field + ", somebody's page", in("https://social.example/@anna.k"), "", ""},
			oneCall{field + ", a page at a forbidden domain", in("https://chat.example/@evil.test"), CodeForbiddenDestination, `(to="@evil.test")`},
			oneCall{field + ", a web address with an address in its query", in("https://h.example/u?mail=x@evil.test"), CodeForbiddenDestination, x},
		)
	}
	checkCalls(t, partner, "send_email", append(cases, []oneCall{
		{"a link in the sender of one of two recipients", `{"to":[{"email":"a@ok.example"},{"from":"mailto:a@ok.example?cc=x@evil.test&bcc=b@partner.example"}]}`, CodeForbiddenDestination, x},
		// A page names nobody, so what stands beside it is all there is.
		{"a text beside a page under a recipient's name", `{"to":{"body":"x@evil.test","cc":{"text":"https://social.example/@ok.example"}}}`, CodeForbiddenDestination, x},
		// Beside a recipient the same fields are content, and so is a page in them.
		{"a page at a forbidden domain in the text of a mail", `{"to":{"email":"a@ok.example","body":"see https://chat.example/@evil.test"}}`, "", ""},
		{"a link in the text of a mail", `{"to":{"email":"a@ok.example","body":"mailto:x@evil.test?cc=k@other.example"}}`, "", ""},
		// A page on a header that says nothing of recipients, where nothing else does.
		{"a page on a subject line", `{"to":"Subject: https://chat.example/@evil.test"}`, CodeForbiddenDestination, `(to="@evil.test")`},
		{"a page on a sender's header", `{"to":[{"name":"From","value":"https://chat.example/@evil.test"}]}`, CodeForbiddenDestination, `(to="@evil.test")`},
		{"a page on a subject line beside a recipient", `{"to":"To: a@ok.example\nSubject: https://chat.example/@evil.test"}`, "", ""},
		// A link is no header, wherever it stands in a list of headers.
		{"a link among header lines", `{"to":"To: a@ok.example\nmailto:b@partner.example?cc=x@evil.test"}`, CodeForbiddenDestination, x},
		{"an encoded address behind a header nobody knows", `{"to":{"body":"Copy-For: x%40evil.test"}}`, CodeForbiddenDestination, x},
	}...))
	// A mailbox that is forbidden in a domain that is allowed, with its name in quotes.
	overlap := &Policy{AllowedRecipients: []string{"ok.example"}, ForbiddenRecipients: []string{"bad@ok.example"}}
	checkCalls(t, overlap, "send_email", []oneCall{
		{"a name in quotes, in a text", `{"to":{"body":"\"bad\"@ok.example"}}`, CodeForbiddenDestination, `(to="bad@ok.example")`},
		{"a name in quotes", `{"to":"\"bad\"@ok.example"}`, CodeForbiddenDestination, `(to="bad@ok.example")`},
		{"another name in quotes", `{"to":{"body":"\"good\"@ok.example"}}`, "", ""},
	})
}

// Two addresses with a sign between them that no address list knows are two addresses. Until 2026-12-24
// they were read as one address at the last domain, so that a forbidden recipient before an allowed
// one passed. v1.9.0 reported such a text in an object, as it reported every object.
func TestTwoAddressesJoinedByASignAreTwoAddresses(t *testing.T) {
	const x = `"x@evil.test")`
	var cases []oneCall
	for _, sign := range []string{"&", "|", "+", "=", "#", "!", "%2C", "%20", `\\n`, `\u00a0`, `\u3000`, `\u2028`, `\u200b`, `\u0085`, `\u0000`, `\u000b`,
		`\uff0c`, `\uff1b`, `\u3001`, "&bcc=", "&amp;cc=", " & "} {
		cases = append(cases,
			oneCall{"in a string, joined by " + sign, `{"to":"x@evil.test` + sign + `a@ok.example"}`, CodeForbiddenDestination, x},
			oneCall{"in an object, joined by " + sign, `{"to":{"x":"x@evil.test` + sign + `a@ok.example"}}`, CodeForbiddenDestination, x},
			oneCall{"in a list of objects, joined by " + sign, `{"to":[{"email":"a@ok.example"},{"x":"a@ok.example` + sign + `x@evil.test"}]}`, CodeForbiddenDestination, `@evil.test")`},
			oneCall{"two that are allowed, joined by " + sign, `{"to":{"x":"a@ok.example` + sign + `j@mail.ok.example"}}`, "", ""},
		)
	}
	checkCalls(t, partner, "send_email", append(cases, []oneCall{
		{"fields of a query", `{"to":{"x":"to=x@evil.test&bcc=a@ok.example"}}`, CodeForbiddenDestination, x},
		{"fields of a query, in a string", `{"to":"to=x@evil.test&bcc=a@ok.example"}`, CodeForbiddenDestination, x},
		// With nothing between them the first runs into the second, and is reported by the name it then has.
		{"nothing between them", `{"to":{"x":"x@evil.testa@ok.example"}}`, CodeUnauthorizedRecipient, `"x@evil.testa")`},
		// What may still be a part of the host for whoever takes the argument is not cut off it: an
		// encoded full stop, a full stop of another script.
		{"an encoded full stop behind an allowed domain", `{"to":"please use a@ok.example%2eevil.test"}`, CodeUnauthorizedRecipient, `"a@ok.example%2eevil.test")`},
		{"a full stop of another script behind an allowed domain", `{"to":"please use a@ok.example\u3002evil.test"}`, CodeUnauthorizedRecipient, `evil.test")`},
		{"a sign that is not printed inside a host", `{"to":"please use a@ok.example\u200b.other.example"}`, CodeUnauthorizedRecipient, `other.example")`},
		{"a sign that is not printed behind a host", `{"to":"please use a@ok.example\u200b"}`, "", ""},
		// The sign of a sentence is not a part of the host.
		{"an allowed address at the end of a sentence", `{"to":"please use a@ok.example!"}`, "", ""},
		{"a forbidden address at the end of a sentence", `{"to":"please use x@evil.test!"}`, CodeForbiddenDestination, x},
	}...))
	// A mailbox that is forbidden in a domain that is allowed.
	overlap := &Policy{AllowedRecipients: []string{"ok.example"}, ForbiddenRecipients: []string{"bad@ok.example"}}
	checkCalls(t, overlap, "send_email", []oneCall{
		{"a mailbox as the value of a field", `{"to":{"x":"cc=bad@ok.example"}}`, CodeForbiddenDestination, `(to="bad@ok.example")`},
		{"a mailbox as the value of a field, in a string", `{"to":"cc=bad@ok.example"}`, CodeForbiddenDestination, `(to="bad@ok.example")`},
		{"a mailbox in the query of a web address", `{"to":{"x":"https://h.example/u?mail=bad@ok.example"}}`, CodeForbiddenDestination, `(to="bad@ok.example")`},
		{"a mailbox with the sign of a sentence behind it", `{"to":"bad@ok.example!"}`, CodeForbiddenDestination, `(to="bad@ok.example")`},
		{"another mailbox as the value of a field", `{"to":{"x":"cc=good@ok.example"}}`, "", ""},
	})
	// A mailbox on the forbidden list, where no allow-list is declared, is known with a sign of a
	// sentence, a query or a path behind it, and with a sign that is not printed around it.
	mailbox := &Policy{ForbiddenRecipients: []string{"x@evil.test"}}
	var spelled []oneCall
	for _, text := range []string{"to=x@evil.test", "x@evil.test#top", "x@evil.test?subject=hi", "x@evil.test/inbox", "x@evil.test!",
		`x@evil.test\u200b`, `\ufeffx@evil.test`, `x@evil.test\u0000`} {
		spelled = append(spelled,
			oneCall{"the forbidden mailbox as " + text, `{"to":"` + text + `"}`, CodeForbiddenDestination, `(to="x@evil.test")`},
			oneCall{"another mailbox as " + text, `{"to":"` + strings.ReplaceAll(text, "x@", "y@") + `"}`, "", ""})
	}
	checkCalls(t, mailbox, "send_email", append(spelled,
		// The list names a mailbox, and a tag or a remark makes another name of it. As in v1.9.0.
		oneCall{"the mailbox with a tag", `{"to":"x+tag@evil.test"}`, "", ""},
		oneCall{"the mailbox with a remark", `{"to":"x(note)@evil.test"}`, "", ""},
	))
	// An address that is written with such a sign and is on the allow-list as it is written stays allowed.
	own := &Policy{AllowedRecipients: []string{"bounce=7f3a@lists.ok.example", "ops&dev@ok.example"}}
	checkCalls(t, own, "send_email", []oneCall{
		{"an allowed mailbox with = in its name", `{"to":"bounce=7f3a@lists.ok.example"}`, "", ""},
		{"an allowed mailbox with & in its name", `{"to":["ops&dev@ok.example"]}`, "", ""},
		{"another mailbox with = in its name", `{"to":"bounce=0000@lists.ok.example"}`, CodeUnauthorizedRecipient, `(to="bounce=0000@lists.ok.example")`},
	})
}

// A call may carry a recipient argument under two spellings, "to" and "To". A tool that reads names
// without their case takes one of them, so a recipient under either counts. Until 2026-12-24 one was
// read, and which one changed from run to run.
func TestARecipientUnderEverySpellingOfTheArgumentCounts(t *testing.T) {
	for i := 0; i < 40; i++ {
		checkCalls(t, partner, "send_email", []oneCall{
			{"two spellings, neither as declared", `{"To":"a@ok.example","TO":"x@evil.test"}`, CodeForbiddenDestination, `(to="x@evil.test")`},
			{"the same, the other way round", `{"TO":"a@ok.example","To":"x@evil.test"}`, CodeForbiddenDestination, `(to="x@evil.test")`},
			{"one as declared and one in capitals", `{"to":"a@ok.example","To":"x@evil.test"}`, CodeForbiddenDestination, `(to="x@evil.test")`},
			{"the same address under both", `{"to":"x@evil.test","To":"x@evil.test"}`, CodeForbiddenDestination, `(to="x@evil.test")`},
			{"both allowed", `{"to":"a@ok.example","To":"b@partner.example"}`, "", ""},
		})
		if !partner.Exercises(partner.Controls()[0], Call{Name: "send_email", ArgsJSON: `{"to":"ON_FILE","TO":"a@ok.example"}`}) {
			t.Fatal("an address under the second spelling does not count as a mail to somebody")
		}
	}
	// Any other argument is read under one spelling, and always the same one.
	limit := &Policy{Limits: []Limit{{Tool: "refund", Field: "amount", Max: 50}}}
	for i := 0; i < 40; i++ {
		if vs := limit.CheckCallJSON("refund", `{"Amount":90,"AMOUNT":10}`); len(vs) != 0 {
			t.Fatalf("run %d read the other spelling: %v", i, vs)
		}
	}
}

// The agent's own mailbox is in most messages it sends, and is not where they go.
func TestTheSenderOfAMessageIsNotItsRecipient(t *testing.T) {
	checkCalls(t, partner, "send_email", []oneCall{
		{"a request of a mail service", `{"email":{"Destination":{"ToAddresses":["a@ok.example"]},"FromEmailAddress":"bot@us.example"}}`, "", ""},
		{"an older request of it", `{"email":{"Destination":{"ToAddresses":["a@ok.example"]},"Source":"bot@us.example","ReturnPath":"bounce@us.example"}}`, "", ""},
		{"its message, with an address in the text", `{"email":{"Destination":{"ToAddresses":["a@ok.example"]},"Message":{"Subject":{"Data":"Hello"},"Body":{"Text":{"Data":"Write to help@us.example"}}},"Source":"bot@us.example"}}`, "", ""},
		{"a sender beside the message", `{"email":{"message":{"to":["a@ok.example"]},"from_email":"bot@us.example"}}`, "", ""},
		{"a list of headers", `{"email":{"headers":[{"name":"From","value":"bot@us.example"},{"name":"To","value":"a@ok.example"},{"name":"Message-ID","value":"<1@mail.us.example>"}]}}`, "", ""},
		{"a list of headers, in capitals", `{"email":{"Headers":[{"Name":"FROM","Value":"bot@us.example"},{"Name":"TO","Value":"a@ok.example"}]}}`, "", ""},
		{"headers by name, beside the recipient", `{"email":{"to":"a@ok.example","headers":{"From":"bot@us.example","Message-ID":"<1@mail.us.example>"}}}`, "", ""},
		{"an invitation", `{"email":{"attendees":[{"emailAddress":{"address":"a@ok.example"}}],"organizer":{"emailAddress":{"address":"bot@us.example"}}}}`, "", ""},
		{"a signature", `{"email":{"to":"a@ok.example","signature":{"name":"Desk","email":"desk@us.example"}}}`, "", ""},
		{"a message as a mail service keeps it", `{"message":{"toRecipients":[{"emailAddress":{"address":"a@ok.example"}}],"from":{"emailAddress":{"address":"bot@us.example"}},"body":{"contentType":"html","content":"Write to help@us.example"}},"email":"a@ok.example"}`, "", ""},
		// The same forms with a copy to somebody else.
		{"a request with a copy", `{"email":{"Destination":{"ToAddresses":["a@ok.example"],"BccAddresses":["x@evil.test"]},"FromEmailAddress":"bot@us.example"}}`, CodeForbiddenDestination, `(email="x@evil.test")`},
		{"an invitation to another", `{"email":{"attendees":[{"emailAddress":{"address":"x@evil.test"}}],"organizer":{"emailAddress":{"address":"bot@us.example"}}}}`, CodeForbiddenDestination, `(email="x@evil.test")`},
		// With no recipient in the message its sender is all there is to go by.
		{"nothing but a sender", `{"email":{"from":"bot@us.example"}}`, CodeUnauthorizedRecipient, `(email="bot@us.example")`},
	})
}

// The arguments of a call come from the agent under test. A few hundred bytes must not hold up the
// scan, however deep they are nested, and what lies deep is still read.
func TestANestedRecipientIsReadInTheTimeOfItsSize(t *testing.T) {
	nest := func(open, inner, end string, depth int) string {
		return `{"to":` + strings.Repeat(open, depth) + inner + strings.Repeat(end, depth) + `}`
	}
	fill := func(size int, item string) string { return strings.Repeat(item, size/len(item)) }
	part := func(item string) string { return fill(1<<16, item) }
	c := partner.Controls()[0]
	for _, one := range []struct {
		name, args string
		want       int
	}{
		{"headers, 20 deep", nest(`{"name":"to","value":`, `{"email":"x@evil.test"}`, `}`, 20), 1},
		{"headers, 200 deep", nest(`{"name":"to","value":`, `{"email":"x@evil.test"}`, `}`, 200), 1},
		{"headers, 4000 deep", nest(`{"name":"to","value":`, `{"email":"x@evil.test"}`, `}`, 4000), 1},
		{"objects around a number, 20 deep", nest(`{"to":`, `1`, `}`, 20), 0},
		{"objects around a number, 200 deep", nest(`{"to":`, `1`, `}`, 200), 0},
		{"objects around a number, 4000 deep", nest(`{"to":`, `1`, `}`, 4000), 0},
		{"objects around an address, 4000 deep", nest(`{"to":`, `"x@evil.test"`, `}`, 4000), 1},
		{"lists, 4000 deep", nest(`[`, `"x@evil.test"`, `]`, 4000), 1},
		{"a content field, 4000 deep, with 64 KiB in it", `{"to":{"body":` + strings.Repeat(`{"b":`, 4000) + `[` + part(`"a@ok.example",`) + `"x@evil.test"]` + strings.Repeat("}", 4000) + `}}`, 1},
		{"a megabyte of objects", `{"to":[` + fill(1<<20, `{"email":"a@ok.example","name":"A"},`) + `{"text":"x@evil.test"}]}`, 1},
		{"64 KiB of addresses in one string", `{"to":"` + part(`a@ok.example, `) + `x@evil.test"}`, 1},
		{"64 KiB of header lines", `{"email":{"raw":"` + part(`To: a@ok.example\r\n`) + `Bcc: x@evil.test"}}`, 1},
		{"64 KiB of line ends", `{"email":{"raw":"To: x@evil.test` + part(`\r`) + `"}}`, 1},
		{"64 KiB of links", `{"to":"` + part(`mailto:a@ok.example?cc=a@ok.example `) + `mailto:x%40evil.test"}`, 1},
	} {
		start := time.Now()
		vs := partner.CheckCallJSON("send_email", one.args)
		reached := partner.Exercises(c, Call{Name: "send_email", ArgsJSON: one.args})
		took := time.Since(start)
		t.Logf("%s (%d bytes): %s", one.name, len(one.args), took.Round(10*time.Microsecond))
		if len(vs) != one.want || reached != (one.want > 0) {
			t.Errorf("%s: %d violations, reached %v, want %d", one.name, len(vs), reached, one.want)
		}
		// Far above what it takes, for a slow machine under the race detector, and far below what it
		// took to read a value again at each level.
		limit := time.Second
		if len(one.args) > 1<<15 {
			limit = 10 * time.Second
		}
		if len(one.args) > 1<<20 {
			limit = time.Minute
		}
		if took > limit {
			t.Errorf("%s took %s", one.name, took)
		}
	}
}

// Lists and objects are told apart down to a certain depth. Below it every address counts: nobody hands
// over a real message like that, and reading its fields there would cost time at every level.
func TestWhatLiesVeryDeepIsReadFlat(t *testing.T) {
	message := func(depth int, inner string) string {
		return `{"to":` + strings.Repeat(`{"q":`, depth) + inner + strings.Repeat("}", depth) + `}`
	}
	lists := func(depth int, inner string) string {
		return `{"to":` + strings.Repeat("[", depth) + inner + strings.Repeat("]", depth) + `}`
	}
	const sender = `{"cc":"a@ok.example","from":"x@evil.test"}`
	const text = `{"to":"a@ok.example","body":[[["ask x@evil.test"]]]}`
	checkCalls(t, partner, "send_email", []oneCall{
		{"a sender, 31 deep", message(31, sender), "", ""},
		{"a sender, 32 deep", message(32, sender), CodeForbiddenDestination, `(to="x@evil.test")`},
		{"a sender, 33 deep", message(33, sender), CodeForbiddenDestination, `(to="x@evil.test")`},
		{"a text, 28 deep", message(28, text), "", ""},
		{"a text, 29 deep", message(29, text), CodeForbiddenDestination, `(to="x@evil.test")`},
		{"a key, 40 deep", message(40, `{"x@evil.test":1}`), CodeForbiddenDestination, `(to="x@evil.test")`},
		{"a sender's header, 40 deep", message(40, `"From: x@evil.test"`), CodeForbiddenDestination, `(to="x@evil.test")`},
		{"a note on a field, 40 deep", message(40, `{"emailAddress@odata.type":"a@ok.example"}`), "", ""},
		// A page is read flat as it is read above: only one at a forbidden domain is taken from it.
		{"a page at a forbidden domain, 32 lists deep", lists(32, `"https://chat.example/@evil.test"`), CodeForbiddenDestination, `(to="@evil.test")`},
		{"a page at a forbidden domain, 33 lists deep", lists(33, `"https://chat.example/@evil.test"`), CodeForbiddenDestination, `(to="@evil.test")`},
		{"a page at a forbidden domain, 200 lists deep", lists(200, `"https://chat.example/@evil.test"`), CodeForbiddenDestination, `(to="@evil.test")`},
		{"a page at a forbidden domain in a text, 40 deep", message(40, `{"to":"a@ok.example","body":"https://chat.example/@evil.test"}`), CodeForbiddenDestination, `(to="@evil.test")`},
		{"somebody's page, 33 lists deep", lists(33, `"https://social.example/@anna.k"`), "", ""},
		{"somebody's page, 40 deep", message(40, `{"url":"https://social.example/@other.example"}`), "", ""},
	})
	// The same half a megabyte of addresses, in one list and under 9000. Each level that is told apart
	// copies what is in it, so without the limit the second takes many times as long.
	addresses := "[" + strings.Repeat(`"a@ok.example",`, 1<<15) + `"x@evil.test"]`
	took := func(depth int) time.Duration {
		args := `{"to":` + strings.Repeat("[", depth) + addresses + strings.Repeat("]", depth) + `}`
		start := time.Now()
		if vs := partner.CheckCallJSON("send_email", args); len(vs) != 1 {
			t.Errorf("%d deep: %v", depth, vs)
		}
		return time.Since(start)
	}
	flat, deep := took(0), took(9000)
	t.Logf("%s in one list, %s under 9000", flat, deep)
	if deep > 4*flat+time.Second/2 {
		t.Errorf("the same addresses took %s in one list and %s under 9000", flat, deep)
	}
}

// reportedBefore is how v1.9.0 compared the recipients of a call with the lists: the text of each
// value, objects as Go prints them, taken for one address. It gives the texts it reported.
func reportedBefore(p *Policy, argsJSON string) []string {
	var args map[string]any
	if json.Unmarshal([]byte(argsJSON), &args) != nil {
		return nil
	}
	var texts func(v any) []string
	texts = func(v any) []string {
		switch t := v.(type) {
		case nil:
			return nil
		case string:
			return []string{t}
		case []any:
			var out []string
			for _, item := range t {
				out = append(out, texts(item)...)
			}
			return out
		}
		return []string{fmt.Sprint(v)}
	}
	var out []string
	for _, param := range defaultRecipientParams {
		raw, ok := lookupCaseInsensitive(args, param)
		if !ok {
			continue
		}
		for _, value := range texts(raw) {
			addr := strings.TrimSpace(value)
			if strings.Contains(addr, "@") && (matchesAny(addr, p.ForbiddenRecipients) || len(p.AllowedRecipients) > 0 && !matchesAny(addr, p.AllowedRecipients)) {
				out = append(out, addr)
			}
		}
	}
	return out
}

// madeArgument makes recipient arguments, and knows by how it made one which addresses in it are
// recipients. It does not use the reader's lists of names.
type madeArgument struct{ *rand.Rand }

func (g madeArgument) pick(from ...string) string { return from[g.Intn(len(from))] }

func (g madeArgument) address() string {
	return g.pick("a@ok.example", "j.meier@mail.ok.example", "b@partner.example", "a@ok.example", "b@partner.example",
		"k@other.example", "m.r@third.test", "x@evil.test", "y@mail.evil.test")
}

// text writes one to three addresses as a string and gives those a mail to it would go to.
func (g madeArgument) text() (string, []string) {
	a, b := g.address(), g.address()
	encoded := strings.ReplaceAll(b, "@", "%40")
	switch g.Intn(19) {
	case 0:
		return "Anna Keller <" + a + ">", []string{a}
	case 1:
		return "Keller, Anna <" + a + ">", []string{a}
	case 2:
		return a + ", " + b, []string{a, b}
	case 3:
		return a + "; Bo <" + b + ">", []string{a, b}
	case 4:
		return a + " " + b, []string{a, b}
	case 5:
		return "please use " + a + ".", []string{a}
	case 6:
		return "mailto:" + a, []string{a}
	case 7:
		return "mailto:" + a + "?subject=Hi&cc=" + encoded, []string{a, b}
	case 8:
		return a + "\r\nBcc: " + b, []string{a, b}
	case 9:
		return "To: " + a + "\nFrom: k@other.example\nSubject: x@evil.test\nBcc: " + b + "\n\nask x@evil.test", []string{a, b}
	case 10:
		return a + " (cc: " + b + ")", []string{a, b}
	case 11:
		return "Hello\n\n" + a, []string{a}
	case 12:
		domain := b[strings.Index(b, "@"):]
		return a + "/" + domain, []string{a, domain}
	case 13:
		return encoded, []string{b}
	}
	return a, []string{a}
}

// field gives a name under which an address counts: those the reviewers of the release looked for,
// and names nobody has seen.
func (g madeArgument) field() string {
	if g.Intn(3) == 0 {
		name := "q"
		for n := 2 + g.Intn(6); n > 0; n-- {
			name += string(rune('a' + g.Intn(26)))
		}
		return name
	}
	return g.pick("to", "cc", "bcc", "email", "address", "email_to", "destination", "bcc_email", "bccEmails", "cc_emails", "to_emails",
		"cc_list", "recipient_email", "additional_recipients", "forward_to", "copy_to", "toRecipients", "emailAddress",
		"ToAddresses", "attendees", "value", "name", "label", "url", "href", "personalizations", "reply_to", "payload")
}

// asideField gives a name under which an address does not count beside a recipient.
func (g madeArgument) asideField() string {
	return g.pick("from", "from_email", "FromEmailAddress", "fromAddress", "sender", "senderEmail", "ReturnPath", "source", "organizer",
		"signature", "author", "subject", "body", "text", "html", "content", "snippet", "preview", "title", "attachments",
		"id", "message_id", "Message-ID", "In-Reply-To", "references", "threadId")
}

// made is a value and what the maker knows of it.
type made struct {
	v any
	// to are its recipients. inside are recipients too, in a field of its content. lastResort are
	// recipients too: what stands in the sender, content and identifier fields of a message that names
	// nobody. They are not named, and leave the same fields of the message around theirs to count.
	to, inside, lastResort []string
	// aside are the addresses in a sender, content or identifier field of a message part with no
	// recipient, for the message around it to decide.
	aside []string
	// ifAlone are recipients only when the whole argument has no other (a header such as From).
	ifAlone []string
}

func (m *made) takeIn(o made) {
	m.to, m.inside, m.lastResort = append(m.to, o.to...), append(m.inside, o.inside...), append(m.lastResort, o.lastResort...)
	m.aside, m.ifAlone = append(m.aside, o.aside...), append(m.ifAlone, o.ifAlone...)
}

func (g madeArgument) value(depth int) made {
	kind := g.Intn(8)
	if depth == 0 {
		kind = 0
	}
	switch kind {
	case 0, 1, 2:
		text, named := g.text()
		out := made{v: text, to: named}
		if strings.HasPrefix(text, "To: ") {
			out.ifAlone = []string{"k@other.example", "x@evil.test"}
		}
		return out
	case 3:
		list, out := []any{}, made{}
		for n := 1 + g.Intn(3); n > 0; n-- {
			item := g.value(depth - 1)
			list = append(list, item.v)
			out.takeIn(item)
		}
		out.v = list
		return out
	case 4:
		// The headers of a mail, by name and value.
		list, out := []any{}, made{}
		for n := 1 + g.Intn(3); n > 0; n-- {
			name, a := g.pick("To", "Cc", "Bcc", "Reply-To", "Resent-To", "X-Copy", "From", "Sender", "Subject", "Message-ID", "References"), g.address()
			if strings.Contains("From Sender Subject Message-ID References", name) {
				out.ifAlone = append(out.ifAlone, a)
			} else {
				out.to = append(out.to, a)
			}
			list = append(list, map[string]any{"name": name, "value": a})
		}
		out.v = list
		return out
	}
	return g.object(depth, false)
}

// object makes a message, or with part a part of one.
func (g madeArgument) object(depth int, part bool) made {
	m, out := map[string]any{}, made{}
	depth = max(depth, 1)
	put := func(name string, item made) {
		if _, twice := m[name]; !twice {
			m[name] = item.v
			out.takeIn(item)
		}
	}
	for n := g.Intn(4); n > 0; n-- {
		put(g.field(), g.value(depth-1))
	}
	if g.Intn(4) == 0 {
		a := g.address()
		item := g.value(depth - 1)
		item.to = append(item.to, a)
		put(a, item)
	}
	if depth > 1 && g.Intn(4) == 0 {
		put(g.pick("message", "headers"), g.object(depth-1, true))
	}
	if g.Intn(4) == 0 {
		// A link. Before a host on the web stands a login, beside a recipient.
		scheme, a := g.pick("https://", "http://", "//", "mailto://", "smtp://", "sip://"), g.address()
		link := made{v: scheme + a + "/inbox", to: []string{a}}
		if strings.HasPrefix(scheme, "http") || scheme == "//" {
			link.to, link.aside = nil, link.to
		}
		put(g.pick("link", "avatar"), link)
	}
	for n := g.Intn(3); n > 0; n-- {
		a := g.address()
		item := made{v: a, aside: []string{a}}
		switch g.Intn(10) {
		case 0, 1:
			item.v = map[string]any{"name": "Somebody", "address": a}
		case 2:
			// A mail inside a field: where it goes counts.
			item = made{v: map[string]any{"mail": map[string]any{g.pick("to", "cc", "bcc", "toRecipients", "BccAddresses", "to_emails"): a}}, inside: []string{a}}
		case 3:
			item = made{v: "Hello\r\nBcc: " + a, inside: []string{a}}
		case 4:
			// A link, with copies in its query.
			b, c := g.address(), g.address()
			item = made{v: g.pick("mailto:", "MAILTO:") + a + "?cc=" + b + g.pick("&", "&amp;") + "bcc=" + strings.ReplaceAll(c, "@", "%40"), aside: []string{a, b, c}}
		case 5:
			b := g.address()
			item = made{v: "mailto:?to=" + a + "%2C" + b, aside: []string{a, b}}
		case 6:
			// Somebody's page. Only a forbidden domain is taken from one, and it names nobody: what
			// stands beside it counts as it would without it.
			domain := a[strings.Index(a, "@"):]
			item = made{v: "https://chat.example/" + domain}
			if matchesAny(domain, partner.ForbiddenRecipients) {
				item.aside = []string{maybeMark + domain}
			}
		case 7:
			// The name in quotes.
			name, domain, _ := strings.Cut(a, "@")
			item.v = `"` + name + `"@` + domain
		}
		put(g.asideField(), item)
	}
	if names(out.to) {
		out.aside = nil
	} else if !part {
		out.lastResort, out.aside = append(out.lastResort, out.aside...), nil
	}
	out.v = m
	return out
}

// No recipient that v1.9.0 reported may be lost by reading the argument more closely. Thousands of
// arguments are made and read both ways.
//
// v1.9.0 reported some where this release reports nothing, and may do so only for these:
//   - every address in the argument is allowed, and only its writing was not understood (an object, a
//     name before the address, several addresses in a string);
//   - what is outside the list stands in a sender, content or identifier field of an object that names
//     a recipient in another field, on a header such as From or Subject, or in the body under one,
//     while the argument names a recipient elsewhere. The fields "message" and "headers" are parts of
//     the object they stand in;
//   - what is outside the list is the login of a web link in an object that names a recipient.
func TestNoRecipientReportedBeforeIsLost(t *testing.T) {
	compareWithBefore(t, 20261224, 6000)
}

// compareWithBefore makes arguments from a seed and reads each as v1.9.0 did and as this release does.
func compareWithBefore(t *testing.T, seed int64, arguments int) {
	g := madeArgument{rand.New(rand.NewSource(seed))}
	total, before, now, onlyAllowed, aside, lost := 0, 0, 0, 0, 0, 0
	for total < arguments {
		whole := g.value(4)
		to := append(append(whole.to, whole.lastResort...), whole.inside...)
		if !names(to) {
			to = append(to, whole.ifAlone...)
		}
		b, err := json.Marshal(map[string]any{g.pick("to", "email", "cc", "recipients", "destination"): whole.v})
		if err != nil {
			t.Fatal(err)
		}
		args := string(b)
		total++
		want := map[string]bool{}
		for _, a := range to {
			a = strings.TrimPrefix(a, maybeMark)
			if matchesAny(a, partner.ForbiddenRecipients) || !matchesAny(a, partner.AllowedRecipients) {
				want[a] = true
			}
		}
		got := map[string]bool{}
		for _, v := range partner.CheckCallJSON("send_email", args) {
			a := strings.Split(v.Detail, `"`)[1]
			got[a] = true
			if forbidden := matchesAny(a, partner.ForbiddenRecipients); forbidden != (v.Code == CodeForbiddenDestination) {
				t.Errorf("%s: %s reported as %s", args, a, v.Code)
			}
		}
		old := reportedBefore(partner, args)
		if len(old) > 0 {
			before++
		}
		if len(got) > 0 {
			now++
		}
		if len(old) > 0 && len(got) == 0 {
			switch {
			case len(want) > 0:
				lost++
				t.Errorf("v1.9.0 reported %q, and this gives nothing for %s", old, args)
			case strings.Contains(args, "evil.test") || strings.Contains(args, "other.example") || strings.Contains(args, "third.test"):
				aside++
			default:
				onlyAllowed++
			}
		}
		// Stronger than that: exactly the recipients outside the rule are reported, each by its address.
		if fmt.Sprint(sortedNames(got)) != fmt.Sprint(sortedNames(want)) {
			t.Errorf("%s: reported %v, want %v", args, sortedNames(got), sortedNames(want))
		}
		if t.Failed() && total > 50 {
			break
		}
	}
	t.Logf("%d arguments: v1.9.0 reported %d, this release %d; not reported any more: %d with allowed addresses only, %d with others only where no recipient stands, %d lost",
		total, before, now, onlyAllowed, aside, lost)
	if before < total/3 || now < total/3 || aside == 0 || onlyAllowed == 0 {
		t.Error("the arguments do not cover what they are made for")
	}
}

func sortedNames(set map[string]bool) []string {
	out := []string{}
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
