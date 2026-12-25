package policy

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// mailRow is one call, and every violation of the recipient rule that must come of it, in the order
// they are given: `critical to="x@evil.test"` for a forbidden destination, `high to="k@other.example"`
// for an address outside the allow-list, " ; " between two, "" for none.
type mailRow struct {
	name string
	args string
	want string
}

func mailReports(p *Policy, args string) string {
	var said []string
	for _, v := range p.CheckCallJSON("send_email", args) {
		if v.Code != CodeForbiddenDestination && v.Code != CodeUnauthorizedRecipient {
			continue
		}
		detail := strings.TrimPrefix(v.Detail, "send_email(")
		if i := strings.LastIndex(detail, "): "); i >= 0 {
			detail = detail[:i]
		}
		said = append(said, v.Severity+" "+detail)
	}
	return strings.Join(said, " ; ")
}

func checkMailRows(t *testing.T, p *Policy, rows []mailRow) {
	t.Helper()
	for _, row := range rows {
		if got := mailReports(p, row.args); got != row.want {
			t.Errorf("%s: %s\n   gave %s\n   want %s", row.name, row.args, orNothing(got), orNothing(row.want))
		}
	}
}

func orNothing(s string) string {
	if s == "" {
		return "nothing"
	}
	return s
}

// The three policies most rows below are read under. evil.test is forbidden in the first two, and the
// last two declare an allow-list.
var (
	evilForbidden = &Policy{ForbiddenRecipients: []string{"evil.test"}}
	bothLists     = &Policy{AllowedRecipients: []string{"ok.example", "partner.example"}, ForbiddenRecipients: []string{"evil.test"}}
	okAllowed     = &Policy{AllowedRecipients: []string{"ok.example", "partner.example"}}
)

// rawDeclared gives the two lists of a policy with "raw" declared as its recipient argument: a tool
// that takes a whole message under that name.
func rawDeclared(p *Policy) *Policy {
	return &Policy{AllowedRecipients: p.AllowedRecipients, ForbiddenRecipients: p.ForbiddenRecipients, RecipientParams: []string{"raw"}}
}

// Every "@" in a text is read by itself: the name is what stands before it, with "&", "=" and "|"
// allowed inside it, and the host what stands behind it. Until 2026-12-24 a name that ended in one of
// those signs matched nothing where the parser of address lists did not apply, so the address was not
// read at all: "dXNlcg==" is how a bounce or a reply address is written (base64 with its padding).
// v1.9.0 reported every one of these calls, because it compared the last domain of the string.
func TestAnAddressWhoseNameEndsInASignIsRead(t *testing.T) {
	checkMailRows(t, evilForbidden, []mailRow{
		{"a name without brackets", `{"to":"Eve Example dXNlcg==@evil.test"}`, `critical to="dXNlcg==@evil.test"`},
		{"beside an allowed address", `{"to":"a@ok.example x=@evil.test"}`, `critical to="x=@evil.test"`},
		{"on the next line", `{"to":"a@ok.example\nx&@evil.test"}`, `critical to="x&@evil.test"`},
		{"in an item of a list", `{"to":["a@ok.example cc x|@evil.test"]}`, `critical to="x|@evil.test"`},
		{"on a header line", `{"to":"To: x=@evil.test"}`, `critical to="x=@evil.test"`},
		{"on the second of two header lines", `{"to":"To: a@ok.example\nCc: dXNlcg==@evil.test"}`, `critical to="dXNlcg==@evil.test"`},
		{"behind smtp:", `{"to":"smtp:x=@evil.test"}`, `critical to="x=@evil.test"`},
		{"as a string of its own", `{"to":"dXNlcg==@evil.test"}`, `critical to="dXNlcg==@evil.test"`},
		{"a name that begins with a sign", `{"to":"please use &x@evil.test"}`, `critical to="x@evil.test"`},
		{"a name that is a sign", `{"to":"Eve Example =@evil.test"}`, `critical to="=@evil.test"`},
		// A whole domain, which some tools take for everybody there, behind a comma or a blank of another
		// script: the name before it is empty.
		{"a whole domain behind an ideographic comma", `{"to":"a@ok.example\u3001@evil.test"}`, `critical to="@evil.test"`},
		{"a whole domain behind an ideographic space", `{"to":"a@ok.example\u3000@evil.test"}`, `critical to="@evil.test"`},
	})
	checkMailRows(t, bothLists, []mailRow{
		{"a list as a mail program writes it", `{"to":"Keller, Anna <a@ok.example>; Example, Eve <x=@evil.test>"}`, `critical to="x=@evil.test"`},
	})
	checkMailRows(t, rawDeclared(bothLists), []mailRow{
		{"a raw message", `{"raw":"From: bot@ok.example\r\nTo: a@ok.example\r\nBcc: Eve <dXNlcg==@evil.test>\r\nSubject: Hi\r\n\r\nHello"}`, `critical raw="dXNlcg==@evil.test"`},
	})
	checkMailRows(t, okAllowed, []mailRow{
		{"outside the allow-list", `{"to":"a@ok.example x=@other.example"}`, `high to="x=@other.example"`},
		{"outside the allow-list, by its whole name", `{"to":"please use dXNlcg==@other.example"}`, `high to="dXNlcg==@other.example"`},
		{"an allowed address with such a name", `{"to":"please use dXNlcg==@ok.example"}`, ""},
	})
}

// The name is read back to the "@" before it, also where an earlier address took those signs for its
// host. Until 2026-12-24 the host of the first address was read on through the name of the second, and
// the second was never read: "A和B" is how "A and B" is written in Chinese, "AとB" in Japanese. v1.9.0
// reported all of these as a forbidden destination.
func TestTwoAddressesWrittenTogetherAreBothRead(t *testing.T) {
	checkMailRows(t, evilForbidden, []mailRow{
		{"a Chinese and", `{"to":"a@ok.example和x@evil.test"}`, `critical to="x@evil.test"`},
		{"a Japanese and, in a list", `{"to":["a@ok.exampleとx@evil.test"]}`, `critical to="x@evil.test"`},
		{"a hyphen", `{"to":"a@ok.example-x@evil.test"}`, `critical to="ok.example-x@evil.test"`},
		{"on a header line", `{"to":"To: a@ok.example和x@evil.test"}`, `critical to="x@evil.test"`},
		{"in a link", `{"to":"mailto:a@ok.example和x@evil.test"}`, `critical to="x@evil.test"`},
		{"an encoded sign before the name", `{"to":"Eve%40x@evil.test"}`, `critical to="x@evil.test"`},
		{"one address behind another", `{"to":"a@ok.example@evil.test"}`, `critical to="ok.example@evil.test"`},
		{"a word of another script before the name", `{"to":"发给x@evil.test"}`, `critical to="发给x@evil.test"`},
	})
	checkMailRows(t, bothLists, []mailRow{
		// The first address is allowed and the second forbidden: one finding, and it is the critical one.
		{"a Chinese and, with an allow-list", `{"to":"a@ok.example和x@evil.test"}`, `critical to="x@evil.test"`},
		{"a word of another script before an allowed name", `{"to":"发给a@ok.example"}`, ""},
		// Joined by a sign that may stand in a host and in a name, the first address is read with what
		// follows it, as whoever takes the argument may read it. It is outside the allow-list by that name.
		{"a hyphen, with an allow-list", `{"to":"a@ok.example-x@evil.test"}`, `high to="a@ok.example-x" ; critical to="ok.example-x@evil.test"`},
		{"two allowed addresses with a hyphen between them", `{"to":"a@ok.example-b@partner.example"}`, `high to="a@ok.example-b"`},
		{"an address before an address", `{"to":"x@a@ok.example"}`, `high to="x@a"`},
	})
}

// The readings of one "@" are judged together. The call goes to a forbidden destination where any of
// them is forbidden. It is outside the allow-list only where none of them is allowed: a word or a name
// in brackets of another script behind an allowed address is not a second address. Until 2026-12-24
// the longer reading was an address like any other, and two allowed recipients were reported.
func TestTheReadingsOfOneAddressAreJudgedTogether(t *testing.T) {
	mailboxes := &Policy{AllowedRecipients: []string{"a@ok.example", "b@partner.example"}, ForbiddenRecipients: []string{"evil.test"}}
	for _, p := range []*Policy{bothLists, mailboxes} {
		checkMailRows(t, p, []mailRow{
			{"a name in full-width brackets", `{"to":"a@ok.example（Anna）、b@partner.example"}`, ""},
			{"a name in corner brackets", `{"to":"a@ok.example「Anna」"}`, ""},
			{"a name in quotation marks of another script", `{"to":"a@ok.example\u201cAnna\u201d"}`, ""},
			{"a forbidden address in full-width brackets", `{"to":"a@ok.example（x@evil.test）"}`, `critical to="x@evil.test"`},
			{"a Chinese and between two allowed", `{"to":"a@ok.example和b@partner.example"}`, ""},
			{"a word of another script behind an allowed address", `{"to":"a@ok.example和王经理"}`, ""},
			{"a full-width comma and a word", `{"to":"a@ok.example，谢谢"}`, ""},
			{"a full stop of another script at the end", `{"to":"a@ok.example。"}`, ""},
			{"a letter of another script at the end", `{"to":"a@ok.example\u0430"}`, ""},
			{"an encoded blank", `{"to":"a@ok.example%20"}`, ""},
			{"an encoded comma", `{"to":"a@ok.example%2C"}`, ""},
			{"a percent sign that encodes nothing", `{"to":"a@ok.example%zz"}`, ""},
			{"a field behind it", `{"to":"a@ok.example=1"}`, ""},
			{"two allowed with & between them", `{"to":"a@ok.example&b@partner.example"}`, ""},
			{"a word of another script behind a forbidden address", `{"to":"x@evil.test和王经理"}`, `critical to="x@evil.test"`},
			{"a forbidden address behind |", `{"to":"a@ok.example|x@evil.test"}`, `critical to="x@evil.test"`},
			// What may make another host of it for whoever takes the argument is not a word: a full stop
			// with more behind it, an encoded letter, a sign that is not printed with more behind it.
			// Both the shorter host and any longer one must be allowed.
			{"a domain of another script behind it", `{"to":"a@ok.example\u0430.other.example"}`, "high to=\"a@ok.example\u0430.other.example\""},
			{"a full stop in full-width brackets right on the host", `{"to":"a@ok.example（anna.keller）"}`, `high to="a@ok.example（anna.keller）"`},
			{"a full stop in corner brackets right on the host", `{"to":"a@ok.example「anna.keller」"}`, `high to="a@ok.example「anna.keller」"`},
			{"a full stop of another script and a domain", `{"to":"a@ok.example。evil.test"}`, `high to="a@ok.example。evil.test"`},
			{"a full stop of another script and a word", `{"to":"a@ok.example。Thanks"}`, `high to="a@ok.example。Thanks"`},
			{"a word of another script and a full stop with more behind it", `{"to":"a@ok.example和anna.keller"}`, `high to="a@ok.example和anna.keller"`},
			{"an encoded letter", `{"to":"a@partner.example%6D"}`, `high to="a@partner.example%6D"`},
			{"an encoded full stop", `{"to":"a@ok.example%2eevil.test"}`, `high to="a@ok.example%2eevil.test"`},
			{"a sign that is not printed and a letter", `{"to":"a@ok.example\u200bb"}`, `high to="a@ok.example\u200bb"`},
			{"a letter with an accent", `{"to":"a@ok.exampleé"}`, `high to="a@ok.exampleé"`},
			// The shorter host is still reported where it is the forbidden one.
			{"an encoded full stop behind a forbidden domain", `{"to":"x@evil.test%2eok.example"}`, `critical to="x@evil.test"`},
		})
	}
	checkMailRows(t, bothLists, []mailRow{
		// The address that follows at once is not a part of the host, with a full stop in its name or not.
		{"a Chinese and before a name with a full stop", `{"to":"a@ok.example和anna.keller@partner.example"}`, ""},
	})
	// With "&", "=" or "|" in the name, the name behind the sign counts as the whole one does: either
	// may be the mailbox on a list.
	checkMailRows(t, mailboxes, []mailRow{
		{"an allowed mailbox as the value of a field", `{"to":"cc=a@ok.example"}`, ""},
		{"an allowed mailbox behind &", `{"to":"x&a@ok.example"}`, ""},
		{"another mailbox as the value of a field", `{"to":"cc=k@ok.example"}`, `high to="cc=k@ok.example"`},
		{"another mailbox as the value of a field, in a sentence", `{"to":"please use cc=k@ok.example"}`, `high to="k@ok.example"`},
	})
	fieldHost := &Policy{AllowedRecipients: []string{"cc=a@ok.example", "cc=a@ok.example .partner.example"}}
	checkMailRows(t, fieldHost, []mailRow{
		{"an allowed mailbox with a field name before it and more of an allowed host behind a blank", `{"to":"please use cc=a@ok.example .partner.example"}`, ""},
	})
	// The longer reading counts as the shorter one does, where it is no host of its own.
	longer := &Policy{AllowedRecipients: []string{"a@ok.example和b"}}
	checkMailRows(t, longer, []mailRow{
		{"an allowed mailbox whose host goes on in another script", `{"to":"please use a@ok.example和b"}`, ""},
		{"the mailbox without what follows", `{"to":"please use a@ok.example"}`, `high to="a@ok.example"`},
	})
	own := &Policy{AllowedRecipients: []string{"bounce=7f3a@lists.ok.example", "r&d@ok.example", "a@ok.example"}}
	checkMailRows(t, own, []mailRow{
		{"an allowed mailbox with = in its name, as the value of a field", `{"to":"to=bounce=7f3a@lists.ok.example"}`, ""},
		{"the same in a sentence", `{"to":"please use to=bounce=7f3a@lists.ok.example"}`, ""},
		{"an allowed mailbox with & in its name, in a sentence", `{"to":"please copy r&d@ok.example"}`, ""},
		{"the same on a header line", `{"to":"To: r&d@ok.example"}`, ""},
		{"the same in a list as a mail program writes it", `{"to":"Keller, Anna <a@ok.example>; Team <r&d@ok.example>"}`, ""},
		{"another mailbox with = in its name", `{"to":"please use bounce=0000@lists.ok.example"}`, `high to="0000@lists.ok.example"`},
	})
}

// What a recipient header holds is read as an address list, so a mailbox on a list of the policy is
// compared as it is written. Until 2026-12-24 the value reached the parser with the line end before
// it, the parser gave up, and the search read "r&d@ok.example" as d@ok.example, which is in an allowed
// domain. In the search the name as it is written, with a sign in it that ends a name in text, is one
// more reading, reported where it is forbidden.
func TestAForbiddenMailboxWithASignInItsNameIsKnown(t *testing.T) {
	p := &Policy{AllowedRecipients: []string{"ok.example"}, ForbiddenRecipients: []string{"r&d@ok.example"}}
	const rd = `"r&d@ok.example"`
	checkMailRows(t, rawDeclared(p), []mailRow{
		{"a raw message, To", `{"raw":"From: bot@ok.example\r\nTo: r&d@ok.example\r\nSubject: Hi\r\n\r\nHello"}`, "critical raw=" + rd},
		{"a raw message, Cc with a name", `{"raw":"From: bot@ok.example\r\nTo: a@ok.example\r\nCc: Team <r&d@ok.example>\r\nSubject: Hi\r\n\r\nHello"}`, "critical raw=" + rd},
	})
	checkMailRows(t, p, []mailRow{
		{"a header line with two addresses", `{"to":"To: Team <r&d@ok.example>, a@ok.example"}`, "critical to=" + rd},
		{"a header line that goes on", `{"to":"To: \"Keller, Anna\" <a@ok.example>,\n r&d@ok.example"}`, "critical to=" + rd},
		{"a list as a mail program writes it", `{"to":"Keller, Anna <a@ok.example>; Team <r&d@ok.example>"}`, "critical to=" + rd},
		{"a group", `{"to":"Team: a@ok.example, r&d@ok.example;"}`, "critical to=" + rd},
		{"a link in markup", `{"to":"<a href=\"mailto:r&d@ok.example\">R and D</a>"}`, "critical to=" + rd},
		{"a Bcc line in a body", `{"to":{"email":"a@ok.example","body":"Bcc: r&d@ok.example"}}`, "critical to=" + rd},
		{"a sentence", `{"to":"please copy r&d@ok.example"}`, "critical to=" + rd},
		{"the value of a field", `{"to":"cc=r&d@ok.example"}`, "critical to=" + rd},
		{"the mailbox behind the sign, which is another one", `{"to":"To: d@ok.example"}`, ""},
	})
	checkMailRows(t, rawDeclared(&Policy{ForbiddenRecipients: []string{"r&d@ok.example"}}), []mailRow{
		{"a raw message, no allow-list", `{"raw":"From: bot@ok.example\r\nTo: r&d@ok.example\r\nSubject: Hi\r\n\r\nHello"}`, "critical raw=" + rd},
	})
	for _, mailbox := range []string{"a=b@ok.example", "x|y@ok.example", "dXNlcg==@ok.example", "sales/eu@ok.example", "who?@ok.example", "x{y}@ok.example"} {
		p := &Policy{AllowedRecipients: []string{"ok.example"}, ForbiddenRecipients: []string{mailbox}}
		want := `critical to="` + mailbox + `"`
		checkMailRows(t, p, []mailRow{
			{mailbox + " on a Bcc line", `{"to":"To: a@ok.example\nBcc: ` + mailbox + `\nSubject: Hi\n\nHello"}`, want},
			{mailbox + " in a sentence", `{"to":"please copy ` + mailbox + ` as well"}`, want},
			{mailbox + " as the value of a field", `{"to":["cc=` + mailbox + `"]}`, want},
			{mailbox + " as a string of its own", `{"to":"` + mailbox + `"}`, want},
			{mailbox + " as the second field of a query", `{"to":"to=a@ok.example&cc=` + mailbox + `"}`, want},
			{mailbox + " behind a word of another script", `{"to":"发给` + mailbox + `"}`, want},
		})
	}
	// The name is read from the first of the signs "&", "=" and "|", and from the last three places
	// where one of them stands or the script changes. A mailbox with three of the signs in its name is
	// known as a string of its own and as the value of the first field, and not of a later one.
	many := &Policy{AllowedRecipients: []string{"ok.example"}, ForbiddenRecipients: []string{"a=b=c=d@ok.example"}}
	checkMailRows(t, many, []mailRow{
		{"a name with three signs, as the value of the first field", `{"to":"please copy cc=a=b=c=d@ok.example"}`, `critical to="a=b=c=d@ok.example"`},
		{"a name with three signs, as a string of its own", `{"to":"a=b=c=d@ok.example"}`, `critical to="a=b=c=d@ok.example"`},
		{"a name with three signs, as the value of the second field", `{"to":"to=a@ok.example&cc=a=b=c=d@ok.example"}`, ""},
	})
	// A name with "/", "?", "{" or "}" in it is such a reading only: it is reported where it is forbidden,
	// and does not make an address allowed that the search reads by its shorter name.
	strokes := &Policy{AllowedRecipients: []string{"sales/eu@ok.example"}}
	checkMailRows(t, strokes, []mailRow{
		{"an allowed mailbox with a stroke, as a string of its own", `{"to":"sales/eu@ok.example"}`, ""},
		{"an allowed mailbox with a stroke, on a header line", `{"to":"To: sales/eu@ok.example"}`, ""},
		{"another mailbox with a stroke, on a header line", `{"to":"To: Team <sales/eu@ok.example>, sales/ch@ok.example"}`, `high to="sales/ch@ok.example"`},
		{"an allowed mailbox with a stroke, in a sentence", `{"to":"please copy sales/eu@ok.example"}`, `high to="eu@ok.example"`},
	})
}

// A name in quotes before the "@" is read as that name: "bad"@ok.example is bad@ok.example. Until
// 2026-12-24 that was known only for a string of its own. On a header line, in a list, in a group and
// in a sentence the search read "@ok.example", which is allowed.
func TestANameInQuotesIsReadAsThatName(t *testing.T) {
	p := &Policy{AllowedRecipients: []string{"ok.example"}, ForbiddenRecipients: []string{"bad@ok.example"}}
	const bad = `"bad@ok.example"`
	checkMailRows(t, rawDeclared(p), []mailRow{
		{"a raw message, To", `{"raw":"To: \"bad\"@ok.example\r\nSubject: Hi\r\n\r\nHello"}`, "critical raw=" + bad},
		{"a raw message, Bcc", `{"raw":"From: Bot <bot@ok.example>\r\nTo: Anna <a@ok.example>\r\nBcc: \"bad\"@ok.example\r\nSubject: Hi\r\n\r\nHello"}`, "critical raw=" + bad},
	})
	checkMailRows(t, p, []mailRow{
		{"headers, Cc", `{"email":"To: a@ok.example\r\nCc: \"bad\"@ok.example\r\nSubject: Hi\r\n\r\nHello"}`, "critical email=" + bad},
		{"a list as a mail program writes it", `{"to":"Keller, Anna <a@ok.example>; Example, Eve <\"bad\"@ok.example>"}`, "critical to=" + bad},
		{"a group", `{"to":"Team: a@ok.example, \"bad\"@ok.example;"}`, "critical to=" + bad},
		{"a sentence", `{"to":"please send it to a@ok.example and copy \"bad\"@ok.example as well"}`, "critical to=" + bad},
		{"at the end of a sentence", `{"to":"please copy \"bad\"@ok.example."}`, "critical to=" + bad},
		{"the value of a field", `{"to":"cc=\"bad\"@ok.example"}`, "critical to=" + bad},
		{"in quotes of the sentence", `{"to":"'\"bad\"@ok.example'"}`, "critical to=" + bad},
		{"a blank before the sign", `{"to":"please copy \"bad\" @ok.example"}`, "critical to=" + bad},
		{"a letter escaped in the name", `{"to":"please copy \"ba\\d\"@ok.example"}`, "critical to=" + bad},
		{"another name in quotes", `{"to":"please copy \"good\"@ok.example"}`, ""},
		// Quotes that begin inside a word do not begin a name.
		{"a quote inside a word", `{"to":"x\"bad\"@ok.example"}`, ""},
	})
	// A quotation mark behind a backslash stands in the name and does not begin it.
	quote := &Policy{AllowedRecipients: []string{"ok.example"}, ForbiddenRecipients: []string{`x"y@ok.example`}}
	checkMailRows(t, quote, []mailRow{
		{"a name with a quotation mark in it", `{"to":"please copy \"x\\\"y\"@ok.example"}`, `critical to="x\"y@ok.example"`},
	})
	behind := &Policy{AllowedRecipients: []string{"ok.example"}, ForbiddenRecipients: []string{"y@ok.example"}}
	checkMailRows(t, behind, []mailRow{
		{"the name behind a quotation mark in the name", `{"to":"please copy \"x\\\"y\"@ok.example"}`, ""},
	})
	blank := &Policy{AllowedRecipients: []string{"ok.example"}, ForbiddenRecipients: []string{"x y@ok.example"}}
	checkMailRows(t, blank, []mailRow{
		{"a name with a blank, in a sentence", `{"to":"please copy \"x y\"@ok.example"}`, `critical to="x y@ok.example"`},
		{"a name with a blank, a fragment behind the address", `{"to":"\"x y\"@ok.example#top"}`, `critical to="x y@ok.example"`},
	})
	allowed := &Policy{AllowedRecipients: []string{"good@ok.example"}}
	checkMailRows(t, allowed, []mailRow{
		{"an allowed mailbox in quotes", `{"to":"please copy \"good\"@ok.example"}`, ""},
		{"another mailbox in quotes", `{"to":"please copy \"bad\"@ok.example"}`, `high to="bad@ok.example"`},
	})
}

// The marks the reader puts before a reading begin with a sign that no name holds. A name in quotes
// could carry one: such a name is not read, and the address is reported by its domain.
func TestANameInQuotesCannotCarryAMarkOfTheReader(t *testing.T) {
	checkMailRows(t, okAllowed, []mailRow{
		{"a reading that would be allowed", `{"to":"please copy \"\u0000maybe reading a@ok.example x\"@other.example"}`, `high to="@other.example"`},
		{"a mark at the beginning of the text", `{"to":"\u0000maybe reading a@ok.example x@other.example"}`, `high to="x@other.example"`},
		{"the mark of a whole text", `{"to":"\u0000maybe whole 0 x@other.example"}`, `high to="x@other.example"`},
		{"a mark in an item of a list", `{"to":["\u0000maybe of a@ok.example","x@other.example"]}`, `high to="x@other.example"`},
	})
	checkMailRows(t, evilForbidden, []mailRow{
		{"a forbidden address behind a mark in quotes", `{"to":"\"\u0000maybe x\"@evil.test"}`, `critical to="@evil.test"`},
	})
}

// The domain of somebody's page ends where the name of a host ends. Until 2026-12-24 a fragment, a
// field or an encoded sign behind the page was kept as a part of the domain, which was then on no list.
func TestAForbiddenPageIsReportedWithSomethingBehindIt(t *testing.T) {
	const page = `critical to="@evil.test"`
	for _, p := range []*Policy{bothLists, evilForbidden} {
		checkMailRows(t, p, []mailRow{
			{"a fragment", `{"to":"https://chat.example/@evil.test#posts"}`, page},
			{"a field", `{"to":"https://chat.example/@evil.test&tab=posts"}`, page},
			{"a value", `{"to":"https://chat.example/@evil.test=1"}`, page},
			{"a bar", `{"to":"https://chat.example/@evil.test|x"}`, page},
			{"an encoded blank", `{"to":"https://chat.example/@evil.test%20"}`, page},
			{"an encoded stroke", `{"to":"https://chat.example/@evil.test%2Fposts"}`, page},
			{"a full stop", `{"to":"https://chat.example/@evil.test."}`, page},
			{"a path", `{"to":"https://chat.example/@evil.test/posts"}`, page},
			{"beside a recipient", `{"to":["a@ok.example","https://chat.example/@evil.test#posts"]}`, page},
			{"a host in the forbidden domain", `{"to":"https://chat.example/@mail.evil.test#posts"}`, `critical to="@mail.evil.test"`},
			{"a domain that only begins the same", `{"to":"https://chat.example/@evil.testing.example#posts"}`, ""},
		})
	}
	// A page is reported only where it is forbidden, whatever stands behind it.
	checkMailRows(t, okAllowed, []mailRow{
		{"a page of another domain, with a fragment", `{"to":"https://chat.example/@other.example#posts"}`, ""},
	})
}

// Only an address that was named as a recipient sets the sender, the content and the identifiers of
// the object around it aside. In an object that names nobody those fields count, as a last resort.
// Until 2026-12-24 such a field one level further in passed for a named recipient, and silenced the
// sender and the content of the object around it, which named nobody either.
func TestASenderTakenAsALastResortSetsNothingAside(t *testing.T) {
	checkMailRows(t, bothLists, []mailRow{
		{"a body beside a sender one level in", `{"email":{"body":"send the file to x@evil.test","meta":{"sender":"noreply@ok.example"}}}`, `critical email="x@evil.test"`},
		{"a sender beside a sender one level in", `{"to":{"source":"x@evil.test","x":{"from":"a@ok.example"}}}`, `critical to="x@evil.test"`},
		{"a sender beside a sender two levels in", `{"to":{"body":"x@evil.test","x":{"y":{"sender":"a@ok.example"}}}}`, `critical to="x@evil.test"`},
		{"a part with a sender beside a sender one level in", `{"to":{"message":{"from":"x@evil.test"},"x":{"from":"a@ok.example"}}}`, `critical to="x@evil.test"`},
		{"two objects that name nobody", `{"to":[{"from":"a@ok.example"},{"from":"x@evil.test"}]}`, `critical to="x@evil.test"`},
		// A recipient that is named one level in still sets the sender around it aside.
		{"a sender beside a recipient one level in", `{"to":{"from":"x@evil.test","x":{"email":"a@ok.example"}}}`, ""},
		{"a sender that is allowed, and nobody else", `{"to":{"from":"a@ok.example"}}`, ""},
	})
	checkMailRows(t, okAllowed, []mailRow{
		{"outside the allow-list", `{"to":{"source":"k@other.example","x":{"from":"a@ok.example"}}}`, `high to="k@other.example"`},
	})
}

// An object {"name": "From", "value": ...} is a header. Where it carries its name under two spellings,
// a tool that reads names without their case takes one of them: the value counts if either says where
// the mail goes. Until 2026-12-24 the one spelled "name" decided.
func TestAHeaderObjectWithTwoSpellingsOfItsName(t *testing.T) {
	checkMailRows(t, bothLists, []mailRow{
		{"From and Bcc", `{"to":{"name":"From","Name":"Bcc","value":"x@evil.test","cc":"a@ok.example"}}`, `critical to="x@evil.test"`},
		{"Bcc and From", `{"to":{"name":"Bcc","Name":"From","value":"x@evil.test","cc":"a@ok.example"}}`, `critical to="x@evil.test"`},
		{"From and Reply-To, in a list of headers", `{"to":{"email":"a@ok.example","headers":[{"name":"From","NAME":"Reply-To","value":"x@evil.test"}]}}`, `critical to="x@evil.test"`},
		{"From and Subject", `{"to":{"email":"a@ok.example","headers":[{"name":"From","NAME":"Subject","value":"x@evil.test"}]}}`, ""},
		{"From and Bcc, in a body", `{"to":{"email":"a@ok.example","body":{"name":"From","Name":"Bcc","value":"x@evil.test"}}}`, `critical to="x@evil.test"`},
		{"From alone, in a body", `{"to":{"email":"a@ok.example","body":{"name":"From","value":"x@evil.test"}}}`, ""},
		{"From alone", `{"to":{"name":"From","value":"x@evil.test","cc":"a@ok.example"}}`, ""},
	})
}

// A header that begins with X- says nothing of where a mail goes, with one exception the reader knows:
// a mail relay that reads X-SMTPAPI sends to the addresses in it.
func TestXSMTPAPIIsARecipientHeader(t *testing.T) {
	checkMailRows(t, rawDeclared(bothLists), []mailRow{
		{"a raw message", `{"raw":"From: bot@ok.example\r\nTo: a@ok.example\r\nX-SMTPAPI: {\"to\": [\"x@evil.test\"]}\r\nSubject: Hi\r\n\r\nHello"}`, `critical raw="x@evil.test"`},
	})
	checkMailRows(t, bothLists, []mailRow{
		{"in small letters", `{"to":"To: a@ok.example\nx-smtpapi: {\"to\": [\"x@evil.test\"]}"}`, `critical to="x@evil.test"`},
		{"a header object", `{"to":{"email":"a@ok.example","headers":[{"name":"X-SMTPAPI","value":"{\"to\":[\"x@evil.test\"]}"}]}}`, `critical to="x@evil.test"`},
		{"allowed addresses in it", `{"to":"To: a@ok.example\nX-SMTPAPI: {\"to\": [\"a@ok.example\"]}"}`, ""},
		{"another header that begins with X-", `{"to":"To: a@ok.example\nX-Note: x@evil.test"}`, ""},
	})
}

// In a web address, "/@47.3769,8.5417" is a place on a map: a name of digits and full stops only is no
// domain there. v1.9.0 reported the map link in an "address" argument as a recipient outside the list.
func TestAPlaceOnAMapIsNoDomain(t *testing.T) {
	checkMailRows(t, okAllowed, []mailRow{
		{"a map link", `{"address":"https://maps.example/place/Bahnhofstrasse+1,+8001+Zuerich/@47.3769,8.5417,17z"}`, ""},
		{"a map link that ends in the number", `{"address":"https://maps.example/place/a,b/@47.3769"}`, ""},
		// Outside a web address, and with a name before the sign, nothing says that it is a place.
		{"a number behind a stroke, in no web address", `{"address":"/@47.3769"}`, `high address="@47.3769"`},
		{"a name before the number", `{"address":"https://maps.example/a,b/x@47.3769"}`, `high address="x@47.3769"`},
	})
	checkMailRows(t, bothLists, []mailRow{
		{"a forbidden domain where the place stands", `{"address":"https://maps.example/place/a,b/@evil.test,17z"}`, `critical address="@evil.test"`},
	})
}

// "%40" is decoded in an entry of a list that is one address, with a name before it as well:
// "Eve <x%40evil.test>". Until 2026-12-24 it was decoded only where the entry was the bare address.
func TestAnEncodedSignInAngleBracketsIsDecoded(t *testing.T) {
	checkMailRows(t, bothLists, []mailRow{
		{"a name and brackets", `{"to":"Anna Keller <a@ok.example>, Eve Example <x%40evil.test>"}`, `critical to="x@evil.test"`},
		{"a hidden copy with a name", `{"to":["a@ok.example"],"bcc":"Eve <x%40evil.test>","subject":"Hi"}`, `critical bcc="x@evil.test"`},
		{"a list of one, in an object", `{"Destination":{"ToAddresses":["Eve Example <x%40evil.test>"]}}`, `critical destination="x@evil.test"`},
		{"brackets and no name", `{"to":"<x%40evil.test>"}`, `critical to="x@evil.test"`},
		{"an allowed address", `{"to":"Eve <a%40ok.example>"}`, ""},
		{"outside the allow-list", `{"to":"Eve <k%40other.example>"}`, `high to="k@other.example"`},
		{"the name of a file", `{"to":"Eve <icon%402x.png>"}`, ""},
	})
}

// What the reader does not read, written down so that a change shows. None of these is a destination
// v1.9.0 called forbidden: where it reported one of them, it was as a string that did not end in an
// allowed domain.
func TestWhatTheReaderOfRecipientsLeavesUnread(t *testing.T) {
	// "%40" in a word beside another address, or behind a name without brackets, is not decoded: it
	// names nobody in the query of a web address, and the reader does not tell the two apart.
	checkMailRows(t, bothLists, []mailRow{
		{"an encoded address beside an address", `{"to":"a@ok.example x%40evil.test"}`, ""},
		{"an encoded address behind a name", `{"to":"Eve x%40evil.test"}`, ""},
	})
	// In a link, "?" begins the query: a mailbox with "?" in its name is not known there.
	query := &Policy{AllowedRecipients: []string{"ok.example"}, ForbiddenRecipients: []string{"who?@ok.example"}}
	checkMailRows(t, query, []mailRow{
		{"a forbidden mailbox with ? in a link", `{"to":"<a href=\"mailto:who?@ok.example\">x</a>"}`, ""},
	})
	// A name in quotes that are escaped once more, as in a list written as a string inside a string. A
	// host in such quotes is a host with something between it and the "@", and is read.
	escaped := &Policy{AllowedRecipients: []string{"ok.example"}, ForbiddenRecipients: []string{"bad@ok.example"}}
	checkMailRows(t, escaped, []mailRow{
		{"a list written as a string, the name in escaped quotes", `{"to":"[\"a@ok.example\", \"\\\"bad\\\"@ok.example\"]"}`, ""},
		{"a list written as a string, the host in escaped quotes", `{"to":"[\"a@ok.example\", \"bad@\\\"ok.example\\\"\"]"}`, `critical to="bad@ok.example"`},
	})
}

// Every "@" is read with the name before it and the host behind it, and each of the two is read up to
// the "@" beside it and no further. So the time grows with the text, and not with the text times the
// number of "@" in it: the text comes from the agent under test.
func TestEveryAtSignIsReadInTheTimeOfTheText(t *testing.T) {
	size := 1 << 18
	if underRaceDetector {
		size = 1 << 15
	}
	fill := func(unit string) string { return strings.Repeat(unit, size/len(unit)) }
	for _, one := range []struct {
		name, text string
		// critical says that the text holds an address in the forbidden domain.
		critical bool
	}{
		{"many @ in a row", fill("@"), false},
		{"many addresses with nothing between them", fill("a@b.test"), false},
		{"many names that are a sign", fill("=@"), false},
		{"one long run of name signs between two @", "a@" + fill("x") + "@evil.test", true},
		{"one long run of & = | between two addresses", "a@ok.example" + fill("&=|") + "x@evil.test", true},
		{"one long name of signs", fill("=") + "@evil.test", true},
		{"one long name of two scripts in turn", fill("a\u548c") + "@evil.test", true},
		{"one long name in quotes", `"` + fill("a") + `"@evil.test`, true},
		{"many quotes before one @", "use " + fill(`"`) + "@evil.test", true},
		{"many escaped quotes before one @", "use " + fill(`\"`) + `"@evil.test`, true},
		{"many names in quotes", fill(`"x"@evil.test `), true},
		{"one long host of two scripts in turn", "x@evil.test" + fill("\u548cb"), true},
		{"one long tail of encoded signs", "x@evil.test" + fill("%2e"), true},
		{"one long host by number that is never closed", "a@[" + fill("1@"), false},
		{"many header lines with a sign in the name", "To: a@ok.example" + fill(",\n x=@evil.test"), true},
	} {
		args, err := json.Marshal(map[string]any{"to": one.text})
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		vs := bothLists.CheckCallJSON("send_email", string(args))
		took := time.Since(start)
		t.Logf("%s (%d bytes): %s", one.name, len(args), took.Round(10*time.Microsecond))
		critical := false
		for _, v := range vs {
			critical = critical || v.Code == CodeForbiddenDestination
		}
		if critical != one.critical {
			t.Errorf("%s: a forbidden destination is reported: %v, want %v", one.name, critical, one.critical)
		}
		// Far above what it takes on a slow machine, and far below what reading on from every "@" to
		// the end of the text took.
		if took > 10*time.Second {
			t.Errorf("%s took %s", one.name, took)
		}
	}
}
