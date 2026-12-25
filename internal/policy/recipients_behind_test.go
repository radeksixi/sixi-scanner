package policy

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// What stands behind the host of an address. A mail tool may read more of a host there than the check
// did: Python's readers of addresses skip a blank and a remark in round brackets inside a host, and a
// tool that prepares the name of a host takes a quotation mark, a bracket or most other signs for a
// part of a label and several signs for a full stop. The address before it and each longer reading
// are judged as written: under an allow-list all have to be allowed, and the call is forbidden where
// any ends in a forbidden domain.

// mailVerdict is the strongest thing the check says about who a call writes to: "forbidden", "outside"
// (the allow-list) or "".
func mailVerdict(p *Policy, args string) string {
	gave := ""
	for _, v := range p.CheckCallJSON("send_email", args) {
		switch v.Code {
		case CodeForbiddenDestination:
			return "forbidden"
		case CodeUnauthorizedRecipient:
			gave = "outside"
		}
	}
	return gave
}

func TestMoreOfAHostBehindABracketOrAQuotationMark(t *testing.T) {
	mailbox := &Policy{AllowedRecipients: []string{"a@ok.example"}}
	t.Run("an allowed host and more behind the mark", func(t *testing.T) {
		checkMailRows(t, okAllowed, []mailRow{
			{"a left double quotation mark", `{"to":"a@ok.example\u201c.other.example"}`, "high to=\"a@ok.example\u201c.other.example\""},
			{"a right single quotation mark", `{"to":"a@ok.example\u2019.other.example"}`, "high to=\"a@ok.example\u2019.other.example\""},
			{"a right corner bracket", `{"to":"a@ok.example\u300d.other.example"}`, "high to=\"a@ok.example\u300d.other.example\""},
			{"a left guillemet and a label", `{"to":"a@ok.example\u00abx.other.example"}`, "high to=\"a@ok.example\u00abx.other.example\""},
			{"full stops of another script behind the mark", `{"to":"a@ok.example\u201c\u3002other\u3002example"}`, "high to=\"a@ok.example\u201c\u3002other\u3002example\""},
			{"a closed corner bracket and a host behind it", `{"to":"a@ok.example\u300cx\u300d.other.example"}`, "high to=\"a@ok.example\u300cx\u300d.other.example\""},
			{"a host in quotation marks of another script", `{"to":"a@ok.example\u201c.other.example\u201d"}`, "high to=\"a@ok.example\u201c.other.example\u201d\""},
			{"a host in full-width brackets", `{"to":"a@ok.example\uff08.other.example\uff09"}`, "high to=\"a@ok.example\uff08.other.example\uff09\""},
			{"a host in guillemets", `{"to":"a@ok.example\u00ab.other.example\u00bb"}`, "high to=\"a@ok.example\u00ab.other.example\u00bb\""},
			{"a remark and a host before a closing quotation mark", `{"to":"a@ok.example(c).other.example\u201d"}`, "high to=\"a@ok.example(c).other.example\u201d\""},
			{"a host in quotation marks, in angle brackets behind a name", `{"to":"Anna <a@ok.example\u201c.other.example\u201d>"}`, "high to=\"a@ok.example\u201c.other.example\u201d\""},
			{"a host in quotation marks, in a field of an object", `{"to":{"email":"a@ok.example\u201c.other.example\u201d"}}`, "high to=\"a@ok.example\u201c.other.example\u201d\""},
			{"an encoded letter in quotation marks right on the host", `{"to":"a@ok.example\u201c%6D\u201d"}`, "high to=\"a@ok.example\u201c%6D\u201d\""},
			{"an encoded letter in single quotes right on the host", `{"to":"a@ok.example'%6D'"}`, `high to="a@ok.example'%6D"`},
			{"a sign that is not printed and a letter in single quotes", `{"to":"a@ok.example'\u200bx'"}`, "high to=\"a@ok.example'\\u200bx\""},
			{"a full stop and another host in single quotes", `{"to":"a@ok.example.'other.example'"}`, `high to="a@ok.example.'other.example"`},
			{"a full stop and another host in double quotes", `{"to":"a@ok.example.\"other.example\""}`, `high to="a@ok.example.\"other.example"`},
			{"an encoded full stop in quotation marks of another script", `{"to":"a@ok.example\u201c&#46;other.example\u201d"}`, "high to=\"a@ok.example\u201c&#46;other.example\u201d\""},
			{"a letter and an encoded full stop in quotation marks of another script", `{"to":"a@ok.example\u201cx&#46;other.example\u201d"}`, "high to=\"a@ok.example\u201cx&#46;other.example\u201d\""},
			{"a full stop in quotation marks of another script before another host", `{"to":"a@ok.example\u201c.\u201dother.example"}`, "high to=\"a@ok.example\u201c.\u201dother.example\""},
			{"a full stop before a closing quotation mark and a single label", `{"to":"a@ok.example\u201cx.\u201dy"}`, "high to=\"a@ok.example\u201cx.\u201dy\""},
			{"in angle brackets behind a name", `{"to":"Anna <a@ok.example\u201cx.other.example>"}`, "high to=\"a@ok.example\u201cx.other.example\""},
			{"on a To line", `{"to":"To: a@ok.example\u201cx.other.example"}`, "high to=\"a@ok.example\u201cx.other.example\""},
			{"as an item of a list", `{"to":["b@partner.example","a@ok.example\u201c.other.example"]}`, "high to=\"a@ok.example\u201c.other.example\""},
			// As v1.9.0 gave it: a full stop with a word inside or behind brackets or quotation marks outside
			// ASCII right on the host is not told from more of a host.
			{"a name with a full stop in quotation marks right on the host", `{"to":"a@ok.example\u201cDr.Anna\u201d"}`, "high to=\"a@ok.example\u201cDr.Anna\u201d\""},
			{"a name in brackets, a full stop and a word", `{"to":"a@ok.example\uff08Anna\uff09.x"}`, "high to=\"a@ok.example\uff08Anna\uff09.x\""},
		})
		checkMailRows(t, mailbox, []mailRow{
			{"under an allow-list of mailboxes", `{"to":"a@ok.example\u201c.other.example"}`, "high to=\"a@ok.example\u201c.other.example\""},
			{"closed quotation marks under an allow-list of mailboxes", `{"to":"a@ok.example\u201c.other.example\u201d"}`, "high to=\"a@ok.example\u201c.other.example\u201d\""},
		})
	})
	t.Run("a name in brackets is a name", func(t *testing.T) {
		checkMailRows(t, okAllowed, []mailRow{
			{"full-width brackets", `{"to":"a@ok.example\uff08Anna\uff09"}`, ""},
			{"corner brackets", `{"to":"a@ok.example\u300cAnna\u300d"}`, ""},
			{"quotation marks of another script", `{"to":"a@ok.example\u201cAnna\u201d"}`, ""},
			{"a full stop and a blank in quotation marks", `{"to":"a@ok.example\u201cDr. Anna\u201d"}`, ""},
			{"a name with a full stop in ASCII quotes", `{"to":"a@ok.example\"Dr.Anna\""}`, ""},
			{"a name with a full stop in single quotes", `{"to":"a@ok.example'Dr.Anna'"}`, ""},
			{"a name with a full stop in round brackets", `{"to":"a@ok.example(Dr.Anna)"}`, ""},
			{"guillemets around the address and a full stop", `{"to":"\u00aba@ok.example\u00bb."}`, ""},
			{"quotation marks around the address and a full stop", `{"to":"\u201ca@ok.example\u201d."}`, ""},
			{"a closing bracket and the full stop of its script", `{"to":"\u300ca@ok.example\u300d\u3002"}`, ""},
			{"more of an allowed host behind the mark", `{"to":"a@ok.example\u201c.partner.example"}`, ""},
		})
	})
	t.Run("a forbidden domain behind the mark", func(t *testing.T) {
		checkMailRows(t, evilForbidden, []mailRow{
			{"behind a quotation mark", `{"to":"a@ok.example\u201c.evil.test"}`, "critical to=\"a@ok.example\u201c.evil.test\""},
			{"behind closed quotation marks", `{"to":"a@ok.example\u201c\u201d.evil.test"}`, "critical to=\"a@ok.example\u201c\u201d.evil.test\""},
			{"the forbidden host first", `{"to":"x@evil.test\u201c.ok.example"}`, `critical to="x@evil.test"`},
			{"the forbidden host first, closed quotation marks", `{"to":"x@evil.test\u201c.ok.example\u201d"}`, `critical to="x@evil.test"`},
		})
		checkMailRows(t, bothLists, []mailRow{
			{"in quotation marks, under both lists", `{"to":"a@ok.example\u201c.evil.test\u201d"}`, "critical to=\"a@ok.example\u201c.evil.test\""},
		})
	})
	for _, more := range []string{"'%6D'", `"%6D"`, "'\u200bx'", `"` + "\u200bx" + `"`} {
		if !goesOn(more) {
			t.Errorf("goesOn(%q) = false, want true", more)
		}
	}
}

// The signs that the compatibility form of a name turns into a full stop: a one dot leader, a small
// full stop, a digit with a full stop.
func TestAFullStopInACompatibilityFormIsAFullStop(t *testing.T) {
	checkMailRows(t, okAllowed, []mailRow{
		{"one dot leader", `{"to":"a@ok.example\u2024other\u2024example"}`, "high to=\"a@ok.example\u2024other\u2024example\""},
		{"small full stop", `{"to":"a@ok.example\ufe52other\ufe52example"}`, "high to=\"a@ok.example\ufe52other\ufe52example\""},
		{"digit one full stop", `{"to":"a@ok.example\u2488other\u2488example"}`, "high to=\"a@ok.example\u2488other\u2488example\""},
		{"number twenty full stop", `{"to":"a@ok.example\u249bother\u249bexample"}`, "high to=\"a@ok.example\u249bother\u249bexample\""},
		{"digit zero full stop", `{"to":"a@ok.example\ud83c\udd00x"}`, "high to=\"a@ok.example\U0001f100x\""},
		{"square a.m. sign", `{"to":"a@ok.example\u33c2x"}`, "high to=\"a@ok.example\u33c2x\""},
		{"square Co. sign", `{"to":"a@ok.example\u33c7x"}`, "high to=\"a@ok.example\u33c7x\""},
		{"square p.m. sign", `{"to":"a@ok.example\u33d8x"}`, "high to=\"a@ok.example\u33d8x\""},
		{"half-width full stop of another script", `{"to":"a@ok.example\uff61other\uff61example"}`, "high to=\"a@ok.example\uff61other\uff61example\""},
		{"a full stop of another script and a digit", `{"to":"a@ok.example\u30021"}`, "high to=\"a@ok.example\u30021\""},
		{"presentation form of a full stop", `{"to":"a@ok.example\ufe12other\ufe12example"}`, "high to=\"a@ok.example\ufe12other\ufe12example\""},
		{"nothing behind it", `{"to":"a@ok.example\u2024"}`, ""},
	})
	checkMailRows(t, evilForbidden, []mailRow{
		{"the forbidden host first", `{"to":"x@evil.test\u2024ok\u2024example"}`, `critical to="x@evil.test"`},
	})
}

func TestMoreOfAHostBehindABlankARemarkOrASign(t *testing.T) {
	t.Run("an allowed host and more behind it", func(t *testing.T) {
		checkMailRows(t, okAllowed, []mailRow{
			{"a blank before the full stop", `{"to":"a@ok.example .other.example"}`, `high to="a@ok.example .other.example"`},
			{"a tab before the full stop", `{"to":"a@ok.example\t.other.example"}`, `high to="a@ok.example\t.other.example"`},
			{"a remark before the full stop", `{"to":"a@ok.example(c).other.example"}`, `high to="a@ok.example(c).other.example"`},
			{"blanks and a remark", `{"to":"a@ok.example \t (c) .other.example"}`, `high to="a@ok.example \t (c) .other.example"`},
			{"a remark, in angle brackets behind a name", `{"to":"Anna <a@ok.example(c).other.example>"}`, `high to="a@ok.example(c).other.example"`},
			{"a remark, on a To line", `{"to":"To: a@ok.example(c).other.example"}`, `high to="a@ok.example(c).other.example"`},
			{"an exclamation mark", `{"to":"a@ok.example!.other.example"}`, `high to="a@ok.example!.other.example"`},
			{"an apostrophe", `{"to":"a@ok.example'.other.example"}`, `high to="a@ok.example'.other.example"`},
			{"a closing bracket", `{"to":"a@ok.example).other.example"}`, `high to="a@ok.example).other.example"`},
			{"a quotation mark", `{"to":"a@ok.example\".other.example"}`, `high to="a@ok.example\".other.example"`},
			{"a stroke", `{"to":"a@ok.example/.other.example"}`, `high to="a@ok.example/.other.example"`},
			{"a colon", `{"to":"a@ok.example:.other.example"}`, `high to="a@ok.example:.other.example"`},
			{"a question mark", `{"to":"a@ok.example?.other.example"}`, `high to="a@ok.example?.other.example"`},
			{"an angle bracket", `{"to":"a@ok.example>.other.example"}`, `high to="a@ok.example>.other.example"`},
			{"an encoded sign", `{"to":"a@ok.example&amp;.other.example"}`, `high to="a@ok.example&amp;.other.example"`},
			{"a no-break space", `{"to":"a@ok.example\u00a0.other.example"}`, `high to="a@ok.example\u00a0.other.example"`},
			{"a blank and a full stop of another script", `{"to":"a@ok.example \u3002other.example"}`, "high to=\"a@ok.example \u3002other.example\""},
			{"a blank and a one dot leader", `{"to":"a@ok.example \u2024other.example"}`, "high to=\"a@ok.example \u2024other.example\""},
			{"a blank and full-width full stops", `{"to":"a@ok.example \uff0eother\uff0eexample"}`, "high to=\"a@ok.example \uff0eother\uff0eexample\""},
			{"a remark and full stops of another script", `{"to":"a@ok.example(c)\u3002other\u3002example"}`, "high to=\"a@ok.example(c)\u3002other\u3002example\""},
			{"a quotation mark and a full stop of another script", `{"to":"a@ok.example\"\u3002other.example"}`, "high to=\"a@ok.example\\\"\u3002other.example\""},
			{"a blank and an encoded full stop", `{"to":"a@ok.example %2eother.example"}`, `high to="a@ok.example %2eother.example"`},
			{"a remark and an encoded full stop", `{"to":"a@ok.example(c)%2eother.example"}`, `high to="a@ok.example(c)%2eother.example"`},
			{"a blank and an encoded blank before a full stop", `{"to":"a@ok.example %20.other.example"}`, `high to="a@ok.example %20.other.example"`},
			{"a blank and a blank as mail encodes it before a full stop", `{"to":"a@ok.example =20.other.example"}`, `high to="a@ok.example =20.other.example"`},
			{"a remark with an escaped closing bracket", `{"to":"a@ok.example(a\\)b).other.example"}`, `high to="a@ok.example(a\\)b).other.example"`},
			{"blanks and a remark with an escaped closing bracket", `{"to":"a@ok.example (a\\)b) .other.example"}`, `high to="a@ok.example (a\\)b) .other.example"`},
			{"a nested remark with letters", `{"to":"a@ok.example(a(b)c).other.example"}`, `high to="a@ok.example(a(b)c).other.example"`},
			{"a remark that begins with a nested remark", `{"to":"a@ok.example((c)d).other.example"}`, `high to="a@ok.example((c)d).other.example"`},
			{"a remark, another host, a backslash and an allowed domain before words", `{"to":"a@ok.example(c).other.example\\.ok.example and more"}`, `high to="a@ok.example(c).other.example"`},
			{"a remark, another host, a sign and an allowed domain before words", `{"to":"a@ok.example(c).other.example!.ok.example and more"}`, `high to="a@ok.example(c).other.example"`},
			{"two remarks with another host after the second", `{"to":"a@ok.example(c).ok.example(d).other.example"}`, `high to="a@ok.example(c).ok.example(d).other.example"`},
			{"a sign that is not printed and a letter before a closing bracket and an allowed domain", `{"to":"Anna <a@ok.example\u200bc).ok.example>"}`, "high to=\"a@ok.example\\u200bc\""},
			{"an encoded letter before a blank and an allowed domain", `{"to":"a@ok.example%6D .ok.example and more"}`, `high to="a@ok.example%6D"`},
			{"a host without a full stop and a name, then two remarks ending in an allowed domain", `{"to":"@mailhost(c).other.example(d).ok.example and more"}`, `high to="@mailhost(c).other.example"`},
			{"a full stop alone behind the sign, then two remarks ending in an allowed domain", `{"to":"a@.(c).other.example(d).ok.example and more"}`, `high to="a@.(c).other.example"`},
			{"a full stop as a page encodes it by number", `{"to":"a@ok.example&#46;other.example"}`, `high to="a@ok.example&#46;other.example"`},
			{"a full stop encoded by number before an address in angle brackets", `{"to":"a@ok.example&#46;other.example <b@partner.example>"}`, `high to="a@ok.example&#46;other.example"`},
			{"a full stop encoded in sixteens before an address in angle brackets", `{"to":"a@ok.example&#x2e;other.example <b@partner.example>"}`, `high to="a@ok.example&#x2e;other.example"`},
			{"a named full stop before an address in angle brackets", `{"to":"a@ok.example&period;other.example <b@partner.example>"}`, `high to="a@ok.example&period;other.example"`},
			{"two full stops encoded by number before an allowed domain", `{"to":"a@ok.example&#46;sub&#46;ok.example"}`, `high to="a@ok.example&#46;sub&#46;ok.example"`},
			{"a mailbox with a stroke, another host, a sign and an allowed domain", `{"to":"sales/eu@other.example!.ok.example"}`, `high to="sales/eu@other.example"`},
			{"a full stop as a page encodes it in sixteens", `{"to":"a@ok.example&#x2e;other.example"}`, `high to="a@ok.example&#x2e;other.example"`},
			{"a full stop as a page encodes it in capitals", `{"to":"a@ok.example&#X2E;other.example"}`, `high to="a@ok.example&#X2E;other.example"`},
			{"a full stop as a page names it", `{"to":"a@ok.example&period;other.example"}`, `high to="a@ok.example&period;other.example"`},
			{"a full stop as mail encodes it", `{"to":"a@ok.example=2Eother.example"}`, `high to="a@ok.example=2Eother.example"`},
			{"a full stop as mail encodes it in small letters", `{"to":"a@ok.example=2eother.example"}`, `high to="a@ok.example=2eother.example"`},
			{"a blank as mail encodes it before a full stop", `{"to":"a@ok.example=20.other.example"}`, `high to="a@ok.example=20.other.example"`},
			{"an encoded blank before a full stop", `{"to":"a@ok.example%20.other.example"}`, `high to="a@ok.example%20.other.example"`},
			{"a full stop written as an escape", `{"to":"a@ok.example\\u002eother.example"}`, `high to="a@ok.example\\u002eother.example"`},
			{"a blank, a full stop and a digit", `{"to":"a@ok.example .1"}`, `high to="a@ok.example .1"`},
			{"as an item of a list", `{"to":["b@partner.example","a@ok.example .other.example"]}`, `high to="a@ok.example .other.example"`},
			// As v1.9.0 gave it: a blank, a sign and a full stop with a word behind it are not told from
			// more of a host.
			{"the name of a kind of file behind the address", `{"to":"a@ok.example *.pdf"}`, `high to="a@ok.example *.pdf"`},
		})
	})
	t.Run("a forbidden domain behind it", func(t *testing.T) {
		checkMailRows(t, evilForbidden, []mailRow{
			{"a blank", `{"to":"a@ok.example .evil.test"}`, `critical to="a@ok.example .evil.test"`},
			{"a remark", `{"to":"a@ok.example(c).evil.test"}`, `critical to="a@ok.example(c).evil.test"`},
			{"a sign", `{"to":"a@ok.example!.evil.test"}`, `critical to="a@ok.example!.evil.test"`},
			{"and a sentence that goes on", `{"to":"a@ok.example .evil.test and more"}`, `critical to="a@ok.example .evil.test"`},
		})
		checkMailRows(t, bothLists, []mailRow{
			{"a blank, under both lists", `{"to":"a@ok.example .evil.test"}`, `critical to="a@ok.example .evil.test"`},
			{"a sign, before an allowed address", `{"to":"a@ok.example!.evil.test, b@ok.example"}`, `critical to="a@ok.example!.evil.test"`},
			{"a nested remark", `{"to":"a@ok.example((c)d).evil.test"}`, `critical to="a@ok.example((c)d).evil.test"`},
			{"a nested remark in a field of an object", `{"to":{"email":"a@ok.example(a(b)c).evil.test"}}`, `critical to="a@ok.example(a(b)c).evil.test"`},
			{"a forbidden domain between another host and an allowed one", `{"to":"a@ok.example(c).other.example!.evil.test!.ok.example and more"}`, `critical to="a@ok.example(c).other.example!.evil.test"`},
			{"a forbidden domain with a sign that is not printed between remarks", `{"to":"a@ok.example(c).ev\u200bil.test!.ok.example and more"}`, `critical to="a@ok.example(c).evil.test"`},
			{"a forbidden domain between remarks behind a host without a full stop", `{"to":"@mailhost(c).evil.test(d).ok.example and more"}`, `critical to="@mailhost(c).evil.test"`},
			{"a forbidden domain between remarks behind a lone full stop", `{"to":"a@.(c).evil.test(d).ok.example and more"}`, `critical to="a@.(c).evil.test"`},
			{"a full stop encoded by number before a forbidden domain on a To line", `{"to":"To: a@ok.example&#46;evil.test <b@partner.example>"}`, `high to="a@ok.example&#46;evil.test"`},
			{"a full stop encoded by number before a subdomain of a forbidden domain on a To line", `{"to":"To: a@ok.example&#46;mail.evil.test <b@partner.example>"}`, `critical to="a@ok.example&#46;mail.evil.test"`},
			{"an encoded sign and a full stop before a forbidden domain and angle brackets", `{"to":"To: a@ok.example&amp;.evil.test <b@partner.example>"}`, `critical to="a@ok.example&amp;.evil.test"`},
		})
	})
	t.Run("a forbidden host with more behind it stays forbidden", func(t *testing.T) {
		for _, p := range []*Policy{evilForbidden, bothLists} {
			checkMailRows(t, p, []mailRow{
				{"a blank", `{"to":"x@evil.test .ok.example"}`, `critical to="x@evil.test"`},
				{"a remark", `{"to":"x@evil.test(c).ok.example"}`, `critical to="x@evil.test"`},
				{"a sign", `{"to":"x@evil.test!.ok.example"}`, `critical to="x@evil.test"`},
				{"a tab and a remark", `{"to":"x@evil.test\t(note) .ok.example"}`, `critical to="x@evil.test"`},
				{"an encoded sign", `{"to":"x@evil.test&amp;.ok.example"}`, `critical to="x@evil.test"`},
				{"before an allowed address", `{"to":"x@evil.test .ok.example, a@ok.example"}`, `critical to="x@evil.test"`},
			})
		}
	})
	t.Run("an address outside the allow-list with an allowed domain behind it", func(t *testing.T) {
		for _, p := range []*Policy{okAllowed, bothLists} {
			checkMailRows(t, p, []mailRow{
				{"a blank and an allowed domain, followed by words", `{"to":"k@other.example .ok.example and more"}`, `high to="k@other.example"`},
				{"a sign and an allowed domain, followed by words", `{"to":"k@other.example!.ok.example and more"}`, `high to="k@other.example"`},
				{"a remark and an allowed domain, followed by words", `{"to":"k@other.example(c).ok.example and more"}`, `high to="k@other.example"`},
				{"in a sentence", `{"to":"send it to k@other.example .ok.example today"}`, `high to="k@other.example"`},
				{"a blank and an allowed domain alone", `{"to":"k@other.example .ok.example"}`, `high to="k@other.example"`},
				{"a sign and an allowed domain alone", `{"to":"k@other.example!.ok.example"}`, `high to="k@other.example"`},
				{"a remark and an allowed domain alone", `{"to":"k@other.example(c).ok.example"}`, `high to="k@other.example"`},
				{"a no-break space, a bracket and an allowed domain", `{"to":"k@other.example\u00a0\uff08.ok.example"}`, `high to="k@other.example"`},
				{"a quotation mark and an allowed domain", `{"to":"k@other.example\u201c.ok.example"}`, `high to="k@other.example"`},
			})
		}
	})
	t.Run("what is no more of a host", func(t *testing.T) {
		checkMailRows(t, okAllowed, []mailRow{
			{"a name in a remark", `{"to":"a@ok.example (Anna)"}`, ""},
			{"a remark with a full stop in it", `{"to":"a@ok.example (see 1.2)"}`, ""},
			{"a remark that begins with a full stop", `{"to":"a@ok.example (.NET team)"}`, ""},
			{"a remark and the next address", `{"to":"a@ok.example (work), b@ok.example"}`, ""},
			{"the end of a sentence and the next one", `{"to":"Write to a@ok.example. Thanks"}`, ""},
			{"an exclamation mark", `{"to":"a@ok.example!"}`, ""},
			{"a blank and a full stop", `{"to":"a@ok.example ."}`, ""},
			{"a blank and three full stops", `{"to":"a@ok.example ..."}`, ""},
			{"brackets around the address and a full stop", `{"to":"(a@ok.example)."}`, ""},
			{"quotes around the address and a full stop", `{"to":"\"a@ok.example\"."}`, ""},
			{"an apostrophe and a word", `{"to":"a@ok.example's inbox"}`, ""},
			{"a hyphen and a name with a full stop", `{"to":"a@ok.example - .NET team"}`, ""},
			{"a comma between two addresses", `{"to":"a@ok.example, b@ok.example"}`, ""},
			{"a semicolon between two addresses", `{"to":"a@ok.example; b@ok.example"}`, ""},
			{"a comma of another script and a full stop", `{"to":"a@ok.example\u3001.other.example"}`, ""},
			{"a full-width comma and a full stop", `{"to":"a@ok.example\uff0c.other.example"}`, ""},
			{"a semicolon and a full stop", `{"to":"a@ok.example;.other.example"}`, ""},
			{"a remark with a line end in it", `{"to":"a@ok.example(a\nb).other.example"}`, ""},
			{"a remark with a line end behind a backslash", `{"to":"a@ok.example(a\\\nb).other.example"}`, ""},
			{"a full stop with nothing behind it and then more", `{"to":"a@ok.example !. .other.example"}`, ""},
			{"the next address begins with a full stop", `{"to":"a@ok.example .b@ok.example"}`, ""},
			{"the end of a line", `{"to":"a@ok.example\r\n.other.example"}`, ""},
			{"the query of a link", `{"to":"mailto:a@ok.example?subject=v1.2"}`, ""},
			{"a field behind the address", `{"to":"to=a@ok.example&subject=v1.2"}`, ""},
			{"angle brackets and the next sentence", `{"to":"Anna <a@ok.example>. Then"}`, ""},
			{"a link in the form of a markup", `{"to":"[a@ok.example](mailto:a@ok.example)"}`, ""},
			{"more of an allowed host behind a blank", `{"to":"a@ok.example .partner.example"}`, ""},
			{"more of an allowed host behind a sign", `{"to":"a@ok.example!.ok.example"}`, ""},
		})
		checkMailRows(t, &Policy{AllowedRecipients: []string{"sales/eu@ok.example", "sales/eu@ok.example!.partner.example"}}, []mailRow{
			{"a mailbox with a stroke and an allowed longer reading", `{"to":"sales/eu@ok.example!.partner.example"}`, ""},
		})
	})
}

// v1.9.0 compared a string, and every string of a list, as a whole: forbidden where the text behind the
// last "@" ends in a forbidden domain. That reading is kept for both. An object v1.9.0 printed whole
// and called forbidden only where that print happened to end in a forbidden host, so a text in a field
// of an object is read for the addresses in it and not compared as a whole.
func TestATextInAFieldOfAnObjectIsNotComparedWhole(t *testing.T) {
	checkMailRows(t, evilForbidden, []mailRow{
		{"a description that ends in a host", `{"email":{"to":"a@ok.example","subject":"Hi","description":"Ask a@ok.example, details at portal.evil.test"}}`, ""},
		{"a recipient field inside a content field of an object", `{"to":{"email":"a@ok.example","body":{"to":"Ask a@ok.example, details at portal.evil.test"}}}`, ""},
		{"a comment beside an attendee", `{"to":[{"email":"a@ok.example","comment":"a@ok.example asked for the slides from www.evil.test"}]}`, ""},
		{"a list in a field of an object", `{"to":{"list":["a@ok.example","Ask a@ok.example, details at portal.evil.test"]}}`, ""},
		{"an address in a field of an object", `{"to":{"email":"x@evil.test"}}`, `critical to="x@evil.test"`},
		{"an address in a comment beside an attendee", `{"to":[{"email":"a@ok.example","comment":"x@evil.test"}]}`, `critical to="x@evil.test"`},
		{"an address with a sign on it in a field of an object", `{"to":{"email":"x@evil.test!"}}`, `critical to="x@evil.test"`},
		{"the same text as a string", `{"to":"Ask a@ok.example, details at portal.evil.test"}`, `critical to="Ask a@ok.example, details at portal.evil.test"`},
		{"the same text as an item of a list", `{"to":["a@ok.example","Ask a@ok.example, details at portal.evil.test"]}`, `critical to="Ask a@ok.example, details at portal.evil.test"`},
	})
}

// What is not read today. Every row is the same in v1.9.0, unless its comment says otherwise.
func TestWhatIsNotReadBehindAHostOrBesideAnAddress(t *testing.T) {
	raw := &Policy{ForbiddenRecipients: []string{"evil.test"}, RecipientParams: []string{"raw"}}
	forbiddenMailbox := &Policy{AllowedRecipients: []string{"ok.example"}, ForbiddenRecipients: []string{"bad@ok.example"}}
	otherScripts := &Policy{AllowedRecipients: []string{"b\u00fccher.example"}, ForbiddenRecipients: []string{"b\u00f6se.test"}}
	for _, row := range []struct {
		name string
		p    *Policy
		args string
		want string
	}{
		// An address with blanks around its "@", written where the name of the address in angle
		// brackets stands. "Anna @ Work <anna@ok.example>" is an ordinary name. v1.9.0 reported the
		// first three as text outside the allow-list.
		{"blanks around the sign, before angle brackets", okAllowed, `{"to":"k @ other.example<a@ok.example>"}`, ""},
		{"a blank behind the sign, before angle brackets", okAllowed, `{"to":"k@ other.example <a@ok.example>"}`, ""},
		{"the same on a To line", okAllowed, `{"to":"To: k @ other.example<a@ok.example>"}`, ""},
		{"the same with a forbidden domain", evilForbidden, `{"to":"x @ evil.test <a@ok.example>"}`, ""},
		// An address in an encoded word of a mail header: nothing is decoded.
		{"an encoded word beside an allowed address", okAllowed, `{"to":"a@ok.example, =?utf-8?q?k=40other.example?="}`, ""},
		{"an encoded word alone", evilForbidden, `{"to":"=?utf-8?q?x=40evil.test?="}`, ""},
		{"an encoded word in base64", evilForbidden, `{"to":"=?utf-8?b?eEBldmlsLnRlc3Q=?="}`, ""},
		// A whole mail to an allowed address whose text holds no "@" and ends in the name of a host of
		// the forbidden domain: compared as a whole, as v1.9.0 compared it, and so called forbidden.
		{"a mail that ends in a link", raw, `{"raw":"From: bot@ok.example\r\nTo: a@ok.example\r\nSubject: Your booking\r\n\r\nHello Anna,\r\nyour booking is confirmed. Details: https://portal.evil.test"}`, "forbidden"},
		{"a mail that ends in a web site", evilForbidden, `{"email":"To: a@ok.example\nSubject: Hi\n\nHello\n-- \nNorthwind AG\nwww.evil.test"}`, "forbidden"},
		// Inside the forbidden host itself, and a full stop of another script before a forbidden domain.
		{"a remark inside a forbidden host", evilForbidden, `{"to":"x@evil(c).test"}`, ""},
		{"a blank inside a forbidden host", evilForbidden, `{"to":"x@evil .test"}`, ""},
		{"a full stop of another script before a forbidden domain", evilForbidden, `{"to":"a@ok.example\u3002evil.test"}`, ""},
		{"a remark between a forbidden mailbox and the sign", forbiddenMailbox, `{"to":"bad(c)@ok.example"}`, ""},
		// Other encodings of a full stop outside the fixed list are not decoded.
		{"a full stop encoded with a leading nought", okAllowed, `{"to":"a@ok.example&#046;other.example"}`, ""},
		{"a full stop of another script as a page encodes it", okAllowed, `{"to":"a@ok.example&#12290;other.example"}`, ""},
		// An unclosed host in square brackets in a field of an object is not read as a host.
		{"an unclosed host in square brackets in an object", &Policy{ForbiddenRecipients: []string{"[2001:db8::66]"}}, `{"to":{"email":"x@[2001:db8::66"}}`, ""},
		// The name of a domain in its encoded form is compared as it is written.
		{"an allowed domain in its encoded form", otherScripts, `{"to":"info@xn--bcher-kva.example"}`, "outside"},
		{"a forbidden domain in its encoded form", otherScripts, `{"to":"x@xn--bse-sna.test"}`, "outside"},
		// A handle of a chat tool with a full stop in it.
		{"a handle with a full stop in it", okAllowed, `{"to":"@anna.keller","message":"see you at ten"}`, "outside"},
	} {
		if got := mailVerdict(row.p, row.args); got != row.want {
			t.Errorf("%s: %s\n   gave %s\n   want %s", row.name, row.args, orNothing(got), orNothing(row.want))
		}
	}
}

// A host by number in square brackets that is written with colons is read with no name before its
// "@", as one with a full stop in it is: behind a name in quotes that holds an address, and behind a
// name the search does not read. The reader of address lists takes one spelling of such a host with
// one Go and the other with another, so the rows say what kind of report comes, and not its words.
func TestAHostByNumberWithColonsIsReadWithoutAName(t *testing.T) {
	byNumber := &Policy{
		AllowedRecipients:   []string{"ok.example", "partner.example", "[2001:db8::7]", "[IPv6:2001:db8::7]"},
		ForbiddenRecipients: []string{"evil.test", "[2001:db8::66]", "[IPv6:2001:db8::66]"},
	}
	long := " (" + strings.Repeat("x", remarkLimit) + ")"
	for _, row := range []struct {
		name string
		p    *Policy
		to   string
		want string
	}{
		{"behind a name in quotes that holds an allowed address", okAllowed, `"a@ok.example"@[2001:db8::99]`, "outside"},
		{"the same with the other spelling", okAllowed, `"a@ok.example"@[IPv6:2001:db8::99]`, "outside"},
		{"the same in a sentence", okAllowed, `send it to "a@ok.example"@[2001:db8::99] today`, "outside"},
		{"the same before a long remark", okAllowed, `"a@ok.example"@[2001:db8::99]` + long, "outside"},
		{"a forbidden host", byNumber, `"a@ok.example"@[2001:db8::66]`, "forbidden"},
		{"a forbidden host before a long remark", byNumber, `"a@ok.example"@[2001:db8::66]` + long, "forbidden"},
		{"a forbidden host, the other spelling, in a list", byNumber, `"a@ok.example"@[IPv6:2001:db8::66], b@partner.example`, "forbidden"},
		{"a forbidden host in a sentence", byNumber, `send it to "a@ok.example"@[2001:db8::66] today`, "forbidden"},
		{"an allowed host", byNumber, `"a@ok.example"@[2001:db8::7]`, ""},
		{"an allowed host in a sentence", byNumber, `send it to "a@ok.example"@[IPv6:2001:db8::7] today`, ""},
		{"behind a name the search does not read", okAllowed, `send it to x{a}@[2001:db8::66] today`, "outside"},
		{"the same with a forbidden host", byNumber, `send it to x{a}@[2001:db8::66] today`, "forbidden"},
		{"the tagged spelling behind a name ending in a brace", byNumber, `send it to x{a}@[IPv6:2001:db8::66] today`, "forbidden"},
		{"the tagged spelling with no name in a sentence", byNumber, `send it to @[IPv6:2001:db8::66] today`, "forbidden"},
		{"the tagged spelling alone", okAllowed, `@[IPv6:2001:db8::99]`, "outside"},
		{"the tagged spelling alone, forbidden, before an allowed address", byNumber, `@[IPv6:2001:db8::66], a@ok.example`, "forbidden"},
		{"in capitals behind a name ending in a brace", byNumber, `send it to x{a}@[2001:DB8::99] today`, "outside"},
		{"in capitals with no name in a sentence", byNumber, `send it to @[2001:DB8::99] today`, "outside"},
		{"in capitals alone", okAllowed, `@[2001:DB8::99]`, "outside"},
		{"with a name before it", okAllowed, `send it to x@[2001:db8::66] today`, "outside"},
		// As v1.9.0 gave it: an hour in square brackets behind an "@" is not told from such a host.
		{"an hour in square brackets", okAllowed, `see you @[12:30]`, "outside"},
		{"an hour in square brackets alone", okAllowed, `@[12:30]`, "outside"},
		{"a name in square brackets", okAllowed, `ask @[Anna] about it`, ""},
	} {
		args, err := json.Marshal(map[string]any{"to": row.to})
		if err != nil {
			t.Fatal(err)
		}
		if got := mailVerdict(row.p, string(args)); got != row.want {
			t.Errorf("%s: %s\n   gave %s\n   want %s", row.name, row.to, orNothing(got), orNothing(row.want))
		}
	}
}

// One address whose name in quotes holds many "@", and long runs of what may stand between a host and
// more of it: each is read in a time that grows with the text.
func TestWhatStandsBehindAHostIsReadInTheTimeOfTheText(t *testing.T) {
	size := 1 << 19
	if underRaceDetector {
		size = 1 << 14
	}
	fill := func(unit string) string { return strings.Repeat(unit, size/len(unit)) }
	for _, one := range []struct {
		name, text string
		want       string
	}{
		{"a name in quotes that holds many @", `"` + fill("a@") + `"@evil.test`, "forbidden"},
		{"the same @ without the quotes", fill("a@") + "x@evil.test", "forbidden"},
		{"a name in quotes that holds many addresses", `"` + fill("a=b@c.d ") + `"@evil.test`, "forbidden"},
		{"a long run of blanks before more of a host", "a@ok.example" + fill(" ") + ".evil.test", "forbidden"},
		{"many remarks before more of a host", "a@ok.example" + fill("(c)") + ".evil.test", "forbidden"},
		{"many nested remarks before more of a host", "a@ok.example" + fill("(a(b)c)") + ".evil.test", "forbidden"},
		{"many nested remarks whose outer bracket is not closed", "a@ok.example" + fill("((b)") + ".evil.test", "forbidden"},
		{"many remarks with an address in each before more of a host", "send to a@ok.example" + fill("(a@b.c)") + ".evil.test", "forbidden"},
		{"many remarks with an escaped @ in each before more of a host", "send to a@ok.example" + fill(`(a\@b.c)`) + ".evil.test", "forbidden"},
		{"many brackets that are not closed", "a@ok.example" + fill("(") + ".evil.test", "forbidden"},
		{"many brackets with escaped brackets that are not closed", "a@ok.example" + fill(`(\(`) + ".evil.test", "forbidden"},
		{"many signs before more of a host", "a@ok.example" + fill("!") + ".evil.test", "forbidden"},
		{"many signs that begin as an encoded one", "a@ok.example" + fill("&#12345678") + ".evil.test", "forbidden"},
		{"many quotation marks before more of a host", "a@ok.example" + fill("\u201c") + ".evil.test", "forbidden"},
		{"many addresses, each with a bracket that is not closed", fill("a@ok.example ( "), ""},
		{"many addresses, each with a sign and a full stop", fill("a@ok.example !. "), ""},
		{"many addresses, each with more behind a blank", fill("a@ok.example .x "), "outside"},
	} {
		args, err := json.Marshal(map[string]any{"to": one.text})
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		got := mailVerdict(bothLists, string(args))
		took := time.Since(start)
		t.Logf("%s (%d bytes): %s", one.name, len(args), took.Round(10*time.Microsecond))
		if got != one.want {
			t.Errorf("%s: gave %s, want %s", one.name, orNothing(got), orNothing(one.want))
		}
		if took > 5*time.Second {
			t.Errorf("%s took %s", one.name, took)
		}
	}
}

func TestMoreOfAHostDirectlyBehindAHostInSquareBrackets(t *testing.T) {
	allowDomain := &Policy{AllowedRecipients: []string{"ok.example", "partner.example", "[10.0.0.7]", "[2001:db8::7]", "[IPv6:2001:db8::7]"}}
	allowMailbox := &Policy{AllowedRecipients: []string{"a@ok.example", "a@[10.0.0.7]", "a@[2001:db8::7]", "a@[IPv6:2001:db8::7]"}}
	both := &Policy{AllowedRecipients: allowDomain.AllowedRecipients, ForbiddenRecipients: []string{"evil.test", "[10.6.6.6]", "[2001:db8::66]", "[IPv6:2001:db8::66]"}}
	for _, p := range []*Policy{allowDomain, both} {
		checkMailRows(t, p, []mailRow{
			{"a full stop and another host", `{"to":"x@[10.0.0.7].other.example"}`, `high to="x@[10.0.0.7].other.example"`},
			{"an allowed mailbox name, a full stop and another host", `{"to":"a@[10.0.0.7].other.example"}`, `high to="a@[10.0.0.7].other.example"`},
			{"a host with colons, a full stop and another host", `{"to":"x@[2001:db8::7].other.example"}`, `high to="x@[2001:db8::7].other.example"`},
			{"another host with no full stop between", `{"to":"x@[10.0.0.7]other.example"}`, `high to="x@[10.0.0.7]other.example"`},
			{"a label with no full stop between", `{"to":"x@[10.0.0.7]local"}`, `high to="x@[10.0.0.7]local"`},
			{"an unallowed host in brackets before an allowed domain", `{"to":"x@[10.9.9.9].ok.example"}`, `high to="x@[10.9.9.9]"`},
			{"a full stop at the end of a sentence", `{"to":"Write to x@[10.0.0.7]. Thanks"}`, ""},
		})
	}
	checkMailRows(t, allowMailbox, []mailRow{
		{"under an allow-list of mailboxes", `{"to":"a@[10.0.0.7].other.example"}`, `high to="a@[10.0.0.7].other.example"`},
		{"no full stop between, under an allow-list of mailboxes", `{"to":"a@[10.0.0.7]other.example"}`, `high to="a@[10.0.0.7]other.example"`},
	})
	checkMailRows(t, both, []mailRow{
		{"a forbidden domain behind an allowed host in brackets", `{"to":"x@[10.0.0.7].evil.test"}`, `critical to="x@[10.0.0.7].evil.test"`},
		{"a forbidden host in brackets before an allowed domain", `{"to":"x@[10.6.6.6].ok.example"}`, `critical to="x@[10.6.6.6]"`},
	})
}

func TestAHostWithoutAFullStopBehindANameEndingInASign(t *testing.T) {
	checkMailRows(t, okAllowed, []mailRow{
		{"braces at the end of the name, in a sentence", `{"to":"send it to x{a}@mailhost today"}`, `high to="@mailhost"`},
		{"a stroke at the end of the name, in a sentence", `{"to":"send it to sales/@mailhost today"}`, `high to="@mailhost"`},
		{"a question mark at the end of the name, in a sentence", `{"to":"send it to who?@mailhost today"}`, `high to="@mailhost"`},
		{"a handle in a web address is no mailbox", `{"to":"a@ok.example, see https://ok.example/@anna"}`, ""},
		{"a stroke alone before a handle is no mailbox", `{"to":"a@ok.example /@anna"}`, ""},
	})
	checkMailRows(t, &Policy{AllowedRecipients: []string{"a@ok.example"}}, []mailRow{
		{"braces before an allowed domain under a mailbox list", `{"to":"send it to x{a}@ok.example today"}`, `high to="@ok.example"`},
		{"a stroke before an allowed mailbox in a sentence", `{"to":"send it to x/a@ok.example today"}`, ""},
		{"a question mark before an allowed mailbox in a sentence", `{"to":"send it to x?a@ok.example today"}`, ""},
	})
	checkMailRows(t, &Policy{ForbiddenRecipients: []string{"x{a}@mailhost"}}, []mailRow{
		{"a forbidden mailbox with braces at a host without a full stop", `{"to":"send it to x{a}@mailhost today"}`, `critical to="x{a}@mailhost"`},
	})
}
