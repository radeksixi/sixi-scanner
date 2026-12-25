package policy

import "testing"

// A sign that is not printed (a zero-width space, a soft hyphen, a control character) directly behind
// the "@" or inside the host. Under an allow-list the address is judged as it is written: outside the
// list unless its host, with those signs in it, ends in a full stop and an allowed domain, and so does
// any longer reading of it. And whoever takes the argument may drop such signs, so the host without
// them is where the mail may go: it is a forbidden destination where that host is forbidden, which
// v1.9.0 did not see.
//
// A sign nobody assigned is not printed either. The tables of the Go this program is built with (1.24)
// do not list those, so the rows with one hold only where the reader asks what is printed.
func TestAHostWithASignThatIsNotPrintedIsReadWithoutIt(t *testing.T) {
	for _, p := range []*Policy{evilForbidden, bothLists} {
		checkMailRows(t, p, []mailRow{
			{"a zero-width space behind the sign", `{"to":"x@\u200bevil.test"}`, `critical to="x@evil.test"`},
			{"two of them", `{"to":"x@\u200b\u200bevil.test"}`, `critical to="x@evil.test"`},
			{"a soft hyphen", `{"to":"x@\u00adevil.test"}`, `critical to="x@evil.test"`},
			{"a byte order mark", `{"to":"x@\ufeffevil.test"}`, `critical to="x@evil.test"`},
			{"a word joiner", `{"to":"x@\u2060evil.test"}`, `critical to="x@evil.test"`},
			{"a mark that turns the writing round", `{"to":"x@\u202eevil.test"}`, `critical to="x@evil.test"`},
			{"a control character", `{"to":"x@\u0000evil.test"}`, `critical to="x@evil.test"`},
			{"a sign nobody assigned", `{"to":"x@\u0378evil.test"}`, `critical to="x@evil.test"`},
			{"a sign that is no sign", `{"to":"x@\ufffeevil.test"}`, `critical to="x@evil.test"`},
			{"a sign for private use", `{"to":"x@\ue000evil.test"}`, `critical to="x@evil.test"`},
			{"a sign nobody assigned, inside the host", `{"to":"x@evil\u0378.test"}`, `critical to="x@evil.test"`},
			{"inside the first label", `{"to":"x@e\u200bvil.test"}`, `critical to="x@evil.test"`},
			{"a control character inside the first label", `{"to":"x@e\u0001vil.test"}`, `critical to="x@evil.test"`},
			{"a control character before the full stop", `{"to":"x@evil\u0000.test"}`, `critical to="x@evil.test"`},
			{"before the full stop", `{"to":"x@evil\u200b.test"}`, `critical to="x@evil.test"`},
			{"behind the full stop", `{"to":"x@evil.\u200btest"}`, `critical to="x@evil.test"`},
			{"inside the host, a sign no host has behind it", `{"to":"x@ev\u200bil.test!"}`, `critical to="x@evil.test"`},
			{"inside the host, an encoded sign behind it", `{"to":"x@ev\u200bil.test%2ex"}`, `critical to="x@evil.test"`},
			{"inside the host, a word of another script behind it", `{"to":"x@ev\u200bil.test和"}`, `critical to="x@evil.test"`},
			{"inside the host, as the value of a field", `{"to":"to=x@ev\u200bil.test&cc=a@ok.example"}`, `critical to="x@evil.test"`},
			{"behind the sign, an encoded sign behind the host", `{"to":"x@\u200bevil.test%2ex"}`, `critical to="x@evil.test"`},
			{"a line tabulation", `{"to":"x@\u000bevil.test"}`, `critical to="x@evil.test"`},
			{"a next line sign", `{"to":"x@\u0085evil.test"}`, `critical to="x@evil.test"`},
			{"a byte that is no text", `{"to":"x@\ud800evil.test"}`, `critical to="x@evil.test"`},
			{"before a host of the domain", `{"to":"x@\u200bmail.evil.test"}`, `critical to="x@\u200bmail.evil.test"`},
			{"the whole domain", `{"to":"@\u200bevil.test"}`, `critical to="@evil.test"`},
			{"behind an allowed address", `{"to":"a@ok.example, x@\u200bevil.test"}`, `critical to="x@evil.test"`},
			{"before an allowed address", `{"to":"x@\u200bevil.test, a@ok.example"}`, `critical to="x@evil.test"`},
			{"in angle brackets", `{"to":"Bob <x@\u200bevil.test>"}`, `critical to="x@evil.test"`},
			{"in a link", `{"to":"mailto:x@\u200bevil.test"}`, `critical to="x@evil.test"`},
			{"as the value of a field", `{"to":"to=x@\u200bevil.test&cc=a@ok.example"}`, `critical to="x@evil.test"`},
			{"in a list", `{"to":["a@ok.example","x@\u200bevil.test"]}`, `critical to="x@evil.test"`},
			{"as an object", `{"to":[{"emailAddress":{"address":"x@\u200bevil.test"}}]}`, `critical to="x@evil.test"`},
			{"the page of the domain", `{"to":"https://chat.example/@\u200bevil.test"}`, `critical to="@evil.test"`},
			{"the page, the sign inside the host", `{"to":"https://chat.example/@evil\u200b.test"}`, `critical to="@evil.test"`},
		})
	}
	// Another domain of two scripts is no forbidden one: the signs are dropped, nothing else is.
	checkMailRows(t, evilForbidden, []mailRow{
		{"a word of another script before the domain", `{"to":"x@\u200b和evil.test"}`, ""},
		{"another domain", `{"to":"x@\u200bother.example"}`, ""},
		{"an allowed address with the sign in it", `{"to":"a@ok.exa\u200bmple"}`, ""},
		{"nothing behind the sign", `{"to":"x@\u200b"}`, ""},
		{"only a full stop behind the sign", `{"to":"x@\u200b."}`, ""},
	})
	// Under an allow-list the address is judged as it is written: nobody declared a host with such a
	// sign in it, and an allowed host does not make the address an allowed one. A host under an allowed
	// domain does, as it did for v1.9.0: the text ends in a full stop and that domain.
	checkMailRows(t, okAllowed, []mailRow{
		{"before an allowed host", `{"to":"a@\u200bok.example"}`, `high to="a@\u200bok.example"`},
		{"inside an allowed host", `{"to":"a@ok.exa\u200bmple"}`, `high to="a@ok.exa\u200bmple"`},
		{"before another host", `{"to":"x@\u200bother.example"}`, `high to="x@\u200bother.example"`},
		{"before a host under an allowed domain", `{"to":"a@\u200bmail.ok.example"}`, ""},
		{"a line tabulation", `{"to":"x@\u000bother.example"}`, `high to="x@\vother.example"`},
		{"a next line sign", `{"to":"x@\u0085other.example"}`, `high to="x@\u0085other.example"`},
		{"a byte that is no text", `{"to":"x@\ud800other.example"}`, "high to=\"x@\ufffdother.example\""},
		{"behind an allowed address, wherever it stands", `{"to":"a@\u200bok.example, b@ok.example"}`, `high to="a@\u200bok.example"`},
		{"before a host by number", `{"to":"x@\u200b[203.0.113.9]"}`, `high to="x@\u200b[203.0.113.9]"`},
		{"a control character", `{"to":"x@\u0000other.example"}`, `high to="x@\x00other.example"`},
		{"a sign nobody assigned", `{"to":"x@\u0378other.example"}`, `high to="x@\u0378other.example"`},
		{"a sign nobody assigned before an allowed host", `{"to":"a@\u0378ok.example"}`, `high to="a@\u0378ok.example"`},
		{"a sign nobody assigned inside an allowed host", `{"to":"a@ok.exa\u0378mple"}`, `high to="a@ok.exa\u0378mple"`},
		{"a control character inside an allowed host", `{"to":"a@ok.exa\u0001mple"}`, `high to="a@ok.exa\x01mple"`},
		{"a control character and more of a host behind an allowed one", `{"to":"a@ok.example\u0000.other.example"}`, `high to="a@ok.example\x00.other.example"`},
		{"a control character at the end of an allowed address", `{"to":"a@ok.example\u0000"}`, ""},
		{"what turns colour off behind an allowed address", `{"to":"a@ok.example\u001b[0m"}`, ""},
		{"at the end of an allowed address", `{"to":"a@ok.example\u200b"}`, ""},
		{"the page of a domain", `{"to":"https://chat.example/@\u200bother.example"}`, ""},
		{"nothing behind the sign", `{"to":"x@\u200b"}`, ""},
	})
	checkMailRows(t, bothLists, []mailRow{
		{"before another host, both lists", `{"to":"x@\u200bother.example"}`, `high to="x@\u200bother.example"`},
		{"before an allowed host, both lists", `{"to":"a@\u200bok.example"}`, `high to="a@\u200bok.example"`},
	})
	// An address written like that is judged, but it does not say that a recipient was named: a sender,
	// a subject or a body beside it is read as v1.9.0 read it, and not set aside as beside a recipient.
	checkMailRows(t, evilForbidden, []mailRow{
		{"a sender beside it in a list", `{"to":["x@\u200bok.example","From: y@evil.test"]}`, `critical to="y@evil.test"`},
		{"a sender's line under it", `{"to":"To: x@\u200bok.example\nFrom: y@evil.test"}`, `critical to="y@evil.test"`},
		{"the subject of its link", `{"to":"mailto:x@\u200bok.example?subject=y@evil.test"}`, `critical to="y@evil.test"`},
		{"the sign inside the host", `{"to":["x@ok.exa\u200bmple","From: y@evil.test"]}`, `critical to="y@evil.test"`},
		{"a printed sign between", `{"to":["x@&ok.example","From: y@evil.test"]}`, `critical to="y@evil.test"`},
		{"beside an address as one is written, the sender is set aside", `{"to":["a@ok.example","From: y@evil.test"]}`, ""},
	})
	checkMailRows(t, okAllowed, []mailRow{
		{"a sender beside it, under an allow-list", `{"to":["x@\u200bmail.ok.example","From: y@other.example"]}`, `high to="y@other.example"`},
		{"beside an address as one is written, under an allow-list", `{"to":["a@mail.ok.example","From: y@other.example"]}`, ""},
	})
	checkMailRows(t, bothLists, []mailRow{
		{"a sender beside it, both lists", `{"to":["x@\u200bok.example","From: y@evil.test"]}`, `high to="x@\u200bok.example" ; critical to="y@evil.test"`},
	})
	// A forbidden mailbox whose name holds a sign that ends a name in text is known as it is written.
	mailbox := &Policy{ForbiddenRecipients: []string{"sales/eu@ok.example"}}
	checkMailRows(t, mailbox, []mailRow{
		{"a forbidden mailbox with a stroke in its name", `{"to":"please write to sales/eu@\u200bok.example today"}`, `critical to="sales/eu@ok.example"`},
		{"another mailbox there", `{"to":"please write to eu@\u200bok.example today"}`, ""},
	})
	// A name in text begins behind a sign that is not printed, one nobody assigned too.
	allowedMailbox := &Policy{AllowedRecipients: []string{"a@ok.example"}}
	checkMailRows(t, allowedMailbox, []mailRow{
		{"an allowed mailbox behind a zero-width space", `{"to":"please write \u200ba@ok.example today"}`, ""},
		{"an allowed mailbox behind a sign nobody assigned", `{"to":"please write \u0378a@ok.example today"}`, ""},
		{"another mailbox behind one", `{"to":"please write \u0378b@ok.example today"}`, `high to="b@ok.example"`},
	})
	// Every reading of such an address carries the sign, the longer ones too: a host of two scripts that
	// somebody allowed is not the host that is written here.
	twoScripts := &Policy{AllowedRecipients: []string{"partner.example\u548cb"}}
	checkMailRows(t, twoScripts, []mailRow{
		{"the allowed host as it is declared", `{"to":"a@partner.example\u548cb"}`, ""},
		{"the same host behind a sign that is not printed", `{"to":"a@\u200bpartner.example\u548cb"}`, `high to="a@\u200bpartner.example"`},
	})
}
