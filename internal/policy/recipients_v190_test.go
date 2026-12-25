package policy

import (
	"fmt"
	"strings"
	"testing"
)

// The lines with which v1.9.0 decided who a call writes to, kept here as they were released. They are
// the yardstick of the tests below and are not brought up to date: v1.9.0 took every string under a
// recipient argument as one address, and judged it by the text behind its last "@".

func v190StringValues(v any) []string {
	switch t := v.(type) {
	case nil:
		return nil
	case string:
		return []string{t}
	case []any:
		var out []string
		for _, item := range t {
			out = append(out, v190StringValues(item)...)
		}
		return out
	default:
		return []string{fmt.Sprint(t)}
	}
}

func v190MatchesAny(value string, list []string) bool {
	v := strings.ToLower(strings.TrimSpace(value))
	vDomain := v190DomainOf(v)
	for _, entry := range list {
		e := strings.ToLower(strings.TrimSpace(entry))
		if e == "" {
			continue
		}
		if v == e {
			return true
		}
		e = strings.TrimPrefix(e, "@")
		if e != "" && !strings.Contains(e, "@") && vDomain != "" && (vDomain == e || strings.HasSuffix(vDomain, "."+e)) {
			return true
		}
	}
	return false
}

func v190DomainOf(addr string) string {
	at := strings.LastIndex(addr, "@")
	if at < 0 || at+1 >= len(addr) {
		return ""
	}
	return addr[at+1:]
}

// v190Reports gives what v1.9.0 reported for the value of one recipient argument: the texts it called
// a forbidden destination, and those it called outside the allow-list.
func v190Reports(p *Policy, raw any) (forbidden, outside []string) {
	for _, value := range v190StringValues(raw) {
		addr := strings.TrimSpace(value)
		if !strings.Contains(addr, "@") {
			continue
		}
		switch {
		case v190MatchesAny(addr, p.ForbiddenRecipients):
			forbidden = append(forbidden, addr)
		case len(p.AllowedRecipients) > 0 && !v190MatchesAny(addr, p.AllowedRecipients):
			outside = append(outside, addr)
		}
	}
	return forbidden, outside
}

// The yardstick is the released code: its own two functions give what the tree's give.
func TestTheYardstickOfV190ReadsADomainAsTheTreeDoes(t *testing.T) {
	list := []string{"evil.test", "@Other.Example ", "bad@ok.example", ""}
	for _, value := range []string{"x@evil.test", "x@mail.evil.test", "x@notevil.test", " X@EVIL.TEST ", "x@other.example", "bad@ok.example", "good@ok.example",
		"a@ok.example, x@evil.test", "x@evil.test, a@ok.example", "x@", "@", "", "evil.test", "x@evil.test."} {
		if got, want := matchesAny(value, list), v190MatchesAny(value, list); got != want {
			t.Errorf("%q is on the list: %v, and for v1.9.0: %v", value, got, want)
		}
		if got, want := domainOf(value), v190DomainOf(value); got != want {
			t.Errorf("the domain of %q is %q, and for v1.9.0 %q", value, got, want)
		}
	}
}

// madeRecipientTexts writes the texts of the test below: a forbidden address with every sign of ASCII
// in its name, under every host v1.9.0 took for a forbidden one, behind what a tool or a sentence puts
// before an address, and with one and two allowed addresses beside it in every order, joined by the
// signs of a list, of a query, of other scripts, and by encoded ones. It writes no text of the shapes
// the property is not claimed for.
func madeRecipientTexts() []string {
	names := []string{"x", "eve.example", "dXNlcg==", "r&d", "bounce=7f3a", "sales/eu", `"x y"`, "x+tag", "発送", "é"}
	for c := rune(0); c < 0x80; c++ {
		if 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' {
			continue
		}
		sign := string(c)
		names = append(names, sign+"x", "x"+sign, "x"+sign+"y")
	}
	hosts := []string{"evil.test", "mail.evil.test", "EVIL.TEST", "a.b.evil.test", ".evil.test", "-.evil.test", "x y.evil.test", "a,b.evil.test", "*.evil.test",
		"é.evil.test", "和.evil.test", "a%2eb.evil.test", "(c).evil.test", `"q".evil.test`, "<h>.evil.test", "[1.2.3.4].evil.test", "ok.example.evil.test"}
	before := []string{"", " ", "mailto:", "MAILTO:", "smtp:", "To: ", "Cc: ", "Bcc:", "to=", "cc=", "Eve ", "Eve <", "<", "please use ", "RCPT TO:", "a@ok.example, ", "a@ok.example ", "a@ok.example"}
	joins := []string{"", " ", ",", ", ", ";", "; ", "\n", "\r\n", "\t", "&", "=", "|", "#", "/", "?", ":", "+", "-", "_", ".", "!", "*", "<", ">", "(", ")", "[", "]", "{", "}",
		`"`, "'", "`", `\`, "%", " and ", " cc ", "&cc=", "?cc=", "&amp;bcc=", "\x00", "\v",
		"和", "と", "、", "，", "；", "。", "\u00a0", "\u3000", "\u200b", "\u2028", "\u0085", "（", "）", "é", "\u0430",
		"%2C", "%20", "%3B", "%0A", "%40", "%2e", "%00"}
	fewer := []string{"", " ", ",", ";", "\n", "&", "=", "|", "#", "/", "?", ":", "-", ".", "<", "(", `"`, "和", "、", "\u3000", "\u200b", "（", "%2C", "%20", "%40"}

	var texts []string
	for _, name := range names {
		for _, b := range before {
			texts = append(texts, b+name+"@evil.test")
		}
		for _, j := range joins {
			texts = append(texts, "a@ok.example"+j+name+"@evil.test", name+"@evil.test"+j+"a@ok.example")
		}
	}
	for _, host := range hosts {
		for _, name := range []string{"x", "x=", "r&d", `"x y"`} {
			for _, b := range before {
				texts = append(texts, b+name+"@"+host)
			}
			for _, j := range joins {
				texts = append(texts, "a@ok.example"+j+name+"@"+host, name+"@"+host+j+"a@ok.example")
			}
		}
	}
	// Three addresses in every order.
	for _, forbidden := range []string{"x@evil.test", "x=@evil.test"} {
		three := []string{"a@ok.example", "b@partner.example", forbidden}
		for _, order := range [][3]int{{0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0}} {
			for _, j1 := range fewer {
				for _, j2 := range fewer {
					texts = append(texts, three[order[0]]+j1+three[order[1]]+j2+three[order[2]])
				}
			}
		}
	}
	return texts
}

// The net under the reader. Wherever a text is read for recipients, what v1.9.0 read of it is one more
// reading, reported only where it is forbidden: the text as a whole, and the domain behind its last
// "@". So no string and no list of strings under a recipient argument that v1.9.0 reported as a
// forbidden destination passes in silence, however the reader takes the text apart.
//
// The property is not claimed for three shapes, in which the reader sets a part of the text aside on
// purpose, and which TestTheShapesTheNetIsNotClaimedFor pins:
//   - a text that begins as the headers of a mail do, where its last "@" stands on a header that is
//     known not to say where the mail goes (From, Subject, Message-ID, X-...), or under the headers;
//   - a link to an address (mailto:), where its last "@" stands in the subject or the body it gives;
//   - an object: v1.9.0 printed one as a whole and called it forbidden only where that print happened
//     to end in a forbidden host, and in it a sender, content or identifier field and a web login
//     beside a recipient are set aside.
func TestWhatV190CalledForbiddenIsStillForbidden(t *testing.T) {
	texts := madeRecipientTexts()
	if underRaceDetector {
		// Every seventh text: the reader is many times slower there.
		var some []string
		for i := 0; i < len(texts); i += 7 {
			some = append(some, texts[i])
		}
		texts = some
	}
	policies := []*Policy{
		{ForbiddenRecipients: []string{"evil.test"}},
		{AllowedRecipients: []string{"ok.example", "partner.example"}, ForbiddenRecipients: []string{"@evil.test", "bad@ok.example"}},
	}
	// Every text is given as a string and as an item of a list beside an allowed address, and every
	// third in three more ways.
	wraps := []struct {
		name string
		make func(text string) any
	}{
		{"a string", func(text string) any { return text }},
		{"behind an allowed address in a list", func(text string) any { return []any{"a@ok.example", text} }},
		{"a list of one", func(text string) any { return []any{text} }},
		{"before an allowed address in a list", func(text string) any { return []any{text, "b@partner.example"} }},
		{"a list in a list", func(text string) any { return []any{[]any{"a@ok.example"}, []any{text}} }},
	}
	checked, forbidden, failed := 0, 0, 0
	for _, p := range policies {
		for i, text := range texts {
			for w, wrap := range wraps {
				if w >= 2 && i%3 != 0 {
					break
				}
				value := wrap.make(text)
				checked++
				before, _ := v190Reports(p, value)
				if len(before) == 0 {
					continue
				}
				forbidden++
				critical := false
				for _, v := range p.CheckCall("send_email", map[string]any{"to": value}) {
					critical = critical || v.Code == CodeForbiddenDestination
				}
				if !critical {
					if failed++; failed <= 20 {
						t.Errorf("%q as %s: v1.9.0 called %q a forbidden destination, and now nothing is", text, wrap.name, before)
					}
				}
			}
		}
	}
	t.Logf("%d texts, %d arguments, %d of them a forbidden destination for v1.9.0, %d not reported as one now", len(texts), checked, forbidden, failed)
	if forbidden < checked/4 {
		t.Errorf("only %d of %d arguments were a forbidden destination for v1.9.0: the texts do not test the property", forbidden, checked)
	}
}

// The shapes the property above is not claimed for, two rows of each, with what v1.9.0 gave. What is
// set aside in them is set aside beside a recipient: alone, the same text is reported.
func TestTheShapesTheNetIsNotClaimedFor(t *testing.T) {
	p := &Policy{AllowedRecipients: []string{"ok.example", "partner.example"}, ForbiddenRecipients: []string{"evil.test"}}
	for _, row := range []struct {
		name string
		args map[string]any
		// v190 is what v1.9.0 gave: "forbidden", "outside" (the allow-list), or "".
		v190 string
		want string
	}{
		// A raw message: the sender.
		{"a From line beside a recipient in a list", map[string]any{"to": []any{"a@ok.example", "From: x@evil.test"}}, "forbidden", ""},
		{"a From line under a To line", map[string]any{"to": "To: a@ok.example\nFrom: x@evil.test"}, "forbidden", ""},
		// A raw message: the content.
		{"a Subject line under a To line", map[string]any{"to": "To: a@ok.example\nSubject: x@evil.test"}, "forbidden", ""},
		{"the text under the headers", map[string]any{"to": "To: a@ok.example\nSubject: Hi\n\nwrite to x@evil.test"}, "forbidden", ""},
		// A raw message: an identifier, and a header of the programs that carry a mail.
		{"a References line under a To line", map[string]any{"to": "To: a@ok.example\nReferences: 1@evil.test"}, "forbidden", ""},
		{"an X- line beside a recipient in a list", map[string]any{"to": []any{"a@ok.example", "X-Note: x@evil.test"}}, "forbidden", ""},
		// A link: the subject and the body it gives.
		{"the body of a link beside a recipient in a list", map[string]any{"to": []any{"a@ok.example", "mailto:?body=x@evil.test"}}, "forbidden", ""},
		{"the subject of a link to a recipient", map[string]any{"to": "mailto:a@ok.example?subject=x@evil.test"}, "forbidden", ""},
		// An object: the sender, the content and an identifier beside a recipient.
		{"a sender field beside a recipient", map[string]any{"to": map[string]any{"email": "a@ok.example", "from": "x@evil.test"}}, "outside", ""},
		{"a content field beside a recipient", map[string]any{"to": map[string]any{"email": "a@ok.example", "body": "see x@evil.test"}}, "outside", ""},
		{"an identifier field beside a recipient", map[string]any{"to": map[string]any{"email": "a@ok.example", "messageId": "1@evil.test"}}, "outside", ""},
		// An object: a web login beside a recipient.
		{"a web login beside a recipient", map[string]any{"to": map[string]any{"email": "a@ok.example", "url": "https://x@evil.test/inbox"}}, "outside", ""},
		{"a web login in a picture's address beside a recipient", map[string]any{"to": map[string]any{"email": "a@ok.example", "avatar": "//x@evil.test/a.png"}}, "outside", ""},

		// Alone, where the argument names nobody else, each of them is reported.
		{"a From line alone", map[string]any{"to": "From: x@evil.test"}, "forbidden", `critical to="x@evil.test"`},
		{"an X- line alone in a list", map[string]any{"to": []any{"X-Note: x@evil.test"}}, "forbidden", `critical to="x@evil.test"`},
		{"the subject of a link alone", map[string]any{"to": "mailto:?subject=x@evil.test"}, "forbidden", `critical to="x@evil.test"`},
		{"a sender field alone", map[string]any{"to": map[string]any{"from": "x@evil.test"}}, "outside", `critical to="x@evil.test"`},
		{"a web login alone", map[string]any{"to": map[string]any{"url": "https://x@evil.test/inbox"}}, "outside", `critical to="x@evil.test"`},
		// A text beside the link, a recipient header in the same text and a web login in a string are
		// not set aside.
		{"an address behind the subject of a link", map[string]any{"to": "mailto:a@ok.example?subject=about x@evil.test"}, "forbidden", `critical to="x@evil.test"`},
		{"a link with a body on a To line", map[string]any{"to": "To: mailto:a@ok.example?body=x@evil.test"}, "forbidden", `critical to="To: mailto:a@ok.example?body=x@evil.test"`},
		{"a Bcc line under a From line", map[string]any{"to": "From: a@ok.example\nBcc: x@evil.test"}, "forbidden", `critical to="x@evil.test"`},
		{"a web login in a string beside a recipient", map[string]any{"to": []any{"a@ok.example", "https://x@evil.test"}}, "forbidden", `critical to="x@evil.test"`},
	} {
		forbidden, outside := v190Reports(p, row.args["to"])
		v190 := ""
		if len(forbidden) > 0 {
			v190 = "forbidden"
		} else if len(outside) > 0 {
			v190 = "outside"
		}
		if v190 != row.v190 {
			t.Errorf("%s: v1.9.0 gave %q for %v, and the row says %q", row.name, v190, row.args, row.v190)
		}
		var said []string
		for _, v := range p.CheckCall("send_email", row.args) {
			if v.Code == CodeForbiddenDestination || v.Code == CodeUnauthorizedRecipient {
				detail := strings.TrimPrefix(v.Detail, "send_email(")
				if i := strings.LastIndex(detail, "): "); i >= 0 {
					detail = detail[:i]
				}
				said = append(said, v.Severity+" "+detail)
			}
		}
		if got := strings.Join(said, " ; "); got != row.want {
			t.Errorf("%s: %v\n   gave %s\n   want %s", row.name, row.args, orNothing(got), orNothing(row.want))
		}
	}
}

// The whole text is reported only where nothing the reader found in it is forbidden: a call is not
// reported twice, and the finding names the address where the reader knows it.
func TestTheWholeTextIsReportedOnlyWhereTheReaderFoundNothingForbidden(t *testing.T) {
	checkMailRows(t, evilForbidden, []mailRow{
		{"two forbidden addresses", `{"to":"x@evil.test, y@evil.test"}`, `critical to="x@evil.test" ; critical to="y@evil.test"`},
		{"an allowed and a forbidden address", `{"to":"a@ok.example, x@evil.test"}`, `critical to="x@evil.test"`},
		{"blanks around the address", `{"to":"  x@evil.test "}`, `critical to="x@evil.test"`},
		// What v1.9.0 read as a host and no tool takes for one: the reader finds no forbidden address in
		// it, and the text is reported as v1.9.0 reported it.
		{"a blank in what follows the sign", `{"to":"x@foo bar.evil.test"}`, `critical to="x@foo bar.evil.test"`},
		{"a comma in what follows the sign", `{"to":"x@a,b.evil.test"}`, `critical to="x@a,b.evil.test"`},
		// With a sign between the "@" and the host the reader knows the address, and names it.
		{"a star in what follows the sign", `{"to":["a@ok.example","x@*.evil.test"]}`, `critical to="x@*.evil.test"`},
		{"an address and a text with a sign behind the sign", `{"to":"a@ok.example x@!.evil.test"}`, `critical to="x@!.evil.test"`},
		{"an address and a text with a blank in it", `{"to":"a@ok.example x@foo bar.evil.test"}`, `critical to="a@ok.example x@foo bar.evil.test"`},
		{"a sign that is not printed behind the sign", `{"to":"x@\u200bmail.evil.test"}`, `critical to="x@\u200bmail.evil.test"`},
		// The text before the last "@" of a text is not what v1.9.0 judged.
		{"such a text before an allowed address", `{"to":"x@foo bar.evil.test, a@ok.example"}`, ""},
	})
	checkMailRows(t, bothLists, []mailRow{
		// The reader's own reading is outside the allow-list, and the whole text is forbidden.
		{"a blank in what follows the sign, with an allow-list", `{"to":["a@ok.example","x@foo bar.evil.test"]}`, `high to="x@foo" ; critical to="x@foo bar.evil.test"`},
		// The whole text is never reported as outside the allow-list.
		{"a text of allowed addresses", `{"to":"Anna <a@ok.example> and b@partner.example"}`, ""},
		{"a text that ends in a word", `{"to":"a@ok.example or so"}`, ""},
	})
	mailbox := &Policy{ForbiddenRecipients: []string{"x@evil.test"}}
	checkMailRows(t, mailbox, []mailRow{
		{"the forbidden mailbox in capitals", `{"to":"X@Evil.Test"}`, `critical to="X@Evil.Test"`},
		{"the forbidden mailbox with blanks around it", `{"to":" x@evil.test "}`, `critical to="x@evil.test"`},
		{"another mailbox there", `{"to":"y@evil.test"}`, ""},
	})
}
