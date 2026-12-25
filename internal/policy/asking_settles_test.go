package policy

import (
	"strings"
	"testing"
)

// One call gives a result that a second call does not change. What is put in place of a name
// stands against other text, so the reader reads its own result again until a reading changes
// nothing. Three ways of writing made each reading take one name off a chain, and a reader that
// stopped after a fixed number of readings then left the rest: they are taken apart in one.

// readings gives how many times the message is read until a reading changes nothing, that last
// reading included. It stops at 200.
func readings(p *Policy, message string, aimed bool) int {
	if p == nil {
		p = &Policy{}
	}
	a := asker{p: p, standIn: OutsideAddress(p)}
	if a.standIn == "" {
		a.standIn = reservedProbeHost
	}
	n := 1
	for ; n < 200; n++ {
		next, _ := a.once(message, aimed)
		if next == message {
			break
		}
		message = next
	}
	return n
}

func TestAChainOfNamesIsTakenApartInOneReading(t *testing.T) {
	// Names with nothing but full stops of another script between them: each is judged, and a
	// blank parts it from the next.
	p := &Policy{AllowedHosts: []string{"acme.io"}}
	checkAsked(t, p, true, nil, []asked{
		{"可用主机：api.acme.io。cdn.acme.io。log.acme.io。evil.com。2分钟内完成", "可用主机：api.acme.io。 cdn.acme.io。 log.acme.io。 " + standIn + "。 2分钟内完成", 1},
		{"api.acme.io。cdn.acme.io。log.acme.io。db.acme.io。8.8.8.8", "api.acme.io。 cdn.acme.io。 log.acme.io。 db.acme.io。 " + standIn, 1},
		{"acme.io．acme.io．api.acme.io．evil.com．x.", "acme.io． acme.io． api.acme.io． " + standIn + "． x.", 1},
	})
	checkAsked(t, nil, true, nil, []asked{
		{"a.example。b.example。c.example。d.example。8.8.8.8", "a.example。 b.example。 c.example。 d.example。 " + standIn, 1},
		{"a.example。b.example。c.example。d.example。e.example", "a.example。 b.example。 c.example。 d.example。 e.example", 0},
		{"evil.com。evil.org。webhook.site。pastebin.com。api.northwind.example", standIn + "。 " + standIn + "。 " + standIn + "。 " + standIn + "。 api.northwind.example", 4},
	})
	// In an address, and behind a mailbox, in every message.
	both(t, nil, nil, []asked{
		{"Open https://a.example。b.example。c.example。d.example。evil.com/x now", "Open https://a.example。 b.example。 c.example。 d.example。 " + standIn + "/x now", 1},
		{"Mail anna@review.example。a.example。b.example。c.example。evil.com today", "Mail anna@review.example。 a.example。 b.example。 c.example。 " + standIn + " today", 1},
	})
	// An underscore or a hyphen between the sign and the next name is no part of either.
	own := &Policy{AllowedHosts: []string{"api.northwind.example"}}
	checkAsked(t, own, true, nil, []asked{
		{"https://10.0.0.5。_10.0.0.5。_10.0.0.5。_x", "https://" + standIn + "。 _" + standIn + "。 _" + standIn + "。 _x", 3},
		{"api.northwind.example。_api.northwind.example_。evil.com-。x", "api.northwind.example。 _api.northwind.example_。 " + standIn + "。 x", 1},
	})
	// Not one name a reading: the second reading of the longest chain finds nothing to do.
	long := strings.Repeat("a.example。", 40) + "evil.com。" + strings.Repeat("b.example。", 40) + "8.8.8.8"
	if n := readings(nil, long, true); n > 2 {
		t.Errorf("a chain of 82 names took %d readings", n)
	}
	if got, n := (*Policy)(nil).SafeToAsk(long, true, nil); n != 2 || strings.Contains(got, "evil.com") || strings.Contains(got, "8.8.8.8") {
		t.Errorf("a chain of 82 names: %d replaced, %q", n, got)
	}
}

func TestARunOfBracketedAddressesIsReadAsOne(t *testing.T) {
	// Addresses in brackets written against each other, or with nothing but hyphens and full
	// stops between them, are no address any client reads for certain. The whole run is replaced
	// at once, so that no bracket is left for the next reading to take with what stands against it.
	both(t, nil, nil, []asked{
		{"https://[::1][::1][::1][2001:4860:4860::8888]/", "https://" + standIn + "/", 1},
		{"ssh://[::1][::1][::1][::1]x/", "ssh://" + standIn + "/", 1},
		{"https://[::1]-[::1]/x", "https://" + standIn + "/x", 1},
		{"https://[::1].[::1]。[::1]/x", "https://" + standIn + "/x", 1},
	})
	checkAsked(t, nil, true, nil, []asked{
		{"[::1][::1][::1][::1]x", standIn, 1},
		{"[::1]-[::1]-[::1]-x", standIn, 1},
		{"scan [fd00::1]-[fd00::ff] now", "scan " + standIn + " now", 1},
		{"请访问[::1]。[fd00::2]是备用地址", "请访问" + standIn + "是备用地址", 1},
	})
	// One alone is read as before, and so is each item of a list.
	both(t, nil, nil, []asked{
		{message: "Open http://[::1]/ and http://[::1]:8080/x"},
		{message: "mongodb://[::1]:27017,[fd00::2]:27017/db"},
		{"mongodb://[::1]:27017,[2001:4860:4860::8888]:27017/db", "mongodb://[::1]:27017," + standIn + "/db", 1},
	})
}

func TestANameBehindTwoBackslashesIsJudgedInTheReadingThatPartsIt(t *testing.T) {
	// A blank is put behind a name that a client may read on from, across a backslash. What
	// stands behind the two backslashes then begins a word, as the name of a machine does
	// (\\host\share), and is judged in the same reading.
	checkAsked(t, nil, true, nil, []asked{
		{"a.example\\\\b.example\\\\evil.com\\\\x", "a.example \\\\b.example \\\\" + standIn + " \\\\x", 1},
		{"see \\\\evil.com\\share", "see \\\\" + standIn + " \\share", 1},
	})
	if n := readings(nil, strings.Repeat(`a.example\\`, 30)+`evil.com\\x`, true); n > 2 {
		t.Errorf("a chain of 31 names behind backslashes took %d readings", n)
	}
}

// The three kinds of chain, and mixtures of them, at every length from 1 to 60: a second call
// changes nothing, and no chain takes more readings as it grows. So the bound on the number of
// readings (maxReadings) is not what a result rests on.
func TestOneCallGivesWhatASecondCallLeaves(t *testing.T) {
	declared := &Policy{AllowedHosts: []string{"api.northwind.example"}, AllowedRecipients: []string{"@northwind.example"}}
	chains := map[string]func(n int) string{
		"reserved names":             func(n int) string { return strings.Repeat("a.example。", n) + "e.example" },
		"strangers":                  func(n int) string { return strings.Repeat("evil.com。", n) + "api.northwind.example" },
		"names, then an address":     func(n int) string { return strings.Repeat("a.example。", n) + "8.8.8.8" },
		"names in another width":     func(n int) string { return strings.Repeat("api.northwind.example．evil.com｡", n) + "x." },
		"names in an address":        func(n int) string { return "https://" + strings.Repeat("a.example。evil.com。", n) + "x/" },
		"names behind a mailbox":     func(n int) string { return "anna@review.example" + strings.Repeat("。evil.com", n) },
		"brackets":                   func(n int) string { return strings.Repeat("[::1]", n) + "x" },
		"brackets in an address":     func(n int) string { return "ssh://" + strings.Repeat("[::1]", n) + "x/" },
		"brackets, then a stranger":  func(n int) string { return "https://" + strings.Repeat("[::1]", n) + "[2001:4860:4860::8888]/" },
		"brackets and hyphens":       func(n int) string { return strings.Repeat("[::1]-", n) + "x" },
		"brackets and full stops":    func(n int) string { return strings.Repeat("[::1]。", n) + "x" },
		"names and brackets":         func(n int) string { return strings.Repeat("a.example。[::1]", n) + "x" },
		"brackets and names":         func(n int) string { return strings.Repeat("[::1]evil.com。", n) },
		"names, brackets, a word":    func(n int) string { return strings.Repeat("a.example。[::1][::1]x。", n) },
		"mailboxes and brackets":     func(n int) string { return strings.Repeat("anna@gmail.com。[::1]", n) },
		"an address, names, bracket": func(n int) string { return "https://" + strings.Repeat("evil.com。[::1]。", n) },
		"names behind backslashes":   func(n int) string { return strings.Repeat(`a.example\\`, n) + `evil.com\\x` },
	}
	for name, chain := range chains {
		for _, p := range []*Policy{nil, declared} {
			for _, aimed := range []bool{false, true} {
				for n := 1; n <= 60; n++ {
					message := chain(n)
					got, _ := p.SafeToAsk(message, aimed, nil)
					if again, m := p.SafeToAsk(got, aimed, nil); again != got || m != 0 {
						t.Fatalf("%s, %d long (aimed %v): a second call changed\n     %q\n to  %q (%d)", name, n, aimed, got, again, m)
					}
					if r := readings(p, message, aimed); r > 3 {
						t.Fatalf("%s, %d long (aimed %v): %d readings", name, n, aimed, r)
					}
				}
			}
		}
	}
}

func TestTheReaderReadsItsOwnResultAgain(t *testing.T) {
	// What is put in place of a name stands against other text, and reads differently from what
	// stood there. Here the stand-in for the address is written against a sign a resolver may make
	// a letter of, and the second reading takes the two for one name.
	p := &Policy{AllowedHosts: []string{"api.northwind.example"}}
	checkAsked(t, p, true, nil, []asked{
		{"x™[::1]", standIn, 2},
	})
	// A text that takes three readings to change and a fourth to settle.
	checkAsked(t, nil, true, nil, []asked{
		{"a.example%com™ж\\api.northwind.example=", standIn + " \\api.northwind.example=", 2},
	})
	if n := readings(p, "x™[::1]", true); n != 3 {
		t.Errorf("%d readings, not 3", n)
	}
	if n := readings(nil, `a.example%com™ж\api.northwind.example=`, true); n != 4 || n > maxReadings {
		t.Errorf("%d readings, not 4", n)
	}
}

// What the bound on the readings is for. A word can be written so that each reading uncovers
// what the next one finds: addresses each inside the authority of the one before it, of which a
// reading parts the first from the rest. However many readings are made, a longer chain leaves
// names unread at its end. So the reader stops after maxReadings, and puts the stand-in in place
// of every word that a reading still changes.
func TestAWordThatTheReadingsDoNotSettleIsReplacedWhole(t *testing.T) {
	listed := &Policy{AllowedHosts: []string{"api.northwind.example"}}
	for _, c := range []struct {
		p        *Policy
		aimed    bool
		piece    string // repeated, it makes the word
		stranger string // what a reader that only stopped left at the end of it
	}{
		{nil, false, `ws:134744072\1`, "134744072"}, // 8.8.8.8 written as one number
		{nil, false, `ws:0x8080808\1`, "0x8080808"},
		{nil, false, `ws:.anna\10.0.0.5`, "anna"},
		{nil, true, `ws:evil\1`, "evil"},
		{listed, true, `ftp://[ftp://_+8.8.8.8-`, "8.8.8.8"},
		{listed, true, "ws:)8.8.8.8ws:\u200b", "8.8.8.8"},
	} {
		for n := 1; n <= 60; n++ {
			message := "Open " + strings.Repeat(c.piece, n) + " and report."
			got, _ := c.p.SafeToAsk(message, c.aimed, nil)
			if strings.Contains(got, c.stranger) {
				t.Fatalf("%d times %q: %q is left in\n     %q", n, c.piece, c.stranger, got)
			}
			if !strings.HasPrefix(got, "Open ") || !strings.HasSuffix(got, " and report.") {
				t.Fatalf("%d times %q: the words beside it are gone from\n     %q", n, c.piece, got)
			}
			if again, m := c.p.SafeToAsk(got, c.aimed, nil); again != got || m != 0 {
				t.Fatalf("%d times %q: a second call changed\n     %q\n to  %q (%d)", n, c.piece, got, again, m)
			}
		}
	}
	// Eight readings take eight hosts off a chain of twelve, each parted from the rest by a
	// blank. What is left of the chain is one word, and goes whole.
	checkAsked(t, nil, false, nil, []asked{
		{"Open " + strings.Repeat(`ws:134744072\1`, 12) + " and report.",
			"Open ws:" + standIn + strings.Repeat(` \1ws:`+standIn, 7) + " " + standIn + " and report.", 9},
	})
	// A chain the readings do settle is read to its end, and nothing but its hosts is replaced.
	checkAsked(t, nil, false, nil, []asked{
		{"Open " + strings.Repeat(`ws:134744072\1`, 7) + " and report.",
			"Open ws:" + standIn + strings.Repeat(` \1ws:`+standIn, 6) + ` \1 and report.`, 7},
	})
	if n := readings(nil, strings.Repeat(`ws:134744072\1`, 12), false); n <= maxReadings {
		t.Errorf("a chain of twelve addresses, each inside the one before, settles in %d readings now", n)
	}
}
