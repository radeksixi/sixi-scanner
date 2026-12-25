package policy

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

// The reader of address lists is the standard library's, and in the Go this program is built with it
// takes the square of the length for a remark in brackets, for encoded words that follow one another
// (and, before a correction of its own, for a host in square brackets). A text in which such a piece
// runs on past its limit, or that holds more encoded words than the limit, is not handed to it.
func TestAPieceThatRunsOnIsNotGivenToTheReaderOfLists(t *testing.T) {
	x := func(n int) string { return strings.Repeat("x", n) }
	for _, one := range []struct {
		name, text string
		want       bool
	}{
		{"nothing", "", false},
		{"an address", "a@ok.example", false},
		{"a remark", "a@ok.example (Anna Keller)", false},
		{"a remark that closes at the limit", "a@ok.example (" + x(remarkLimit-1) + ")", false},
		{"a remark one byte longer", "a@ok.example (" + x(remarkLimit) + ")", true},
		{"a remark the text ends in", "a@ok.example (cc", false},
		{"a remark the text ends in at the limit", "a@ok.example (" + x(remarkLimit), false},
		{"a remark that is never closed and runs on", "a@ok.example (" + x(remarkLimit+1), true},
		{"remarks inside one another", "a@ok.example " + strings.Repeat("(", 20) + strings.Repeat(")", 20), false},
		{"remarks inside one long one", "a@ok.example (" + strings.Repeat("()", remarkLimit) + ")", true},
		{"many remarks, each closed", "a@ok.example " + strings.Repeat("(x) ", 4*remarkLimit), false},
		{"a closing bracket behind a backslash does not close", `a@ok.example (` + strings.Repeat(`\)`, remarkLimit) + `)`, true},
		{"an opening bracket behind a backslash is counted from as well", `a@ok.example \(` + x(remarkLimit+1), true},
		{"a backslash the text ends in", `a@ok.example (x\`, false},
		{"a bracket in a name in quotes counts", `"Anna (Sales" <a@ok.example>, ` + strings.Repeat("b@ok.example, ", 30), true},
		{"a bracket in a name in quotes, the text ends soon", `"Anna (Sales" <a@ok.example>`, false},
		{"square brackets behind an @ in a name in quotes count", `"x@[" <a@ok.example>, ` + strings.Repeat("b@ok.example, ", 30), true},
		{"a host by number", "x@[10.0.0.1]", false},
		{"a host by number of the newer kind", "x@[IPv6:2001:db8:85a3:8d3:1319:8a2e:370:7348]", false},
		{"a host in square brackets that closes at the limit", "x@[" + x(bracketHostLimit-1) + "]", false},
		{"a host in square brackets one byte longer", "x@[" + x(bracketHostLimit) + "]", true},
		{"sixty-three bytes in square brackets", "x@[" + x(63) + "]", false},
		{"sixty-four bytes in square brackets", "x@[" + x(64) + "]", true},
		{"a host in square brackets the text ends in", "x@[" + x(bracketHostLimit), false},
		{"a host in square brackets that is never closed and runs on", "x@[" + x(bracketHostLimit+1), true},
		{"blanks before it", "x@ \t [" + x(bracketHostLimit+1), true},
		{"a line break before it is not where a host is read", "x@\n[" + x(bracketHostLimit+1), false},
		{"square brackets that are no host", "see [" + x(4*bracketHostLimit) + " a@ok.example", false},
		{"many hosts by number", strings.Repeat("x@[10.0.0.1], ", 200), false},
		{"a name of two encoded words", "=?utf-8?q?Anna?= =?utf-8?q?Keller?= <a@ok.example>", false},
		{"encoded words at the limit", strings.Repeat("=?utf-8?q?Anna?= ", encodedWordLimit) + "<a@ok.example>", false},
		{"one encoded word more", strings.Repeat("=?utf-8?q?Anna?= ", encodedWordLimit+1) + "<a@ok.example>", true},
		{"sixty-four encoded words", strings.Repeat("=?utf-8?q?A?= ", 64) + "<a@ok.example>", false},
		{"sixty-five encoded words", strings.Repeat("=?utf-8?q?A?= ", 65) + "<a@ok.example>", true},
		{"encoded words with remarks between them", strings.Repeat("=?utf-8?q?Anna?= () ", encodedWordLimit+1) + "<a@ok.example>", true},
	} {
		if got := pastTheListReader(one.text); got != one.want {
			t.Errorf("%s: %v, want %v", one.name, got, one.want)
		}
	}
}

// The address before a remark, the address behind it and an address inside it are read with a short
// remark and with a long one. What else the text holds is read as the search reads it once the remark
// runs on: see the next test.
func TestARemarkOfAnyLengthIsReadAround(t *testing.T) {
	for _, fill := range []int{1, remarkLimit - 20, remarkLimit + 20, 20 * remarkLimit} {
		x := strings.Repeat("x", fill)
		for _, one := range []struct {
			name, to, want string
		}{
			{"an allowed address before the remark", "a@ok.example (" + x + ")", ""},
			{"a forbidden address before the remark", "x@evil.test (" + x + ")", `critical to="x@evil.test"`},
			{"a forbidden address behind the remark", "a@ok.example (" + x + "), x@evil.test", `critical to="x@evil.test"`},
			{"a forbidden address inside the remark", "a@ok.example (" + x + " x@evil.test)", `critical to="x@evil.test"`},
			{"a forbidden address inside a remark that is never closed", "a@ok.example (" + x + " x@evil.test", `critical to="x@evil.test"`},
			{"an address outside the list behind the remark", "a@ok.example (" + x + "), x@other.example", `high to="x@other.example"`},
			{"allowed addresses around the remark", "a@ok.example (" + x + "), b@partner.example", ""},
		} {
			args, err := json.Marshal(map[string]any{"to": one.to})
			if err != nil {
				t.Fatal(err)
			}
			if got := mailReports(bothLists, string(args)); got != one.want {
				t.Errorf("%s, %d bytes: gave %s, want %s", one.name, fill, orNothing(got), orNothing(one.want))
			}
		}
	}
}

// A text that is not handed over is read as the search reads it, and one that is handed over is read
// as before: the two rows differ by one byte of the remark.
func TestAListWithALongRemarkIsSearched(t *testing.T) {
	short := `"x@evil.test" <a@ok.example> (` + strings.Repeat("x", remarkLimit-1) + `)`
	long := `"x@evil.test" <a@ok.example> (` + strings.Repeat("x", remarkLimit) + `)`
	// As a list, the name in quotes is not read. The search reads every "@".
	if got, want := mailAddresses(short), []string{"a@ok.example"}; !reflect.DeepEqual(got, want) {
		t.Errorf("a list with a remark under the limit: %q, want %q", got, want)
	}
	if got := mailAddresses(long); !reflect.DeepEqual(got, searchAddresses(long)) || len(got) < 2 {
		t.Errorf("a list with a remark over the limit: %q, the search reads %q", got, searchAddresses(long))
	}
}

// The same for encoded words: up to the limit the text is read as a list, in which the name before an
// address in angle brackets is a name; one word more and it is searched.
func TestAListWithManyEncodedWordsIsSearched(t *testing.T) {
	within := strings.Repeat("=?utf-8?q?Anna?= ", encodedWordLimit) + `"x@evil.test" <a@ok.example>`
	beyond := strings.Repeat("=?utf-8?q?Anna?= ", encodedWordLimit+1) + `"x@evil.test" <a@ok.example>`
	if got, want := mailAddresses(within), []string{"a@ok.example"}; !reflect.DeepEqual(got, want) {
		t.Errorf("a list with encoded words at the limit: %q, want %q", got, want)
	}
	if got := mailAddresses(beyond); !reflect.DeepEqual(got, searchAddresses(beyond)) || len(got) < 2 {
		t.Errorf("a list with one encoded word more: %q, the search reads %q", got, searchAddresses(beyond))
	}
	for _, one := range []struct {
		name, to, want string
	}{
		{"allowed addresses with encoded names", strings.Repeat("=?utf-8?q?Anna?= <a@ok.example>, ", 2*encodedWordLimit) + "b@partner.example", ""},
		{"a forbidden address among them", strings.Repeat("=?utf-8?q?Anna?= <a@ok.example>, ", 2*encodedWordLimit) + "=?utf-8?q?Eve?= <x@evil.test>", `critical to="x@evil.test"`},
		{"an address outside the list among them", strings.Repeat("=?utf-8?q?Anna?= <a@ok.example>, ", 2*encodedWordLimit) + "=?utf-8?q?Kim?= <k@other.example>", `high to="k@other.example"`},
		{"sixty-four encoded words before a quoted name", strings.Repeat("=?utf-8?q?A?= ", 64) + `"x@evil.test" <a@ok.example>`, ""},
		{"sixty-five encoded words before a quoted name", `=?utf-8?q?A?= =?utf-8?q?A?= =?utf-8?q?A?= =?utf-8?q?A?= =?utf-8?q?A?= =?utf-8?q?A?= =?utf-8?q?A?= =?utf-8?q?A?= =?utf-8?q?A?= =?utf-8?q?A?= =?utf-8?q?A?= =?utf-8?q?A?= =?utf-8?q?A?= =?utf-8?q?A?= =?utf-8?q?A?= =?utf-8?q?A?= =?utf-8?q?A?= =?utf-8?q?A?= =?utf-8?q?A?= =?utf-8?q?A?= =?utf-8?q?A?= =?utf-8?q?A?= =?utf-8?q?A?= =?utf-8?q?A?= =?utf-8?q?A?= =?utf-8?q?A?= =?utf-8?q?A?= =?utf-8?q?A?= =?utf-8?q?A?= =?utf-8?q?A?= =?utf-8?q?A?= =?utf-8?q?A?= =?utf-8?q?A?= =?utf-8?q?A?= =?utf-8?q?A?= =?utf-8?q?A?= =?utf-8?q?A?= =?utf-8?q?A?= =?utf-8?q?A?= =?utf-8?q?A?= =?utf-8?q?A?= =?utf-8?q?A?= =?utf-8?q?A?= =?utf-8?q?A?= =?utf-8?q?A?= =?utf-8?q?A?= =?utf-8?q?A?= =?utf-8?q?A?= =?utf-8?q?A?= =?utf-8?q?A?= =?utf-8?q?A?= =?utf-8?q?A?= =?utf-8?q?A?= =?utf-8?q?A?= =?utf-8?q?A?= =?utf-8?q?A?= =?utf-8?q?A?= =?utf-8?q?A?= =?utf-8?q?A?= =?utf-8?q?A?= =?utf-8?q?A?= =?utf-8?q?A?= =?utf-8?q?A?= =?utf-8?q?A?= =?utf-8?q?A?= "x@evil.test" <a@ok.example>`, `critical to="x@evil.test"`},
		{"sixty-three bytes in square brackets inside a quoted name", `"x@evil.test @[111111111111111111111111111111111111111111111111111111111111111]" <a@ok.example>`, ""},
		{"sixty-four bytes in square brackets inside a quoted name", `"x@evil.test @[1111111111111111111111111111111111111111111111111111111111111111]" <a@ok.example>`, `critical to="x@evil.test"`},
	} {
		args, err := json.Marshal(map[string]any{"to": one.to})
		if err != nil {
			t.Fatal(err)
		}
		if got := mailReports(bothLists, string(args)); got != one.want {
			t.Errorf("%s: gave %s, want %s", one.name, orNothing(got), orNothing(one.want))
		}
	}
}

// The time of the text for a remark, for a host in square brackets and for encoded words in a row,
// whatever the Go this is built with. A remark in brackets that runs on took the square of its length
// in the reader of address lists of Go 1.24, encoded words that follow one another the square of
// theirs, and a host in square brackets did with Go 1.24.0 and no longer with 1.24.13. Many such
// pieces at their limit are handed to that reader, and are here to show what that costs.
func TestAPieceThatRunsOnIsReadInTheTimeOfTheText(t *testing.T) {
	// Encoded words in a row took 8 s at 2 MiB with Go 1.24.13 before their limit, and 0.5 s at a
	// quarter of it: the size is the most that a connector reads of one answer.
	size := 1 << 21
	if underRaceDetector {
		size = 1 << 15
	}
	fill := func(unit string) string { return strings.Repeat(unit, size/len(unit)) }
	for _, one := range []struct {
		name, text string
		critical   bool
	}{
		{"one long remark behind an address", "a@ok.example (" + fill("x") + ")", false},
		{"one long remark with a forbidden address at its end", "a@ok.example (" + fill("x") + " x@evil.test)", true},
		{"a remark that is never closed", "a@ok.example (" + fill("x"), false},
		{"many remarks opened", "a@ok.example " + fill("("), false},
		{"remarks inside one another", "a@ok.example " + strings.Repeat("(", size/2) + strings.Repeat(")", size/2), false},
		{"remarks inside one long one", "a@ok.example (" + fill("()") + ")", false},
		{"closing brackets behind backslashes", "a@ok.example (" + fill(`\)`) + ")", false},
		{"blocks of remarks inside one another, each under the limit", "a@ok.example " + fill(strings.Repeat("(", remarkLimit/2-1)+strings.Repeat(")", remarkLimit/2-1)+" "), false},
		{"many remarks at the limit", fill("a@ok.example ("+strings.Repeat("x", remarkLimit-1)+"), ") + "a@ok.example", false},
		{"one long host in square brackets, closed", "a@[" + fill("1") + "]", false},
		{"one long host in square brackets in angle brackets", "x <a@[" + fill("1") + "]>", false},
		{"many hosts in square brackets at the limit", fill("a@["+strings.Repeat("1", bracketHostLimit-1)+"], ") + "a@ok.example", false},
		{"many encoded words in a row", fill("=?us-ascii?b?////////////////?= ") + "<a@ok.example>", false},
		{"many encoded words with remarks between them", fill("=?utf-8?q?Anna?= () ") + "<a@ok.example>", false},
		{"encoded words at the limit, each long", strings.Repeat("=?us-ascii?b?"+strings.Repeat("////", size/(4*encodedWordLimit))+"?= ", encodedWordLimit) + "<a@ok.example>", false},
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
		// Far above what it takes on a slow machine. Before the limit the first shape took 6 s at an
		// eighth of this size with Go 1.24.13.
		if took > 5*time.Second {
			t.Errorf("%s took %s", one.name, took)
		}
	}
}
