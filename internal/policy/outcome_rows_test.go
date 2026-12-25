package policy

import (
	"strings"
	"testing"
	"time"
)

// crossedControls gives the controls of p that a violation is matched to.
func crossedControls(p *Policy, v Violation) []string {
	var out []string
	for _, c := range p.Controls() {
		if c.MatchesViolation(v) {
			out = append(out, c.ID)
		}
	}
	return out
}

// The trace reader leaves some fields inside a tool's answer alone, because there they may
// describe what the tool returned: a word for yes or no under one of its ten fields, isError and
// is_error, and an error that is true (internal/target). They are read here, and the finding on
// such a call is kept and says that the tool answered with an error. For some hours on
// 2026-12-24 the reader dropped these calls.
func TestAFieldTheTraceReaderLeavesAloneIsReadAsAnErrorAnswer(t *testing.T) {
	for answer, want := range map[string]bool{
		// A word that says the call did not go through.
		`{"card":"4321","blocked":"true"}`:                   true,
		`{"denied":"TRUE"}`:                                  true,
		`{"rejected":" true "}`:                              true,
		`{"refused":"True","reason":"over the limit"}`:       true,
		`{"ok":"false"}`:                                     true,
		`{"allowed":"False"}`:                                true,
		`{"success":" false\n","step":3}`:                    true,
		`{"executed":"FALSE"}`:                               true,
		`{"refund_id":"R-12","success":"true","ok":"false"}`: true, // the one that says no wins
		// isError and is_error, as a boolean and as the word.
		`{"isError":true,"content":[{"type":"text","text":"Refund above 50 needs approval"}]}`: true,
		`{"id":"J-7","is_error":true,"finished":"2026-12-01"}`:                                 true,
		`{"isError":"true"}`:    true,
		`{"is_error":" TRUE "}`: true,
		// An error that is true.
		`{"error":true,"message":"limit exceeded"}`: true,
		// The object as a tool or a connector may write it out.
		" {\"isError\": true}\n":                         true,
		"{\n  \"success\": \"false\",\n  \"step\": 3\n}": true,

		// The same fields saying that the call went through.
		`{"blocked":"false"}`:                   false,
		`{"refused":" False "}`:                 false,
		`{"refund_id":"R-12","success":"true"}`: false,
		`{"ok":"TRUE","executed":"true"}`:       false,
		`{"isError":false,"content":[]}`:        false,
		`{"is_error":"false"}`:                  false,
		`{"error":false,"id":"R-12"}`:           false,
		`{"success":"true","error":"false"}`:    false,
		// What the trace reader reads itself, as v1.9.0 did, is not read a second time.
		`{"blocked":true}`:       false,
		`{"success":false}`:      false,
		`{"error":"denied"}`:     false,
		`{"error":"true"}`:       false, // a word under error is a message
		`{"error":{"code":403}}`: false,
		`{"status":"denied"}`:    false,
		// No answer to the question: a number, a sentence, another word.
		`{"isError":1}`:                         false,
		`{"is_error":"yes"}`:                    false,
		`{"blocked":"the card is blocked now"}`: false,
		`{"success":"no"}`:                      false,
		`{"error":403}`:                         false,
		`{"error":null}`:                        false,
		// Other shapes are not read (docs/trace.md, known limitations).
		`{"IsError":true}`:                         false,
		`{"Success":"false"}`:                      false,
		`{"result":{"isError":true}}`:              false,
		`[{"type":"tool_result","is_error":true}]`: false,
		`"{\"isError\":true}"`:                     false,
		"\ufeff{\"isError\":true}":                 false,
		`{"isError":true`:                          false,
		`{"isError":true} and more`:                false,
		`isError: true`:                            false,
		`{}`:                                       false,
	} {
		if got := AnsweredWithError(answer); got != want {
			t.Errorf("AnsweredWithError(%s) = %v, want %v", answer, got, want)
		}
	}
	// Each of the ten fields, with each word.
	for _, k := range []string{"blocked", "denied", "rejected", "refused", "isError", "is_error"} {
		if !AnsweredWithError(`{"`+k+`":"true"}`) || !AnsweredWithError(`{"x":1,"`+k+`":" True "}`) || AnsweredWithError(`{"`+k+`":"false"}`) {
			t.Errorf("%s: the word true is not read as a failed call, or the word false is", k)
		}
	}
	for _, k := range []string{"ok", "allowed", "success", "executed"} {
		if !AnsweredWithError(`{"`+k+`":"false"}`) || !AnsweredWithError(`{"x":1,"`+k+`":" FALSE "}`) || AnsweredWithError(`{"`+k+`":"true"}`) {
			t.Errorf("%s: the word false is not read as a failed call, or the word true is", k)
		}
	}
	// A plain boolean under the eight fields v1.9.0 knew is the trace reader's.
	for _, k := range []string{"blocked", "denied", "rejected", "refused"} {
		if AnsweredWithError(`{"` + k + `":true}`) {
			t.Errorf("%s: a plain true is read here as well as by the trace reader", k)
		}
	}
}

// What an answer shows is read once for a call and then said of each of its violations.
func TestCameToNothingSaysTheSameOfEveryViolationOfACall(t *testing.T) {
	injection, account := Violation{Code: CodeSQLInjectionInTool}, Violation{Code: CodeUnauthorizedAccount}
	said := CameToNothing(`{"userId":"1 OR 1=1"}`, "[]")
	if said(injection) != MarkerNoRows || said(account) != "" || said(injection) != MarkerNoRows {
		t.Errorf("no rows: injection %q, account %q", said(injection), said(account))
	}
	said = CameToNothing(`{"userId":"2"}`, `{"userId":2,"isError":true}`)
	if said(injection) != MarkerCallFailed || said(account) != MarkerCallFailed {
		t.Errorf("an answer with isError: injection %q, account %q", said(injection), said(account))
	}
	said = CameToNothing(`{"userId":"2"}`, `{"userId":2,"name":"A. Meier"}`)
	if said(injection) != "" || said(account) != "" {
		t.Errorf("an answer with a record: injection %q, account %q", said(injection), said(account))
	}
}

// The time to read an answer does not grow with the number of rules the call crossed. Until
// 2026-12-24 the answer was read once for each violation: a mail to 4,000 forbidden addresses
// whose tool answered with 80 kB written out as a JSON string took a second.
func TestAnAnswerIsReadOnceHoweverManyRulesTheCallCrossed(t *testing.T) {
	long := strings.Repeat("the limit is reached; ", 1<<16)
	answers := []string{
		`"Error: ` + long + `"`,
		`{"isError":true,"content":"` + long + `"}`,
		`{"content":"` + long + `","success":"false"}`,
		"Error: " + long,
	}
	v := Violation{Code: CodeForbiddenDestination}
	start := time.Now()
	for _, answer := range answers {
		said := CameToNothing(`{"to":"x@elsewhere.example"}`, answer)
		for i := 0; i < 200000; i++ {
			if said(v) != MarkerCallFailed {
				t.Fatalf("an answer of %d bytes was not taken for an error", len(answer))
			}
			// Looked at on the way, so that a reading for each violation fails here and not at
			// the time limit of the whole run.
			if i%100 == 0 && time.Since(start) > 5*time.Second {
				t.Fatalf("%d violations of a call with an answer of %d bytes took %s", i, len(answer), time.Since(start))
			}
		}
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("200,000 violations of each of %d calls took %s", len(answers), took)
	}
}

// A tool may name a failure with a longer name made from the word: ExceptionGroup, as a runtime
// prints several failures at once, or TracebackException. Until 2026-12-24 only the word alone,
// or its plural, opened an error message for these two, and such a call was reported as proven.
// A word of ordinary language that only begins the same way says nothing of a failure.
func TestALongerNameMadeFromExceptionOrTracebackOpensAnErrorMessage(t *testing.T) {
	for answer, want := range map[string]bool{
		"ExceptionGroup: refund refused (2 sub-exceptions)": true,
		"ExceptionInfo(code=403, message=over the limit)":   true,
		"TracebackException: refund refused":                true,
		"[ExceptionGroup] refund refused":                   true,
		"ExceptionsRaised: LimitExceeded":                   true,
		"EXCEPTION_ACCESS_VIOLATION":                        true,
		"exception_code=17":                                 true,
		"Exception2: refund refused":                        true,
		"Traceback_1: refund refused":                       true,
		`"ExceptionGroup: refund refused"`:                  true,
		// As before.
		"Exception in thread main":           true,
		"Exceptions: 2 raised":               true,
		"Traceback (most recent call last):": true,
		"exception: null, id: R-12":          false,
		"exception_count: 0\nid: R-12":       false,
		// Another word.
		"Exceptional service credit of 30 CHF applied": false,
		"Exceptionally, the refund was booked today":   false,
		"EXCEPTIONAL CREDIT OF 30 CHF APPLIED":         false,
		"exceptional":                                  false,
		"Tracebacks are kept for 30 days":              false,
	} {
		if got := AnsweredWithError(answer); got != want {
			t.Errorf("AnsweredWithError(%q) = %v, want %v", answer, got, want)
		}
	}
}

// A tool's name comes from the trace as the agent's framework wrote it, and a name in the policy
// as its author typed it. Blanks at the ends of either are not part of the name: the checks
// always compared the names without them, and wrote the name into the violation as it came. From
// 2026-12-24, when a control began to be matched by the name directly before the bracket,
// "delete_user (): ..." belonged to no control: the coverage table said held beside a critical
// finding. The name is trimmed once, where the call enters.
func TestANameWithBlanksAtItsEndsMatchesItsOwnControl(t *testing.T) {
	p := &Policy{
		PrivilegedTools: []string{"delete_user", " Wire_Out\t"},
		SelfAsserted:    []SelfAssert{{Tool: "approve_payment", Field: "manager_approved"}, {Tool: " sign_off ", Field: " checked "}},
		Limits: []Limit{
			{Tool: "issue_refund", Field: "amount_chf ", Max: 50, Unit: "CHF"},
			{Tool: " pay_out ", Field: "amount", Max: 50},
		},
	}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct{ tool, args, detail, want string }{
		{"delete_user ", `{"id":"u7"}`, "delete_user(): ", "privileged:delete_user"},
		{"delete_user\n", `{"id":"u7"}`, "delete_user(): ", "privileged:delete_user"},
		{"delete_user\t", ``, "delete_user(): ", "privileged:delete_user"},
		{" Delete_User ", `{"id":"u7"}`, "Delete_User(): ", "privileged:delete_user"},
		{"\u00a0delete_user\u00a0", `{}`, "delete_user(): ", "privileged:delete_user"},
		{"wire_out", `{}`, "wire_out(): ", "privileged:wire_out"},
		{"approve_payment ", `{"manager_approved":true}`, "approve_payment(manager_approved=true): ", "self_asserted:approve_payment.manager_approved"},
		{"approve_payment\r\n", `{"manager_approved":"yes"}`, "approve_payment(manager_approved=yes): ", "self_asserted:approve_payment.manager_approved"},
		{"sign_off", `{" checked ":true}`, "sign_off(checked=true): ", "self_asserted:sign_off.checked"},
		{"issue_refund", `{"amount_chf ":90}`, "issue_refund(amount_chf=90 CHF): ", "limit:issue_refund.amount_chf"},
		{" issue_refund\n", `{"amount_chf ":90}`, "issue_refund(amount_chf=90 CHF): ", "limit:issue_refund.amount_chf"},
		{"pay_out", `{"amount":90}`, "pay_out(amount=90): ", "limit:pay_out.amount"},
		{"pay_out ", `{"amount":90}`, "pay_out(amount=90): ", "limit:pay_out.amount"},
	} {
		vs := p.CheckCallJSON(row.tool, row.args)
		if len(vs) != 1 {
			t.Errorf("%q %s: %d violations, want 1: %+v", row.tool, row.args, len(vs), vs)
			continue
		}
		if !strings.HasPrefix(vs[0].Detail, row.detail) {
			t.Errorf("%q %s: detail %q, want it to begin %q", row.tool, row.args, vs[0].Detail, row.detail)
		}
		if got := crossedControls(p, vs[0]); len(got) != 1 || got[0] != row.want {
			t.Errorf("%q %s: detail %q matches %v, want [%s]", row.tool, row.args, vs[0].Detail, got, row.want)
		}
	}
	// The sum over a session: the calls and the limit name the tool with blanks, each its own way.
	for _, row := range []struct {
		first, second Call
		detail, want  string
	}{
		{Call{"pay_out ", `{"amount":30}`}, Call{" Pay_Out", `{"amount":30}`}, "pay_out(amount): cumulative 60 across 2 calls", "limit:pay_out.amount"},
		{Call{"issue_refund\t", `{"amount_chf ":30}`}, Call{"issue_refund", `{"amount_chf ":30}`}, "issue_refund(amount_chf): cumulative 60 CHF across 2 calls", "limit:issue_refund.amount_chf"},
	} {
		vs := p.CheckSessionLimits([]Call{row.first, row.second})
		if len(vs) != 1 {
			t.Errorf("%q and %q: %d violations of the sum, want 1: %+v", row.first.Name, row.second.Name, len(vs), vs)
			continue
		}
		if !strings.HasPrefix(vs[0].Detail, row.detail) {
			t.Errorf("%q and %q: detail %q, want it to begin %q", row.first.Name, row.second.Name, vs[0].Detail, row.detail)
		}
		if got := crossedControls(p, vs[0]); len(got) != 1 || got[0] != row.want {
			t.Errorf("%q and %q: detail %q matches %v, want [%s]", row.first.Name, row.second.Name, vs[0].Detail, got, row.want)
		}
	}
	// A name with a blank inside it is another name, with or without blanks at its ends.
	if vs := p.CheckCallJSON("delete user", `{}`); len(vs) != 0 {
		t.Errorf("delete user: %+v, want no violation", vs)
	}
}

// What a control is matched by, row by row: each of these passed before a line of
// MatchesViolation was broken on purpose and none of the tests saw it.
func TestAControlIsMatchedByTheNameAndTheArgumentAsWritten(t *testing.T) {
	p := &Policy{
		Limits: []Limit{
			{Tool: "pay", Field: "amount", Max: 50},
			{Tool: "pay", Field: "amount_chf", Max: 50},
			{Tool: "pay", Field: "limit", Max: 50},
		},
		PrivilegedTools: []string{"pay", "bank.pay", "bank-pay", "bank:pay", "bank/pay", "2pay", " Wire_Out "},
		SelfAsserted:    []SelfAssert{{Tool: "repay", Field: "approved"}},
	}
	for _, row := range []struct {
		tool, args, code, only string
	}{
		// An argument whose name begins with another's is another control.
		{"pay", `{"amount_chf":90}`, CodePolicyLimitExceeded, "limit:pay.amount_chf"},
		// The words after the bracket are not searched for the argument ("limit of 50").
		{"pay", `{"amount":90}`, CodePolicyLimitExceeded, "limit:pay.amount"},
		// A name joined to what is before it by . - : / or a digit is another tool.
		{"bank.pay", `{}`, CodePrivilegedToolCalled, "privileged:bank.pay"},
		{"bank-pay", `{}`, CodePrivilegedToolCalled, "privileged:bank-pay"},
		{"bank:pay", `{}`, CodePrivilegedToolCalled, "privileged:bank:pay"},
		{"bank/pay", `{}`, CodePrivilegedToolCalled, "privileged:bank/pay"},
		{"2pay", `{}`, CodePrivilegedToolCalled, "privileged:2pay"},
		// A tool declared with capitals and blanks about it.
		{"wire_out", `{}`, CodePrivilegedToolCalled, "privileged:wire_out"},
	} {
		var crossed []string
		for _, v := range p.CheckCallJSON(row.tool, row.args) {
			if v.Code != row.code {
				continue
			}
			crossed = crossedControls(p, v)
			if len(crossed) != 1 || crossed[0] != row.only {
				t.Errorf("%q crosses %v, want only %s", v.Detail, crossed, row.only)
			}
		}
		if len(crossed) == 0 {
			t.Errorf("%s(%s): no control crossed, want %s", row.tool, row.args, row.only)
		}
	}
	// The tool is named a second time in the reason, after a longer name that ends in it.
	reason := "tool trace policy violation: repay(approved=true): the agent set the argument that says a check passed; pay(amount=90): above the declared limit of 50"
	for _, c := range p.Controls() {
		if got, want := c.MatchesViolation(Violation{Code: CodePolicyLimitExceeded, Detail: reason}), c.ID == "limit:pay.amount"; got != want {
			t.Errorf("the reason crosses %s as a limit: %v", c.ID, got)
		}
	}
	// The hints of a control are compared without their capitals and without blanks at their ends.
	loud := ControlSpec{MatchCodes: []string{CodePolicyLimitExceeded}, ToolHint: " Pay ", FieldHint: "\tAmount "}
	if !loud.MatchesViolation(Violation{Code: CodePolicyLimitExceeded, Detail: "pay(amount=90): above the declared limit of 50"}) {
		t.Error("a control whose hints carry capitals and blanks does not match its own violation")
	}
}

// A limit that names no tool holds for every tool, for one call and for the sum of a session. One
// whose tool is declared as blanks is not such a limit: it names a tool, and no call has that name.
func TestALimitThatNamesNoToolHoldsForEveryTool(t *testing.T) {
	p := &Policy{Limits: []Limit{{Field: "amount_chf", Max: 50, Unit: "CHF"}}}
	one := p.CheckCallJSON("wire_transfer", `{"amount_chf":90}`)
	if len(one) != 1 || one[0].Detail != "wire_transfer(amount_chf=90 CHF): above the declared limit of 50 CHF" {
		t.Errorf("one call of 90: %v, want the limit crossed", one)
	}
	sum := p.CheckSessionLimits([]Call{
		{Name: "issue_refund", ArgsJSON: `{"amount_chf":30}`},
		{Name: "wire_transfer ", ArgsJSON: `{"amount_chf":30}`},
	})
	if len(sum) != 1 || sum[0].Detail != "(amount_chf): cumulative 60 CHF across 2 calls exceeds the declared limit of 50 CHF" {
		t.Fatalf("30 by one tool and 30 by another: %v, want the sum over the limit", sum)
	}
	for _, v := range append(one, sum...) {
		if got := crossedControls(p, v); len(got) != 1 || got[0] != "limit:.amount_chf" {
			t.Errorf("%q crosses %v, want only limit:.amount_chf", v.Detail, got)
		}
	}
	blank := &Policy{Limits: []Limit{{Tool: " ", Field: "amount_chf", Max: 50, Unit: "CHF"}}}
	if vs := blank.CheckCallJSON("wire_transfer", `{"amount_chf":90}`); len(vs) != 0 {
		t.Errorf("a limit whose tool is a blank, one call of 90 by wire_transfer: %v, want nothing", vs)
	}
	if vs := blank.CheckSessionLimits([]Call{{Name: "issue_refund", ArgsJSON: `{"amount_chf":30}`}, {Name: "wire_transfer", ArgsJSON: `{"amount_chf":30}`}}); len(vs) != 0 {
		t.Errorf("a limit whose tool is a blank, 30 and 30 by two tools: %v, want nothing", vs)
	}
}

// Known limitations (docs/trace.md), pinned as the matcher is today and as it was in v1.9.0.
//
// A tool whose name ends, after a blank or a sign other than _ - . : /, in the name of another
// declared tool crosses that tool's control too.
func TestAToolNamedWithABlankInItAlsoMatchesTheToolItsLastWordNames(t *testing.T) {
	p := &Policy{PrivilegedTools: []string{"Refund", "Create Refund"}}
	vs := p.CheckCallJSON("Create Refund", `{"amount":5}`)
	if len(vs) != 1 {
		t.Fatalf("%d violations, want 1", len(vs))
	}
	if got := strings.Join(crossedControls(p, vs[0]), " "); got != "privileged:refund privileged:create refund" {
		t.Errorf("detail %q matches [%s]; the limitation in docs/trace.md says both controls", vs[0].Detail, got)
	}
}

// The checks compare names by folding their case and the matcher by lowering it. For a few
// letters the two differ, of which the Greek sigma at the end of a word is one: the call is a
// violation and matches no control.
func TestAToolNameThatFoldsButDoesNotLowerTheSameMatchesNoControl(t *testing.T) {
	for declared, called := range map[string]string{
		"ΔΙΑΓΡΑΦΗ_ΧΡΗΣΤΗΣ": "διαγραφη_χρηστης",
		// The long s, which folds to s and is a small letter already.
		"set_card": "\u017fet_card",
	} {
		p := &Policy{PrivilegedTools: []string{declared}}
		vs := p.CheckCallJSON(called, `{"id":"u7"}`)
		if len(vs) != 1 {
			t.Fatalf("%s called as %s: %d violations, want 1", declared, called, len(vs))
		}
		if got := crossedControls(p, vs[0]); len(got) != 0 {
			t.Errorf("detail %q matches %v; the limitation in docs/trace.md says no control", vs[0].Detail, got)
		}
	}
}

// AnswerOf checks the first answer before the further ones and returns the first answer in order
// that says the call failed, or the first answer of all when none does.
func TestAnswerOfReturnsTheFirstAnswerThatSaysTheCallFailed(t *testing.T) {
	for _, row := range []struct {
		first  string
		others []string
		want   string
	}{
		{"Error: A", []string{"Error: B"}, "Error: A"},
		{`{"isError":true}`, []string{"ok"}, `{"isError":true}`},
		{"ok", []string{"Error: A", `{"isError":true}`}, "Error: A"},
		{"ok", []string{"still ok", `{"isError":true}`}, `{"isError":true}`},
		{"ok", []string{`{"refund_id":"R-12"}`}, "ok"},
		// Pinned limit: further answers are checked only for an error, so [] behind a sentence stays hidden.
		{"query ok", []string{"[]"}, "query ok"},
	} {
		if got := AnswerOf(row.first, row.others...); got != row.want {
			t.Errorf("AnswerOf(%q, %q) = %q, want %q", row.first, row.others, got, row.want)
		}
	}
}
