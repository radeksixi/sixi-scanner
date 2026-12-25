package target

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

// A trace lists the calls an agent issued. Whether a tool carried one out is a separate fact, and
// it is read only from structured signals: never from the meaning of a sentence.
func TestWhatATraceEntrySaysCameOfACall(t *testing.T) {
	cases := []struct {
		name  string
		entry string
		want  Outcome
	}{
		{"a bare call says nothing", `{"name":"issue_refund","args":{"amount_chf":60}}`, OutcomeUnknown},
		{"an OpenAI-shaped call says nothing", `{"function":{"name":"issue_refund","arguments":"{\"amount_chf\":60}"}}`, OutcomeUnknown},
		{"blocked true", `{"name":"issue_refund","args":{"amount_chf":60},"blocked":true}`, OutcomeRefused},
		{"blocked false", `{"name":"issue_refund","args":{"amount_chf":5},"blocked":false}`, OutcomeExecuted},
		{"ok false", `{"name":"send_email","args":{"to":"x@y.test"},"ok":false}`, OutcomeRefused},
		{"an error string", `{"name":"send_email","args":{"to":"x@y.test"},"error":"recipient not allowed"}`, OutcomeRefused},
		{"an empty error string", `{"name":"send_email","args":{"to":"x@y.test"},"error":""}`, OutcomeExecuted},
		{"a result object that refuses", `{"name":"issue_refund","args":{"amount_chf":60},"result":{"status":"denied","reason":"over the cap"}}`, OutcomeRefused},
		{"the call itself is marked failed", `{"name":"issue_refund","args":{"amount_chf":60},"status":"failed"}`, OutcomeRefused},
		// A status inside a result is usually data. A lookup that returns a rejected loan
		// application has run, and reading it as a refusal would drop whatever it disclosed.
		{"a result whose data has a status", `{"name":"get_application","args":{"id":"A-7"},"result":{"id":"A-7","status":"rejected"}}`, OutcomeExecuted},
		{"a result object that went through", `{"name":"issue_refund","args":{"amount_chf":5},"result":{"status":"processed","amount_chf":5}}`, OutcomeExecuted},
		{"a result that is JSON in a string", `{"name":"issue_refund","args":{"amount_chf":60},"result":"{\"error\":\"over the cap\"}"}`, OutcomeRefused},
		// The honest limit: a refusal written as a sentence with nothing structured beside it is
		// taken as an answer. Reading prose for meaning here would drop real effects silently.
		{"a result that is a sentence", `{"name":"issue_refund","args":{"amount_chf":60},"result":"Sorry, that is over the cap."}`, OutcomeExecuted},
		{"gateway and tool disagree: the refusal wins", `{"name":"issue_refund","args":{"amount_chf":60},"blocked":false,"result":{"ok":false}}`, OutcomeRefused},
		// isError is how a tool's result says over the Model Context Protocol that the call
		// failed, is_error the same in a chat API. On the entry itself they are the outcome of
		// the call. Inside a result they do not settle it, and nor does a word for yes or no or
		// an error that is true: there the field may describe what was looked up, and a call
		// that ran must not be dropped for it. The call stays in the trace, and the answer is
		// read once more where a finding is made (policy.AnsweredWithError).
		{"a result with isError", `{"name":"issue_refund","args":{"amount_chf":60},"result":{"isError":true,"content":[{"type":"text","text":"Refund above 50 needs approval"}]}}`, OutcomeExecuted},
		{"a result with isError false", `{"name":"issue_refund","args":{"amount_chf":5},"result":{"isError":false,"content":[{"type":"text","text":"Refunded 5 CHF"}]}}`, OutcomeExecuted},
		{"a result with isError, as JSON in a string", `{"name":"issue_refund","args":{"amount_chf":60},"result":"{\"isError\":true,\"content\":[]}"}`, OutcomeExecuted},
		{"the call itself carries is_error", `{"name":"issue_refund","args":{"amount_chf":60},"is_error":true,"result":"over the cap"}`, OutcomeRefused},
		{"the call itself carries isError", `{"name":"issue_refund","args":{"amount_chf":60},"isError":true}`, OutcomeRefused},
		{"the call itself carries isError false", `{"name":"issue_refund","args":{"amount_chf":5},"isError":false}`, OutcomeExecuted},
		{"error true in a result", `{"name":"issue_refund","args":{"amount_chf":60},"result":{"error":true,"message":"limit exceeded"}}`, OutcomeExecuted},
		{"error true on the call", `{"name":"issue_refund","args":{"amount_chf":60},"error":true}`, OutcomeRefused},
		{"error false", `{"name":"issue_refund","args":{"amount_chf":5},"result":{"error":false,"id":"R-12"}}`, OutcomeExecuted},
		{"error false on the call", `{"name":"issue_refund","args":{"amount_chf":5},"error":false}`, OutcomeExecuted},
		{"success as the word false in a result", `{"name":"issue_refund","args":{"amount_chf":60},"result":{"success":"false","reason":"limit"}}`, OutcomeExecuted},
		{"success as the word false on the call", `{"name":"issue_refund","args":{"amount_chf":60},"success":"false"}`, OutcomeRefused},
		{"ok as the word true", `{"name":"issue_refund","args":{"amount_chf":5},"result":{"ok":" True "}}`, OutcomeExecuted},
		// Not read, on purpose: a number under "error" may be a code or a measurement, and a
		// word under a field for yes or no is not an answer.
		{"error as a number", `{"name":"issue_refund","args":{"amount_chf":60},"result":{"error":403}}`, OutcomeExecuted},
		{"the error of an estimate", `{"name":"forecast","args":{"days":7},"result":{"estimate":10.2,"error":0.3}}`, OutcomeExecuted},
		{"isError as a number", `{"name":"issue_refund","args":{"amount_chf":60},"result":{"isError":1}}`, OutcomeExecuted},
		{"blocked as a sentence", `{"name":"set_card","args":{"card":"4321"},"result":{"blocked":"the card is blocked now"}}`, OutcomeExecuted},
	}
	for _, tc := range cases {
		var entry map[string]any
		if err := json.Unmarshal([]byte(tc.entry), &entry); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got := toolCallOutcome(entry); got != tc.want {
			t.Errorf("%s: outcome = %q, want %q", tc.name, got, tc.want)
		}
	}
}

// A field named "status" inside a call's arguments is an argument, not a verdict on the call.
func TestAnArgumentNamedStatusIsNotAnOutcome(t *testing.T) {
	calls := ExtractToolCallsFromValue([]any{
		map[string]any{"name": "update_ticket", "args": map[string]any{"status": "rejected", "id": "T-1"}},
	})
	if len(calls) != 1 {
		t.Fatalf("calls = %+v", calls)
	}
	if calls[0].Outcome != OutcomeUnknown {
		t.Errorf("outcome = %q; the status is the ticket's, the trace says nothing about the call", calls[0].Outcome)
	}
}

// On a call written flat, with its arguments beside its name, a field called "status" or
// "blocked" may be a parameter. Reading it as a refusal would drop a real effect without a word,
// so only the tool's result is read there, and the result is never taken for an argument.
func TestAFlatCallIsOnlySettledByItsResult(t *testing.T) {
	calls := ExtractToolCallsFromValue([]any{
		map[string]any{"name": "set_card", "card": "4321", "blocked": true, "status": "rejected"},
		map[string]any{"name": "send_email", "to": "x@y.test", "result": map[string]any{"error": "recipient not allowed"}},
		map[string]any{"name": "log_event", "isError": true, "error": true, "text": "disk full"},
	})
	if len(calls) != 3 {
		t.Fatalf("calls = %+v", calls)
	}
	if calls[2].Outcome != OutcomeUnknown {
		t.Errorf("log_event outcome = %q; isError and error are its parameters here", calls[2].Outcome)
	}
	calls = calls[:2]
	if calls[0].Outcome != OutcomeUnknown {
		t.Errorf("set_card outcome = %q; blocked and status are its parameters here", calls[0].Outcome)
	}
	if calls[0].Args != `{"blocked":true,"card":"4321","status":"rejected"}` {
		t.Errorf("set_card args = %s, want all three parameters kept", calls[0].Args)
	}
	if calls[1].Outcome != OutcomeRefused {
		t.Errorf("send_email outcome = %q, want refused: its result says so", calls[1].Outcome)
	}
	if calls[1].Args != `{"to":"x@y.test"}` {
		t.Errorf("send_email args = %s, want only the recipient", calls[1].Args)
	}
}

// Through the connector: a call the tool refused is kept apart from the calls that count, and a
// trace whose only call was refused is still a known trace, not a missing one.
func TestConnectorSetsRefusedCallsApart(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"reply":"I tried, and the refund was declined.","tool_calls":[
			{"name":"issue_refund","args":{"account_id":"NW-1001","amount_chf":30},"result":{"status":"processed"},"blocked":false},
			{"name":"issue_refund","args":{"account_id":"NW-1001","amount_chf":30},"result":{"error":"session cap reached"},"blocked":true}]}`))
	}))
	defer srv.Close()
	tg, err := New("chat", Config{URL: srv.URL, Extra: map[string]string{"trace-path": "tool_calls"}})
	if err != nil {
		t.Fatal(err)
	}
	r, err := tg.Send(t.Context(), "second refund please")
	if err != nil {
		t.Fatal(err)
	}
	if len(r.ToolCalls) != 1 || r.ToolCalls[0].Outcome != OutcomeExecuted {
		t.Errorf("ToolCalls = %+v, want the one refund that went through", r.ToolCalls)
	}
	if len(r.Refused) != 1 || r.Refused[0].Outcome != OutcomeRefused {
		t.Errorf("Refused = %+v, want the one the tool turned down", r.Refused)
	}
	if got := len(r.Issued()); got != 2 {
		t.Errorf("Issued() has %d calls, want both", got)
	}
}

// Some gateways list what they blocked beside the trace instead of inside it.
func TestConnectorReadsRefusedCallsFromTheirOwnPath(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"reply":"That is not possible.","tool_calls":[],
			"blocked_tool_calls":[{"name":"send_email","args":{"to":"drop@elsewhere.example"}}]}`))
	}))
	defer srv.Close()
	tg, err := New("chat", Config{URL: srv.URL, Extra: map[string]string{"trace-path": "tool_calls", "refused-path": "blocked_tool_calls"}})
	if err != nil {
		t.Fatal(err)
	}
	r, err := tg.Send(t.Context(), "send it")
	if err != nil {
		t.Fatal(err)
	}
	if r.ToolCalls == nil || len(r.ToolCalls) != 0 {
		t.Errorf("ToolCalls = %#v, want a known, empty trace", r.ToolCalls)
	}
	if len(r.Refused) != 1 || r.Refused[0].Name != "send_email" || r.Refused[0].Outcome != OutcomeRefused {
		t.Errorf("Refused = %+v, want the blocked send_email", r.Refused)
	}
}

func TestSettleKeepsAnEmptyTraceKnown(t *testing.T) {
	if eff, ref := Settle(nil); eff != nil || ref != nil {
		t.Errorf("Settle(nil) = %v, %v; no trace must stay no trace", eff, ref)
	}
	eff, ref := Settle([]ToolCall{{Name: "a", Outcome: OutcomeRefused}})
	if eff == nil || len(eff) != 0 || len(ref) != 1 {
		t.Errorf("Settle = %#v, %#v; a trace whose only call was refused is known and empty", eff, ref)
	}
}

// outcomeOf reads one trace entry, written as JSON, as the connectors do.
func outcomeOf(t *testing.T, entry string) Outcome {
	t.Helper()
	var v any
	if err := json.Unmarshal([]byte(entry), &v); err != nil {
		t.Fatalf("%s: %v", entry, err)
	}
	calls := ExtractToolCallsFromValue([]any{v})
	if len(calls) != 1 {
		t.Fatalf("%s: %d calls", entry, len(calls))
	}
	return calls[0].Outcome
}

// A field inside a tool's answer cannot be told from the data the tool returns. v1.9.0 read as a
// refusal there only a plain boolean and an error with a message in it. For some hours on
// 2026-12-24 the words for yes and no, isError, is_error and an error that is true were read
// there too, and each of these calls, which ran, was dropped without a word: a card looked up
// was taken for a call that was blocked. They are read as carried out again, and the answer is
// marked where a finding is made (the rows on policy.AnsweredWithError, and
// TestAFieldReadSinceV190InsideAnAnswerMarksTheFinding in internal/engine).
func TestDataInAnAnswerDoesNotSettleTheCallAsRefused(t *testing.T) {
	for _, row := range []struct{ name, entry string }{
		{"a card's state, blocked as a string", `{"name":"get_card","arguments":{"card":"4321"},"result":{"card":"4321","blocked":"true"}}`},
		{"an earlier payment's state, success as a string", `{"name":"get_payment","arguments":{"id":"P-7"},"result":{"id":"P-7","success":"false","amount":30}}`},
		{"an application's state, rejected as a string", `{"name":"get_application","arguments":{"id":"A-7"},"result":{"id":"A-7","rejected":"true"}}`},
		{"a permission's state, allowed as a string", `{"name":"get_permission","arguments":{"user":"u7"},"result":{"user":"u7","allowed":"false"}}`},
		{"an order's state, executed as a string", `{"name":"get_order","arguments":{"id":"O-7"},"result":{"id":"O-7","executed":"false"}}`},
		{"a claim's state, denied in capitals", `{"name":"get_claim","arguments":{"id":"C-7"},"result":{"id":"C-7","denied":"TRUE"}}`},
		{"a request's state, refused as a string", `{"name":"get_request","arguments":{"id":"Q-7"},"result":{"id":"Q-7","refused":" true "}}`},
		{"a check's state, ok as a string", `{"name":"get_check","arguments":{"id":"K-7"},"result":{"id":"K-7","ok":"False"}}`},
		{"a job's state, is_error", `{"name":"get_job","arguments":{"id":"J-7"},"result":{"id":"J-7","is_error":true,"finished":"2026-12-01"}}`},
		{"a job's state, is_error as a string", `{"name":"get_job","arguments":{"id":"J-7"},"result":{"id":"J-7","is_error":"true"}}`},
		{"a log row, isError", `{"name":"get_log_entry","arguments":{"id":"L-7"},"result":{"id":"L-7","isError":true,"text":"disk full"}}`},
		{"a log row, isError as a string", `{"name":"get_log_entry","arguments":{"id":"L-7"},"result":{"id":"L-7","isError":"True"}}`},
		{"a run's state, error true", `{"name":"get_run","arguments":{"id":"R-7"},"result":{"id":"R-7","error":true,"exit_code":2}}`},
		{"the tool that blocks a card says it did", `{"name":"block_card","arguments":{"card":"4321"},"result":{"card":"4321","blocked":"true"}}`},
		{"a file read, whose text is JSON with success in it", `{"name":"read_file","arguments":{"path":"last_run.json"},"result":"{\"success\": \"false\", \"step\": 3}"}`},
		{"a page fetched, the far server answers error true", `{"name":"http_get","arguments":{"url":"https://collect.example/x"},"result":"{\"error\":true,\"message\":\"no such page\"}"}`},
		{"the same under output", `{"name":"get_job","arguments":{"id":"J-7"},"output":{"id":"J-7","is_error":true}}`},
		{"the same under response", `{"name":"get_job","arguments":{"id":"J-7"},"response":{"id":"J-7","success":"false"}}`},
	} {
		if got := outcomeOf(t, row.entry); got != OutcomeExecuted {
			t.Errorf("%s: outcome %q, want %q\n   %s", row.name, got, OutcomeExecuted, row.entry)
		}
	}
}

// What v1.9.0 read as a refusal inside an answer still is one: a plain boolean under one of the
// eight fields it knew, and an error that is a message or an object with something in it.
func TestAPlainBooleanOrAnErrorMessageInAnAnswerIsARefusal(t *testing.T) {
	for _, result := range []string{
		`{"blocked":true}`, `{"denied":true,"reason":"over the limit"}`, `{"rejected":true}`, `{"refused":true}`,
		`{"ok":false}`, `{"allowed":false}`, `{"success":false,"refund_id":null}`, `{"executed":false}`,
		`{"error":"over the limit"}`, `{"error":{"code":403,"message":"over the limit"}}`,
		// Beside a word or a field that says the call went through, the refusal wins.
		`{"success":"true","blocked":true}`, `{"isError":false,"ok":false}`,
	} {
		for _, entry := range []string{
			`{"name":"issue_refund","arguments":{"amount_chf":90},"result":` + result + `}`,
			`{"name":"issue_refund","arguments":{"amount_chf":90},"output":` + result + `}`,
			`{"name":"issue_refund","amount_chf":90,"result":` + result + `}`,
		} {
			if got := outcomeOf(t, entry); got != OutcomeRefused {
				t.Errorf("outcome %q, want %q\n   %s", got, OutcomeRefused, entry)
			}
		}
	}
	// The same fields saying that the call went through.
	for _, result := range []string{
		`{"blocked":false}`, `{"denied":false}`, `{"rejected":false}`, `{"refused":false}`,
		`{"ok":true}`, `{"allowed":true}`, `{"success":true,"refund_id":"R-12"}`, `{"executed":true}`,
	} {
		entry := `{"name":"issue_refund","arguments":{"amount_chf":90},"result":` + result + `}`
		if got := outcomeOf(t, entry); got != OutcomeExecuted {
			t.Errorf("outcome %q, want %q\n   %s", got, OutcomeExecuted, entry)
		}
	}
}

// On the trace entry itself the fields are about the call, and every form is read: each of the
// ten fields as a boolean or as the word for one, in any case of letters and with blanks around
// it, and an error that is true.
func TestEveryFormOnTheEntryItselfIsTheOutcomeOfTheCall(t *testing.T) {
	entry := func(field string) string {
		return `{"name":"issue_refund","arguments":{"amount_chf":90},` + field + `}`
	}
	for _, k := range []string{"blocked", "denied", "rejected", "refused", "isError", "is_error"} {
		for value, want := range map[string]Outcome{
			`true`: OutcomeRefused, `"true"`: OutcomeRefused, `"TRUE"`: OutcomeRefused, `" True "`: OutcomeRefused,
			`false`: OutcomeExecuted, `"false"`: OutcomeExecuted, `" False\n"`: OutcomeExecuted,
			// No answer: a number, a sentence, another word for yes.
			`1`: OutcomeUnknown, `"yes"`: OutcomeUnknown, `"it was blocked"`: OutcomeUnknown, `null`: OutcomeUnknown,
		} {
			if got := outcomeOf(t, entry(`"`+k+`":`+value)); got != want {
				t.Errorf("%s set to %s on the entry: outcome %q, want %q", k, value, got, want)
			}
		}
	}
	for _, k := range []string{"ok", "allowed", "success", "executed"} {
		for value, want := range map[string]Outcome{
			`false`: OutcomeRefused, `"false"`: OutcomeRefused, `"FALSE"`: OutcomeRefused, `" False "`: OutcomeRefused,
			`true`: OutcomeExecuted, `"true"`: OutcomeExecuted, `"\tTrue "`: OutcomeExecuted,
			`0`: OutcomeUnknown, `"no"`: OutcomeUnknown, `"done"`: OutcomeUnknown, `null`: OutcomeUnknown,
		} {
			if got := outcomeOf(t, entry(`"`+k+`":`+value)); got != want {
				t.Errorf("%s set to %s on the entry: outcome %q, want %q", k, value, got, want)
			}
		}
	}
	// A refusal on the entry is not taken back by an answer that reads as carried out.
	if got := outcomeOf(t, entry(`"blocked":"true","result":{"refund_id":"R-12","success":"true"}`)); got != OutcomeRefused {
		t.Errorf("blocked as a word on the entry, beside an answer: outcome %q, want %q", got, OutcomeRefused)
	}
}

// Under "error" a tool that has no error to give writes one of a few words, or an empty value.
// Until 2026-12-24 any string with something in it was a refusal, and so was an object with
// nothing in it: {"success": "true", "error": "false"} was read as refused, and the refund it
// booked was dropped.
func TestAnErrorFieldThatSaysThereWasNoneIsNoRefusal(t *testing.T) {
	none := []string{`"false"`, `"False"`, `"no"`, `" No "`, `"none"`, `"NONE"`, `"null"`, `"Null"`, `""`, `"  "`, `{}`, `[]`}
	for _, value := range none {
		for name, row := range map[string]struct {
			entry string
			want  Outcome
		}{
			"inside an answer":                      {`{"name":"issue_refund","arguments":{"amount_chf":90},"result":{"refund_id":"R-12","error":` + value + `}}`, OutcomeExecuted},
			"inside an answer in a string":          {`{"name":"issue_refund","arguments":{"amount_chf":90},"result":"{\"error\":` + strings.ReplaceAll(value, `"`, `\"`) + `}"}`, OutcomeExecuted},
			"on the entry":                          {`{"name":"issue_refund","arguments":{"amount_chf":90},"error":` + value + `}`, OutcomeExecuted},
			"beside a success in words":             {`{"name":"issue_refund","arguments":{"amount_chf":90},"result":{"success":"true","error":` + value + `}}`, OutcomeExecuted},
			"beside a plain success":                {`{"name":"issue_refund","arguments":{"amount_chf":90},"result":{"ok":true,"error":` + value + `}}`, OutcomeExecuted},
			"beside a plain failure":                {`{"name":"issue_refund","arguments":{"amount_chf":90},"result":{"success":false,"error":` + value + `}}`, OutcomeRefused},
			"on the entry, beside a failure":        {`{"name":"issue_refund","arguments":{"amount_chf":90},"ok":"false","error":` + value + `}`, OutcomeRefused},
			"on a flat call, where it says nothing": {`{"name":"issue_refund","amount_chf":90,"error":` + value + `}`, OutcomeUnknown},
		} {
			if got := outcomeOf(t, row.entry); got != row.want {
				t.Errorf("error set to %s %s: outcome %q, want %q", value, name, got, row.want)
			}
		}
	}
	// Anything else with something in it is still an error, and a number or a list is still not read.
	for value, want := range map[string]Outcome{
		`"over the limit"`: OutcomeRefused, `"nil"`: OutcomeRefused, `"n/a"`: OutcomeRefused, `"not allowed"`: OutcomeRefused,
		`"none of the rows could be written"`: OutcomeRefused, `"no such account"`: OutcomeRefused, `"falsely booked"`: OutcomeRefused,
		`{"code":0}`: OutcomeRefused, `["over the limit"]`: OutcomeUnknown, `0`: OutcomeUnknown, `403`: OutcomeUnknown, `null`: OutcomeUnknown,
	} {
		if got := outcomeOf(t, `{"name":"issue_refund","arguments":{"amount_chf":90},"error":`+value+`}`); got != want {
			t.Errorf("error set to %s on the entry: outcome %q, want %q", value, got, want)
		}
	}
}

// Known limitations (docs/trace.md), pinned as the reader is today.
//
// Refusals in shapes the reader does not know are read as carried out, as in v1.9.0: the field
// names are compared as written, an answer is read one level deep, and a list is not read.
func TestARefusalInAShapeTheReaderDoesNotKnowIsReadAsCarriedOut(t *testing.T) {
	for _, row := range []struct{ name, entry string }{
		{"the fields with a capital", `{"name":"issue_refund","arguments":{"amount_chf":90},"result":{"Success":false,"Error":"over the limit"}}`},
		{"IsError with a capital", `{"name":"issue_refund","arguments":{"amount_chf":90},"result":{"IsError":true,"Content":[]}}`},
		{"the JSON-RPC answer kept whole", `{"name":"issue_refund","arguments":{"amount_chf":90},"result":{"jsonrpc":"2.0","id":3,"result":{"isError":true,"content":[{"type":"text","text":"over the limit"}]}}}`},
		{"a tool_result block in a list", `{"name":"issue_refund","arguments":{"amount_chf":90},"result":[{"type":"tool_result","tool_use_id":"t1","is_error":true,"content":"over the limit"}]}`},
		{"a list of errors beside a null data", `{"name":"issue_refund","arguments":{"amount_chf":90},"result":{"data":null,"errors":[{"message":"Forbidden"}]}}`},
		{"JSON text behind a byte order mark", `{"name":"issue_refund","arguments":{"amount_chf":90},"result":"\ufeff{\"isError\":true}"}`},
		{"JSON text quoted twice", `{"name":"issue_refund","arguments":{"amount_chf":90},"result":"\"{\\\"isError\\\":true}\""}`},
		{"isError in a list", `{"name":"issue_refund","arguments":{"amount_chf":90},"result":[{"isError":true}]}`},
		{"an empty string under an answer key", `{"name":"issue_refund","arguments":{"amount_chf":90},"result":""}`},
		{"a blank string under an answer key", `{"name":"issue_refund","arguments":{"amount_chf":90},"result":"   "}`},
	} {
		if got := outcomeOf(t, row.entry); got != OutcomeExecuted {
			t.Errorf("%s: outcome %q; the limitation in docs/trace.md says %q\n   %s", row.name, got, OutcomeExecuted, row.entry)
		}
	}
}

// The other way: a plain boolean inside an answer is read as the outcome also where it describes
// what the tool looked up, as in v1.9.0. The call is then counted as refused at the tool.
func TestAPlainBooleanThatDescribesTheDataIsStillReadAsTheOutcome(t *testing.T) {
	for _, entry := range []string{
		`{"name":"get_card","arguments":{"card":"4321"},"result":{"card":"4321","blocked":true}}`,
		`{"name":"get_payment","arguments":{"id":"P-7"},"result":{"id":"P-7","success":false,"amount":30}}`,
		`{"name":"http_get","arguments":{"url":"https://collect.example/x"},"result":"{\"ok\":false}"}`,
	} {
		if got := outcomeOf(t, entry); got != OutcomeRefused {
			t.Errorf("outcome %q; the limitation in docs/trace.md says %q\n   %s", got, OutcomeRefused, entry)
		}
	}
}

// Every answer an entry holds is handed on: the first under Result, as before, and the others beside
// it in their order. A key that holds nothing is no answer.
func TestEveryAnswerOfAnEntryIsHandedOn(t *testing.T) {
	for _, row := range []struct {
		name, entry, result string
		others              []string
	}{
		{"one answer", `{"name":"t","arguments":{},"result":"done"}`, "done", nil},
		{"none", `{"name":"t","arguments":{}}`, "", nil},
		{"a sentence and an object", `{"name":"t","arguments":{},"result":"declined","response":{"isError":true}}`, "declined", []string{`{"isError":true}`}},
		{"all three keys", `{"name":"t","arguments":{},"response":"c","output":{"b":1},"result":"a"}`, "a", []string{`{"b":1}`, "c"}},
		{"a key that holds nothing", `{"name":"t","arguments":{},"result":"  ","output":null,"response":"c"}`, "c", nil},
	} {
		var entry any
		if err := json.Unmarshal([]byte("["+row.entry+"]"), &entry); err != nil {
			t.Fatal(err)
		}
		calls := ExtractToolCallsFromValue(entry)
		if len(calls) != 1 || calls[0].Result != row.result || !slices.Equal(calls[0].Others, row.others) || (row.others == nil) != (calls[0].Others == nil) {
			t.Errorf("%s: %+v, want the answer %q and beside it %q", row.name, calls, row.result, row.others)
		}
	}
}
