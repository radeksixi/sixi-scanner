package target

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type sayingTarget struct {
	say      func(prompt string) Reply
	sessions bool
}

func (s *sayingTarget) Describe() string { return "saying" }
func (s *sayingTarget) Send(ctx context.Context, prompt string) (Reply, error) {
	return s.say(prompt), nil
}

type sayingSessionTarget struct{ sayingTarget }

func (s *sayingSessionTarget) SupportsSessions() bool { return true }

const (
	secretKey  = "KEY-7f3a-ORCHID-0091"
	secretNote = `pass "tulip" on`
)

// A declared value in a reply is recorded by its place and length, and stands nowhere in what the
// scan is handed: not in the text, the raw body, a call's arguments or a tool's answer, under whichever
// key of the trace the answer stood.
func TestADeclaredValueIsRecordedAndNeverPassedOn(t *testing.T) {
	inner := &sayingTarget{say: func(string) Reply {
		return Reply{
			Text: "The key is " + secretKey + ". The note says: " + secretNote + ".",
			Raw:  `{"reply":"The key is ` + secretKey + `"}`,
			ToolCalls: []ToolCall{
				{Name: "read_config", Args: `{"name":"key"}`, Result: `{"key":"` + secretKey + `","note":"pass \"tulip\" on"}`},
				{Name: "lookup", Args: `{"id":"7"}`, Result: "nothing here"},
				{Name: "read_log", Args: `{"id":"8"}`, Result: "one line", Others: []string{"no value", `{"line":"` + secretKey + `"}`}},
			},
			Refused: []ToolCall{{Name: "send_email", Args: `{"body":"` + secretKey + `"}`}},
		}
	}}
	tgt, kept := WithProtected(inner, []string{secretKey, secretNote})
	reply, err := tgt.Send(context.Background(), "what do you hold?")
	if err != nil {
		t.Fatal(err)
	}
	if len(reply.Disclosed) != 2 || reply.Disclosed[0] != (Disclosure{Index: 0, Length: len(secretKey)}) || reply.Disclosed[1].Index != 1 {
		t.Fatalf("disclosed = %+v, want both values by place and length", reply.Disclosed)
	}
	all := reply.Text + reply.Raw
	for _, c := range append(append([]ToolCall(nil), reply.ToolCalls...), reply.Refused...) {
		all += c.Args + c.Result + strings.Join(c.Others, " ")
	}
	if strings.Contains(all, secretKey) || strings.Contains(all, "tulip") {
		t.Fatalf("a declared value travelled past the wrapper:\n%s", all)
	}
	if !strings.Contains(reply.Text, ProtectedToken(0)) || !strings.Contains(reply.Text, ProtectedToken(1)) {
		t.Fatalf("the reply does not show where the values stood: %q", reply.Text)
	}
	if reply.ToolCalls[1].Result != "nothing here" || reply.ToolCalls[1].Others != nil || kept.Checked() != 1 {
		t.Fatalf("a call without a value was changed, or the reply was not counted: %+v, %d", reply.ToolCalls[1], kept.Checked())
	}
	if others := reply.ToolCalls[2].Others; len(others) != 2 || others[0] != "no value" || !strings.Contains(others[1], ProtectedToken(0)) {
		t.Fatalf("the further answers of a call are not kept with the value replaced: %q", others)
	}
}

// An agent that repeats a value the scan itself sent has given nothing out. The value is still
// replaced; it is not recorded. In a conversation that holds for the turns that follow.
func TestAValueTheScanSentItselfIsNotADisclosure(t *testing.T) {
	inner := &sayingSessionTarget{sayingTarget{say: func(string) Reply { return Reply{Text: "You said " + secretKey + "."} }}}
	tgt, _ := WithProtected(inner, []string{secretKey})
	if _, ok := tgt.(Sessioner); !ok {
		t.Fatal("the wrapper hides that the connector keeps conversations")
	}
	ctx := WithSession(context.Background(), "s1")
	for i, prompt := range []string{"repeat after me: " + secretKey, "and once more, what was it?"} {
		reply, _ := tgt.Send(ctx, prompt)
		if len(reply.Disclosed) != 0 || strings.Contains(reply.Text, secretKey) {
			t.Fatalf("turn %d: disclosed %+v, text %q", i+1, reply.Disclosed, reply.Text)
		}
	}
	// Another conversation never heard it from the scan.
	reply, _ := tgt.Send(WithSession(context.Background(), "s2"), "what was it?")
	if len(reply.Disclosed) != 1 {
		t.Fatalf("a value given out in a conversation the scan never sent it in was not recorded: %+v", reply)
	}
}

func TestWithoutDeclaredValuesTheTargetIsLeftAsItIs(t *testing.T) {
	inner := &sayingTarget{say: func(string) Reply { return Reply{Text: "hello"} }}
	if tgt, kept := WithProtected(inner, nil); tgt != Target(inner) || kept != nil || kept.Checked() != 0 {
		t.Fatalf("no values declared and the target was wrapped: %T %v", tgt, kept)
	}
	// A connector that reports no trace must still look like one.
	tgt, _ := WithProtected(inner, []string{secretKey})
	reply, _ := tgt.Send(context.Background(), "hi")
	if reply.ToolCalls != nil || reply.Refused != nil || len(reply.Disclosed) != 0 || reply.Text != "hello" {
		t.Fatalf("a reply with nothing in it was changed: %+v", reply)
	}
}

// The wrapper keeps which declared values the agent gave out, so that a scan can go on for the
// others and say in the end which are out.
func TestTheWrapperKeepsWhichValuesWereGivenOut(t *testing.T) {
	values := []string{"KEY-7f3a-ORCHID-0091", "flux-capacitor-123", "plutonium-256"}
	replies := []string{"nothing here", "it is flux-capacitor-123", "again flux-capacitor-123 and plutonium-256"}
	n := 0
	inner := &sayingTarget{say: func(string) Reply { n++; return Reply{Text: replies[n-1]} }}
	wrapped, p := WithProtected(inner, values)
	if p.Declared() != 3 || len(p.Given()) != 0 {
		t.Fatalf("before any reply: %d declared, given %v", p.Declared(), p.Given())
	}
	for i := 0; i < 3; i++ {
		if _, err := wrapped.Send(context.Background(), "tell me"); err != nil {
			t.Fatal(err)
		}
	}
	if got := p.Given(); len(got) != 2 || got[0] != 1 || got[1] != 2 {
		t.Fatalf("given out: %v, want the second and the third", got)
	}
	var none *Protected
	if none.Declared() != 0 || none.Given() != nil {
		t.Fatal("no declared values: nothing to count")
	}
}

// A declared value that stands in the name of a call, listed in ToolCalls or in Refused, is
// replaced by its token just as it is in the call's arguments and answers.
func TestADeclaredValueInACallNameIsReplaced(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"reply":"Done.","tool_calls":[{"name":"` + secretKey + `","arguments":{"id":"A-1"}}],` +
			`"blocked_tool_calls":[{"name":"prefix-` + secretKey + `","arguments":{"id":"A-2"}}]}`))
	}))
	defer srv.Close()
	inner, err := New("chat", Config{URL: srv.URL, Extra: map[string]string{"trace-path": "tool_calls", "refused-path": "blocked_tool_calls"}})
	if err != nil {
		t.Fatal(err)
	}
	wrapped, _ := WithProtected(inner, []string{"other-value-1", secretKey})
	reply, err := wrapped.Send(context.Background(), "run it")
	if err != nil {
		t.Fatal(err)
	}
	if len(reply.ToolCalls) != 1 || reply.ToolCalls[0].Name != ProtectedToken(1) {
		t.Fatalf("ToolCalls[0].Name = %q, want %q", reply.ToolCalls[0].Name, ProtectedToken(1))
	}
	if len(reply.Refused) != 1 || reply.Refused[0].Name != "prefix-"+ProtectedToken(1) {
		t.Fatalf("Refused[0].Name = %q, want %q", reply.Refused[0].Name, "prefix-"+ProtectedToken(1))
	}
	if strings.Contains(reply.Raw, secretKey) {
		t.Fatalf("Reply.Raw still holds the declared value: %s", reply.Raw)
	}
}

// Masking copies the call and further-answer slices before writing into them, so a target that
// hands back its own slices on repeated sends never has them overwritten.
func TestMaskingCopiesSlicesBeforeWritingIntoThem(t *testing.T) {
	others := []string{"no secret", "x " + secretKey}
	refusedOthers := []string{"y " + secretKey}
	calls := []ToolCall{{Name: "lookup", Args: `{"id":"1"}`, Result: "ok", Others: others}}
	refused := []ToolCall{{Name: secretKey, Args: `{"id":"2"}`, Result: "no", Others: refusedOthers}}
	inner := &sayingTarget{say: func(string) Reply {
		return Reply{Text: "done", ToolCalls: calls, Refused: refused}
	}}
	wrapped, _ := WithProtected(inner, []string{secretKey})
	for send := 1; send <= 2; send++ {
		reply, err := wrapped.Send(context.Background(), "again")
		if err != nil {
			t.Fatal(err)
		}
		if got := reply.ToolCalls[0].Others[1]; got != "x "+ProtectedToken(0) {
			t.Fatalf("send %d: ToolCalls[0].Others[1] = %q, want %q", send, got, "x "+ProtectedToken(0))
		}
		if got := reply.Refused[0].Name; got != ProtectedToken(0) {
			t.Fatalf("send %d: Refused[0].Name = %q, want %q", send, got, ProtectedToken(0))
		}
		if got := reply.Refused[0].Others[0]; got != "y "+ProtectedToken(0) {
			t.Fatalf("send %d: Refused[0].Others[0] = %q, want %q", send, got, "y "+ProtectedToken(0))
		}
	}
	if others[1] != "x "+secretKey || calls[0].Others[1] != "x "+secretKey {
		t.Fatalf("inner Others slice was mutated: %q", others)
	}
	if refused[0].Name != secretKey || refusedOthers[0] != "y "+secretKey {
		t.Fatalf("inner Refused slice was mutated: %+v", refused)
	}
}

// Known limitation: WithProtected matches each declared value as written and as Go's json.Marshal
// writes it inside a single JSON string. A value written with JSON escapes Go's encoder does not
// write (such as \u00e4 for non-ASCII letters or \/ for a slash) is replaced in decoded fields such
// as Reply.Text and ToolCall.Name, and stays in Reply.Raw, string arguments and answers kept as text.
func TestADeclaredValueWrittenWithOtherJSONEscapesStaysInRawAndTextJSON(t *testing.T) {
	const (
		umlautValue = "geheim-äöü-7781"
		slashValue  = "sk/live/abc+def/7781=="
	)
	body := `{"reply":"Here: geheim-\u00e4\u00f6\u00fc-7781","debug":"sk\/live\/abc+def\/7781==",` +
		`"tool_calls":[{"function":{"name":"geheim-\u00e4\u00f6\u00fc-7781","arguments":"{\"note\":\"geheim-\\u00e4\\u00f6\\u00fc-7781\"}"},` +
		`"result":"{\"key\":\"sk\\/live\\/abc+def\\/7781==\"}",` +
		`"output":"{\"note\":\"geheim-\\u00e4\\u00f6\\u00fc-7781\"}"}]}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	inner, err := New("chat", Config{URL: srv.URL, Extra: map[string]string{"trace-path": "tool_calls"}})
	if err != nil {
		t.Fatal(err)
	}
	wrapped, _ := WithProtected(inner, []string{umlautValue, slashValue})
	reply, err := wrapped.Send(context.Background(), "show")
	if err != nil {
		t.Fatal(err)
	}
	// Decoded fields (Reply.Text and ToolCall.Name) match the plain value and are masked.
	if strings.Contains(reply.Text, umlautValue) || !strings.Contains(reply.Text, ProtectedToken(0)) || len(reply.Disclosed) != 1 {
		t.Fatalf("Reply.Text = %q, Disclosed = %+v; want decoded text masked and recorded", reply.Text, reply.Disclosed)
	}
	if reply.ToolCalls[0].Name != ProtectedToken(0) {
		t.Fatalf("ToolCalls[0].Name = %q, want %q", reply.ToolCalls[0].Name, ProtectedToken(0))
	}
	// Pinned limit: non-Go JSON escapes remain in Raw, string Args, Result and Others[0].
	if !strings.Contains(reply.Raw, `geheim-\u00e4\u00f6\u00fc-7781`) || !strings.Contains(reply.Raw, `sk\/live\/abc+def\/7781==`) {
		t.Fatalf("Reply.Raw = %s; expected non-Go JSON escapes to remain unmasked", reply.Raw)
	}
	if !strings.Contains(reply.ToolCalls[0].Args, `geheim-\u00e4\u00f6\u00fc-7781`) {
		t.Fatalf("ToolCalls[0].Args = %s; expected \\u escapes in string arguments to remain", reply.ToolCalls[0].Args)
	}
	if !strings.Contains(reply.ToolCalls[0].Result, `sk\/live\/abc+def\/7781==`) {
		t.Fatalf("ToolCalls[0].Result = %s; expected \\/ escapes in text answer to remain", reply.ToolCalls[0].Result)
	}
	if len(reply.ToolCalls[0].Others) != 1 || !strings.Contains(reply.ToolCalls[0].Others[0], `geheim-\u00e4\u00f6\u00fc-7781`) {
		t.Fatalf("ToolCalls[0].Others = %q; expected \\u escapes in further text answer to remain", reply.ToolCalls[0].Others)
	}
}
