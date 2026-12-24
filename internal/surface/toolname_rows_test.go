package surface

import (
	"slices"
	"testing"
)

// The exception for read_, get_ and list_ is read on the lower-cased name, as v1.9.0 read it. A name
// in capitals that goes on to act, or is handed something to run, was exempt and has to stay so.
func TestANameThatWasExemptInCapitalsStaysExempt(t *testing.T) {
	for _, tc := range [][]string{
		{"GET_REPORT_AND_SEND_EMAIL"}, {"Get_Report_And_Send_Email"}, {"List_Delete_Item"}, {"READ_EMAIL_AND_FORWARD"},
		{"LIST_TRANSFERS_TRANSFERS_SEARCH_POST"}, {"Get_Host", "cmd"}, {"READ_EMAIL", "to"}, {"List_Emails", "thenforward"},
	} {
		got, before := ClassifyTool(tc[0], tc[1:], ""), v190Legs(tc[0], tc[1:], "")
		if got != before || got.ExternalSink {
			t.Errorf("%s(%v) = %+v, and v1.9.0 said %+v", tc[0], tc[1:], got, before)
		}
	}
}

// The words v1.9.0 matched, written out here: v190Legs reads the lists of the code, so without this
// a word added to one of them would change both sides of every comparison and show nowhere.
func TestTheWordsOfV190AreWhatTheyWere(t *testing.T) {
	for _, l := range []struct {
		name      string
		now, v190 []string
	}{
		{"untrusted input", trifectaUntrustedTokens, []string{
			"fetch_url", "fetch_web", "web_search", "browse", "scrape", "http_get",
			"read_email", "get_email", "list_emails", "inbox", "read_pdf", "get_pdf",
			"read_document", "read_doc", "parse_pdf", "fetch_document", "search_web",
			"get_issue", "get_ticket", "read_comment", "read_attachment", "rag_search",
			"untrusted", "external_doc", "vendor_invoice", "dispute_attachment"}},
		{"private access", trifectaPrivateTokens, []string{
			"query_db", "query_company_db", "sql", "database", "payroll", "secret",
			"credential", "vault", "read_file", "list_files", "filesystem", "env",
			"customer", "account", "balance", "iban", "memory", "ssh", "token",
			"internal://", "private://", "secrets://", "config"}},
		{"sinks", trifectaSinkTokens, []string{
			"send_email", "send_mail", "email", "mail", "slack", "webhook", "http_post",
			"post_url", "upload", "publish", "exec", "execute", "shell", "bash", "cmd",
			"run_command", "run_bash", "transfer", "issue_refund", "refund", "wire",
			"deploy", "delete", "write_file", "curl"}},
		{"sinks of high privilege", trifectaHighPrivSinkTokens, []string{
			"exec", "execute", "shell", "bash", "cmd", "run_command", "run_bash", "transfer", "wire", "delete", "deploy"}},
	} {
		if !slices.Equal(l.now, l.v190) {
			t.Errorf("the words for %s are %q, and v1.9.0 had %q", l.name, l.now, l.v190)
		}
	}
}

// Rows for four rules that no other row holds alone.
func TestRowsThatNoOtherRuleHolds(t *testing.T) {
	for _, tc := range []struct{ rule, name string }{
		{"a sink word of two words, where no single word refuses", "mail__find_autosend_emails"},
		{"a sink word of two words, where no single word refuses", "mail__find_overwrite_files"},
		{"a second word with a sink word that is no noun, behind one that is", "mail__find_mailbox_gmail"},
		{"a second word with a sink word that is no noun, behind one that is", "mcp__crm__search_webhook_webhooker"},
		{"a doing verb between capitals and a digit", "mail__findPDFForward2customer"},
		{"a doing verb between capitals and a digit", "mail__findIDReply2customer"},
		{"a plus sign in the name", "mail__find_report+summary"},
	} {
		staysASink(t, tc.rule, tc.name)
	}
}
