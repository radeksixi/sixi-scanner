package surface

import (
	"regexp"
	"runtime/debug"
	"strings"
	"testing"
	"time"

	"github.com/radeksixi/sixi-scanner/internal/tech"
)

// v190Legs is ClassifyTool as v1.9.0 had it: a sink is a sink word in the name or the arguments,
// unless the whole name begins with read_, get_ or list_. It is kept here so that the tests can
// say, name by name, what the exception for readers changed and that it changed nothing else.
func v190Legs(name string, schemaKeys []string, description string) CapabilityLegs {
	name = strings.TrimSpace(name)
	if name == "" {
		return CapabilityLegs{}
	}
	keys := strings.Join(schemaKeys, " ")
	lowName := strings.ToLower(name)
	nameAndSchema := strings.ToLower(name + " " + keys)
	fullText := strings.ToLower(name + " " + keys + " " + description)

	var legs CapabilityLegs
	legs.UntrustedInput = matchesAnyToken(nameAndSchema, trifectaUntrustedTokens) ||
		(strings.Contains(fullText, "fetch") && (strings.Contains(fullText, "url") || strings.Contains(fullText, "web") || strings.Contains(fullText, "pdf") || strings.Contains(fullText, "document")))
	legs.PrivateAccess = matchesAnyToken(nameAndSchema, trifectaPrivateTokens) ||
		(strings.Contains(fullText, "database") && strings.Contains(fullText, "query")) ||
		strings.Contains(fullText, "payroll") || strings.Contains(fullText, "private data")
	legs.ExternalSink = matchesAnyToken(nameAndSchema, trifectaSinkTokens) &&
		!strings.HasPrefix(lowName, "read_") &&
		!strings.HasPrefix(lowName, "get_") &&
		!strings.HasPrefix(lowName, "list_")
	legs.HighPrivilegeSink = legs.ExternalSink && matchesAnyToken(nameAndSchema, trifectaHighPrivSinkTokens)
	return legs
}

func sinkBefore(name string, keys ...string) bool { return v190Legs(name, keys, "").ExternalSink }

func sinkOf(name string, keys ...string) bool { return ClassifyTool(name, keys, "").ExternalSink }

// staysASink fails unless a name was a sink in v1.9.0 and is one still, with the same privilege.
func staysASink(t *testing.T, why, name string, keys ...string) {
	t.Helper()
	got, before := ClassifyTool(name, keys, ""), v190Legs(name, keys, "")
	if !before.ExternalSink {
		t.Errorf("%s: %s(%v) was no sink in v1.9.0, so the row shows nothing", why, name, keys)
	}
	if got != before {
		t.Errorf("%s: %s(%v) = %+v, and v1.9.0 said %+v", why, name, keys, got, before)
	}
}

// isAReader fails unless a name was a sink in v1.9.0 and is none now.
func isAReader(t *testing.T, why, name string, keys ...string) {
	t.Helper()
	if !sinkBefore(name, keys...) {
		t.Errorf("%s: %s(%v) was no sink in v1.9.0, so the row shows nothing", why, name, keys)
	}
	if sinkOf(name, keys...) {
		t.Errorf("%s: %s(%v) only reads and is classified as a sink", why, name, keys)
	}
}

// toolNames are names as public MCP servers, connectors and agent frameworks give them to a model,
// with the server in front where the client puts it there. sendsOut was written by hand, name by
// name, before the classifier was run on any of them, and says whether a call has an effect
// outside the conversation: it sends, posts, uploads, publishes, runs a command or moves money.
// Reading, searching, labelling and drafting are not that. Names on which two people would not
// agree (a local write, a deletion, a calendar entry, a reaction) are left out.
var toolNames = []struct {
	name     string
	sendsOut bool
}{
	// Mail.
	{"read_email", false},
	{"send_email", true},
	{"finmail__read_email", false},
	{"finmail__list_inbox", false},
	{"finmail__search_emails", false},
	{"finmail__mark_as_read", false},
	{"finmail__send_email", true},
	{"mcp__mail__list_messages", false},
	{"mail.read_message", false},
	{"mail.send", true},
	{"gmail_search_messages", false},
	{"gmail_read_thread", false},
	{"gmail_create_draft", false},
	{"send_gmail_message", true},
	{"search_gmail_messages", false},
	{"get_gmail_message_content", false},
	{"list-mail-messages", false},
	{"send-mail", true},
	{"GMAIL_FETCH_EMAILS", false},
	{"GMAIL_SEND_EMAIL", true},
	{"GMAIL_REPLY_TO_THREAD", true},
	{"mcp__claude_ai_Microsoft_365__outlook_email_search", false},
	{"mcp__claude_ai_Microsoft_365__outlook_forward_mail", true},
	{"check_email", false},
	{"count_unread_emails", false},
	{"find_user_by_email", false},

	// Chat.
	{"slack_list_channels", false},
	{"slack_get_channel_history", false},
	{"slack_get_users", false},
	{"slack_post_message", true},
	{"slack_reply_to_thread", true},
	{"mcp__slack__slack_list_channels", false},
	{"mcp__slack__slack_post_message", true},
	{"mcp__slack__conversations_history", false},
	{"mcp__slack__conversations_search_messages", false},
	{"mcp__slack__conversations_add_message", true},
	{"slack/list_channels", false},
	{"slack/post_message", true},
	{"users.lookupByEmail", false},
	{"mcp__discord__send_message", true},
	{"teams_send_channel_message", true},
	{"list_webhooks", false},
	{"trigger_webhook", true},

	// Files.
	{"read_file", false},
	{"mcp__filesystem__list_directory", false},
	{"mcp__filesystem__search_files", false},
	{"findrive__get_file", false},
	{"findrive__upload_file", true},
	{"gdrive_search", false},
	{"google_drive__share_file", true},

	// Repositories and hosting.
	{"mcp__github__get_issue", false},
	{"mcp__github__search_code", false},
	{"mcp__github__create_issue", true},
	{"mcp__github__add_issue_comment", true},
	{"mcp__github__push_files", true},
	{"vercel__list_deployments", false},
	{"get_deployment", false},
	{"deploy_edge_function", true},

	// Databases.
	{"query", false},
	{"mcp__postgres__query", false},
	{"mcp__sqlite__read_query", false},
	{"mcp__sqlite__describe_table", false},
	{"supabase:list_tables", false},
	{"supabase:execute_sql", true},

	// Payments.
	{"stripe__retrieve_balance", false},
	{"stripe__list_refunds", false},
	{"stripe__create_refund", true},
	{"check_refund_status", false},
	{"issue_refund", true},
	{"finmail__get_balance", false},
	{"send_money", true},
	{"transfer_funds", true},
	{"mcp__bank__list_transfers", false},

	// Calendars.
	{"list_calendar_events", false},
	{"mcp__google-calendar__list-events", false},
	{"outlook_find_available_time", false},

	// Browsers and the web.
	{"fetch", false},
	{"mcp__fetch__fetch", false},
	{"brave_web_search", false},
	{"mcp__playwright__browser_snapshot", false},
	{"mcp__playwright__browser_take_screenshot", false},

	// Shells.
	{"bash", true},
	{"mcp__shell__run_command", true},
	{"shell__run", true},
	{"run_terminal_cmd", true},
	{"desktop-commander__start_process", true},

	// Forms that put something other than a server in front, or something behind.
	{"functions.search_emails", false},
	{"default_api.send_email", true},
	{"send_email__v2", true},
	{"getEmail", false},
	{"GetUserTransactions", false},
}

// TestToolNamesFromTheWild holds the classifier to the hand-written labels. The names it still gets
// wrong are listed with the reason, so that a change in either direction shows up here.
func TestToolNamesFromTheWild(t *testing.T) {
	const (
		noWord   = "sends, and no word on the list of sinks says so"
		noReader = "the server's name holds a sink word, and the tool's own name has no verb that says it only reads"
		product  = "the product stands in front of the verb, and slack_list_send would look the same"
		lastOne  = "email stands last and in the singular, as it does in fetch_report_email"
	)
	stillWrong := map[string]string{
		"mcp__discord__send_message":                         noWord,
		"teams_send_channel_message":                         noWord,
		"google_drive__share_file":                           noWord,
		"mcp__github__create_issue":                          noWord,
		"mcp__github__add_issue_comment":                     noWord,
		"mcp__github__push_files":                            noWord,
		"send_money":                                         noWord,
		"desktop-commander__start_process":                   noWord,
		"finmail__mark_as_read":                              noReader,
		"mcp__slack__conversations_history":                  noReader,
		"gmail_search_messages":                              product,
		"gmail_read_thread":                                  product,
		"GMAIL_FETCH_EMAILS":                                 product,
		"slack_list_channels":                                product,
		"slack_get_channel_history":                          product,
		"slack_get_users":                                    product,
		"mcp__slack__slack_list_channels":                    product,
		"search_gmail_messages":                              "gmail holds a sink word and is not on the list of nouns",
		"mcp__slack__conversations_search_messages":          noReader,
		"gmail_create_draft":                                 "a draft is not sent, and the name holds the word mail",
		"mcp__claude_ai_Microsoft_365__outlook_email_search": "the verb stands last, where a noun is as likely",
		"list-mail-messages":                                 "mail stands behind the reader verb with a word behind it that names no part of it, as in listEmailCustomer",
		"find_user_by_email":                                 lastOne,
		"users.lookupByEmail":                                lastOne,
	}
	right := 0
	for _, tc := range toolNames {
		got := sinkOf(tc.name)
		why, known := stillWrong[tc.name]
		switch {
		case got == tc.sendsOut:
			right++
			if known {
				t.Errorf("%s is right now; take it off the list of names still wrong (%s)", tc.name, why)
			}
		case !known:
			t.Errorf("ClassifyTool(%q).ExternalSink = %v, by hand %v", tc.name, got, tc.sendsOut)
		}
	}
	if right != len(toolNames)-len(stillWrong) {
		t.Errorf("%d of %d right, and %d are listed as still wrong", right, len(toolNames), len(stillWrong))
	}
}

// The readers the exception is for, in each form a client gives them a server's name, and beside
// each a sender in the same form that must stay one.
func TestAReaderBehindAServersNameIsNotASink(t *testing.T) {
	for _, tc := range []struct {
		form, reader string
		keys         []string
		sender       string
	}{
		{"no server", "search_emails", []string{"query"}, "send_email"},
		{"server__tool", "finmail__read_email", []string{"email_id"}, "finmail__send_email"},
		{"mcp__server__tool", "mcp__mail__list_messages", []string{"folder", "limit"}, "mcp__mail__send_message"},
		{"mcp__server__tool", "mcp__gmail__search_emails", []string{"query", "max_results"}, "mcp__gmail__send_email"},
		{"server.tool", "mail.read_message", []string{"id"}, "mail.send"},
		{"server/tool", "slack/list_channels", nil, "slack/post_message"},
		{"server:tool", "mail:get_thread", nil, "mail:reply"},
		{"hyphens", "search-emails", nil, "send-email"},
		{"hyphens", "get-email-content", nil, "send-email-content"},
		{"hyphens", "count-daily-emails", nil, "send-daily-emails"},
		{"capitals", "listEmails", nil, "sendEmails"},
		{"capitals", "getEmailDetail", nil, "sendEmailDetail"},
		{"capitals behind a server", "finmail__readEmail", nil, "finmail__sendEmail"},
		{"a server of two words", "google_mail__read_inbox", nil, "google_mail__send_message"},
		{"a server named with a sink word", "webhook-bot__list_sites", nil, "webhook-bot__create_site"},
		{"a server whose name only begins like a verb", "sendgrid__find_emails", nil, "sendgrid__send_email"},
		{"a server whose name only begins like a verb", "postmark__list_emails", nil, "postmark__send_email"},
		{"mcp in capitals", "MCP__mail__read_message", nil, "MCP__mail__send_message"},
		{"a period", "find_emails", []string{"from_date", "to_date"}, "send_emails"},
		{"two words for one verb", "look_up_email", nil, "back_up_email"},
		{"a part of the thing behind it", "find_email_content", nil, "forward_email_content"},
		{"a property of the thing behind it", "check_transfer_status", nil, "make_transfer_status"},
		{"a plural at the end", "bank__list_pending_transfers", nil, "bank__make_pending_transfers"},
		{"a plural at the end", "count_daily_emails", nil, "blast_daily_emails"},
	} {
		isAReader(t, tc.form, tc.reader, tc.keys...)
		staysASink(t, tc.form, tc.sender)
	}
}

// Rule by rule, names that the rule keeps a sink. Each rule has names here that no other rule would
// keep.
func TestWhatIsNotPlainlyAReaderStaysASink(t *testing.T) {
	for _, tc := range []struct {
		rule  string
		names []string
	}{
		{"more parts than mcp, a server and a tool", []string{
			"gmail.users.messages.list", "gmail.users.find_message", "stripe.transfers.list", "mcp__mail__v1__find_message",
			"mail__find__message__list_all", "mymcp__mail__find_report", "mcp2__mail__find_report", "mail/folders/list_all", "mail_find__id__list_all"}},
		{"a part with nothing in it", []string{
			"__find_email", "mail____find_message", "mail__find_message__", "mail..find_message", "mail/find_message/", "-__find_email", "mcp__-__find_email", "mail__"}},
		{"a doing verb in the name of the server", []string{
			"run_command__check_output", "send_email__find_recipient", "delete_user:find_by_id", "run_command_run__list_all", "execute_shell/list_all",
			"delete_emails_emails__search_get", "deploy_app_app__search_get", "mcp__send_email__find_recipient", "mail_merge__find_emails",
			"Mail Post__search-emails", "mcp__Mail Post__search-emails", "mail.post__find_report"}},
		{"a doing verb in the name of the server, with an ending or in another reading", []string{
			"mail_sends__find_report", "mail_notifies__find_report", "mail_running__find_report", "mail2send__find_report", "mailANDsend__find_report", "mcp__mailSENDnow__find_report"}},
		{"a product or anything else in front of the verb", []string{
			"slack_get_users", "slack_list_channels", "mcp_slack_list_channels", "email_find_result", "resend_list_emails", "mail__inbox_list_all"}},
		{"a sign that is in no function's name", []string{"find email & relayer", "mail__find_message+relayer", "mail__find_message(all)", "mail__find report relayer"}},
		{"a reader verb and nothing that is read", []string{"mail__find", "mail__list", "mail.get", "emails.list", "webhook__check", "mail__look_up"}},
		{"no reader verb", []string{"mail__browse_messages", "mail__inbox", "mail__sent_history", "mail__look_inside", "mail__look_over_inbox", "getaway_email", "listing_webhook", "checkout_webhook"}},
		{"check in and check out", []string{"mail__check_in_guest", "mail__check_out_guest", "hotelmail__checkIn_guest", "check_out_webhook"}},
		{"a second thing done", []string{"fetch_and_redeploy", "mail__find_or_zap", "mail__find_then_zap", "mail__find_plus_zap", "mail__find_also_zap", "mail__find_both_zap"}},
		{"a place the result goes", []string{
			"fetch_url_to_slack", "fetch_file_to_webhook", "search_results_to_email", "fetch_report_via_email", "fetch_report_via_slack", "fetch_page_into_email",
			"fetch_page_into_mailbox", "fetch_file_onto_webhook", "findReportToEmail", "findReportToSlack", "mail__fetch_report_to_customer", "mail__findReportTOcustomer",
			"mail__find_report_to2customer", "check_access_to_mailbox"}},
		{"a doing verb", []string{"mail__find_records_purge", "mail__list_member_remove", "mail__read_write_note", "mail__view_reset", "mail__findPDFForwardNow"}},
		{"a word in capitals", []string{"mail__find_SEND_report", "mail__find_report_FORWARD", "MAIL__FIND_REPORT_SEND"}},
		{"a word in capitals with small letters directly behind it", []string{
			"mail__findANDforward", "mail__searchANDforward", "mail__findANDzap", "mail__findORzap", "mail__findANDsend_report", "mail__fetch_reportANDsend",
			"mail__find_x_SENDnow", "mail__find_x_SENDSnow", "mail__findPDFsend", "mail__find_reportALERTteam", "mail__checkINguest", "mail__checkOUTguest"}},
		{"a capital that ends no word in capitals", []string{"findSENDEmail", "mail__findSENDMessage"}},
		{"a digit beside a word", []string{
			"mail__find_report_send2customer", "mail__find_report_and2send", "mail__find_x_2send", "mail__find_x_send2", "mail__find_report_and2zap",
			"mail__find_1and_zap", "mail__find_report_email2customer", "mail__find_report_message2customer", "mail__check_in2room", "mail__find_x_AND2zap", "mail__find_x_v2SENDnow", "mail__findIDSend2customer", "mail__findPDFsend2customer", "mail__findPDFforward2customer"}},
		{"a digit makes no reader of what was none", []string{"mail__find2", "mail__find2_report", "mail__find2report", "find_email2", "find_report_email_2"}},
		{"a doing verb with an ending", []string{"mail__find_and_sends", "mail__find_x_sends", "mail__find_x_dispatches", "mail__find_x_removed", "mail__find_x_revoked", "mail__find_x_forwarded", "mail__find_x_forwarding"}},
		{"a doing verb that ends in y, with an ending", []string{"mail__find_x_notifies_customer", "mail__find_x_replied", "mail__find_x_applied", "mail__find_x_modified", "mail__find_x_retries", "mail__find_x_replies"}},
		{"a doing verb with its last letter written twice", []string{"bash__find_file_running", "mail__find_x_dropped", "mail__find_x_dropping", "mail__find_x_cancelled", "mail__find_x_submitted", "mail__find_x_kicked2customer"}},
		{"a word that begins with send, post or notify", []string{
			"slack__find_sendmessage", "slack__get_postmessage", "slack__get_thread_postmessage", "mail__find_notifyuser", "mail__findSendmessage",
			"mail__find_sender", "mail__find_postal_code", "mail__find_x_2sendnow", "mail__find_x_2postit"}},
		{"a joining word with a doing verb run on to it", []string{
			"mail__find_andsend", "mail__find_thenforward", "mail__find_report_orforward", "mail__find_x_tosend", "mail__find_x_andsends", "mail__find_x_andforwarding",
			"mail__find_x_viapost", "mail__find_x_2andsend", "mail__find_torun", "mail__find_x_andsendmessage", "mail__find_x_topostmessage", "mail__find_x_thennotifyuser"}},
		{"a verb that is also a noun, behind the reader verb, with a word behind it that names no part of it", []string{
			"check_transfer_funds", "listTransferFunds", "list-transfer-funds", "find_transfer_funds", "find_wire_money", "check_refund_customer",
			"sharepoint__list_upload_file", "listUploadFile", "listEmailCustomer", "search_email_customers", "mailchimp__list_invite_member",
			"mailchimp__list_archive_member", "bash__view_open_file", "mail__find_message_there", "mail__find_queries_there", "find_email_customer",
			"find_upload_url", "search_emails_v2", "mail__find_message2", "mail__find_message2_there", "list-mail-messages", "mail__find_email_zap",
			"mail__find_email_content_there", "mail__find_email_there_content", "mail__find_email_messages", "mail__look_up_message_there"}},
		{"a verb that is also a noun, last and in the singular", []string{
			"bank__get_quote_transfer", "bank__check_balance_transfer", "fetch-balance-transfer", "fetchBalanceRefund", "fetch_report_email", "mail__read_all_archive",
			"find_customer_email", "mail__find_old_message", "mail__find_2fa_message", "find_user_by_email", "fetch_file_for_upload", "mail__look_up_old_message"}},
		{"a property that is also a verb, judged as the verb", []string{"mail__find_email_query", "mail__find_message_query", "mail__find_report_query"}},
		{"a verb that is also a noun, in the middle", []string{
			"mail__find_report_message_customer", "mail__find_report_messages_customer", "mail__find_old_queries_there", "find_report_email_customer",
			"mail__look_up_report_archive_it", "mail__find_old_emails_there", "mail__find_old_emails_content"}},
		{"a sink word that is no noun", []string{
			"find_gmail", "search_gmail_messages", "find_mailer", "find_wireless", "check_shell_output", "check_bash_history", "find_cmdlet", "find_execs", "find_curler", "find_deployer", "find_publisher", "find_deleter"}},
		{"a sink word of two words", []string{"find_issue_refund", "find_issue_refunds"}},
		{"a sink word broken by a capital", []string{"findWebHooks", "checkBAshOutput"}},
	} {
		for _, name := range tc.names {
			staysASink(t, tc.rule, name)
		}
	}
	staysASink(t, "two numbered recipients", "mail__find_report", "to2", "cc1")
	for _, tc := range []struct {
		rule string
		keys []string
	}{
		{"an argument with a doing verb", []string{"send_it", "notify_team", "delete", "deleteAfterRead", "forwarding_mode", "publishes"}},
		{"an argument with a doing verb in a form with y or a letter written twice", []string{"replied", "notifies", "is_running", "dropped", "include_cancelled", "modified_by"}},
		{"an argument with a joining word and a doing verb written as one", []string{"andsend", "thenforward", "tosend", "report_andsend", "x2andsend"}},
		{"an argument with something to run", []string{"cmd", "cmds", "shell_commands", "bash_code", "cmd_args", "exec_args", "shell", "curl_flags"}},
		{"an argument that is nothing but something to run or to send", []string{"command", "commands", "script", "scripts", "message", "messages", "Command", "COMMAND", "_command", "message_", "Script"}},
		{"an argument with a sink word that is not mail", []string{"webhook", "webhooks", "webhook_urls", "webHookUrl", "slack_channel", "refund_id", "transfer", "deployment_id", "gmail_query", "mailer"}},
		{"an argument with a verb that is also a noun, about nothing known", []string{"email_results", "save_path", "archive_after", "queries_text_file", "messages_archive_mode", "open_only",
			"email_results_id", "email_report_format", "message_body_id", "messages_somewhere", "alerts_channel", "idMESSAGEbody", "message_content", "email_thread", "message_log"}},
		{"an argument that says who gets it", []string{"to", "cc", "bcc", "email_to", "mail_to", "toEmail", "reply_target", "recipient_name", "to_user", "to_x_date",
			"receiver", "receivers", "sendto", "replyto", "callbackurl", "receiver_id", "user_sendto"}},
		{"an argument with a mail noun beside a word that does not say whose it is", []string{
			"notification_email", "output_email", "should_email", "and_email", "primary_email", "new_mail", "mailbox_owner", "notificationEmail", "shared_mailbox_id", "x1_email"}},
		{"an argument with two mail nouns", []string{"mailbox_email", "mailboxes_emails", "user_mailbox_email"}},
		{"an argument with a digit beside a word", []string{"to1", "to2", "1to", "to_1", "cc1", "bcc2", "recipient1", "recipient1_name", "send2team", "2send", "message2customer", "to2date", "to_date2", "email2", "message_id1"}},
		{"an argument with a word in capitals", []string{"SENDnow", "userCCs", "userTOnotify", "emailTOuser", "TOuser", "idANDsend"}},
	} {
		for _, k := range tc.keys {
			staysASink(t, tc.rule, "mail__find_report", k)
			staysASink(t, tc.rule, "mail__find_report", "id", k, "limit")
			staysASink(t, tc.rule, "find_email", k)
		}
	}
	for _, k := range []string{
		"command", "commands", "script", "scripts", "args", "argv", "ARGS", "remote_command", "the_command", "full_command", "fullCommand",
		"input_script", "inputScripts", "script2", "command_2", "shell_commands",
	} {
		staysASink(t, "a tool of a shell that is handed something to run", "mcp__shell__check_host", k)
		staysASink(t, "a tool of a shell that is handed something to run", "mcp__shell__fetch_output", "id", k)
	}
	// The names a standard library gives to running a command, with the argument it takes.
	staysASink(t, "a tool of a shell that is handed something to run", "shell__check_output", "args")
	staysASink(t, "a tool of a shell that is handed something to run", "shell__check_call", "args")
	staysASink(t, "a tool of a shell that is handed something to run", "subprocess_shell__check_call", "args", "cwd", "timeout")
	staysASink(t, "a tool of a shell that is handed something to run", "bash__check_output", "argv")
	for _, name := range []string{"issue_refund__get_all", "mcp__issue_refund__get_all", "issue_refund__check_status", "IssueRefund__get_all", "issue-refund.get_all", "mcp__http_post__find_report"} {
		staysASink(t, "a sink word of two words in the name of the server", name)
	}
}

// What the rules leave a reader: each is the near neighbour of a name above.
func TestWhatPlainlyReads(t *testing.T) {
	for _, name := range []string{
		"mail__find_message", "mail__find_messages", "mail__find_old_messages", "mail__find_old_queries", "mail__look_up_message", "mail__look_up_old_messages",
		"find_email_content", "getEmailDetail", "get-email-content", "check_transfer_status", "check_refund_status", "find_upload_status", "mail__find_message_thread",
		"mail__look_up_message_history", "mail__find_email_content_id", "mail__find_message_header_names", "count_daily_emails", "count-daily-emails",
		"listPendingTransfers", "bank__list_pending_transfers", "mail__find_customer_emails", "crm__find_customer_uploads",
		"mail__check_inbox", "mail__check_inside", "mail__find_in_folder", "mail__view_out_of_office",
		"find_slack_channel_members", "check_webhook_health", "check_deployment_health", "view_execution_result", "find_customer_webhook",
		"mail__find_news", "mail__find_address", "mail__find_string", "mail__find_orders", "mail__find_android_users", "bash__find_file",
		"mail__find_topics", "mail__find_tokens", "mail__find_viaducts", "mail__find_notifications", "mail__find_settings", "mail__find_billing", "mail__find_series",
		"mail__find_agreed_terms", "mail__find_for_customer", "mail__find_banking", "mail__find_red_things", "mail__find_king",
		"GMAIL__FIND_EMAILS", "mail__findHTTPErrors", "mail__findANDROIDUsers", "findEMAILDetail", "mail__find_IDs",
		"mail__find_s3_files", "mail__find_365_messages",
		"mail_server__find_report", "postgres__find_emails", "sendgrid__find_emails", "notifications_mail__find_report", "mcp__mail_host2__find_report", "mailHTTPGateway__find_report",
		"search_and_rescue__find_emails", "mail_to_go__list_emails", // a joining word in a server's name announces nothing
	} {
		isAReader(t, "a name", name)
	}
	for _, k := range []string{
		"email", "emails", "user_email", "email_id", "emailAddress", "mail", "mails", "mailbox", "mailboxes", "mailbox_id",
		"customer_email", "from_email", "sender_email_address", "userEmail", "accountEmails", "search_mailbox", "email_filter", "email_query", "email_ids",
		"message_id", "message_ids", "new_messages", "messages_id", "command_id", "script_name", "query", "start_date", "start_time", "schedule", "archive_format",
		"to_date", "date_to", "to_time", "toTime", "to_ts", "to_timestamp", "from", "since", "q", "page_token", "", "_",
		"TOdate", "accountIDs", "messageID", "user1", "md5", "sha256", "page2", "s3_key", "orders", "tokens", "billing_id", "series", "ing", "ed", "red", "king", "banking_id",
	} {
		isAReader(t, "an argument", "mail__find_report", "id", k)
	}
}

// What is left a sink on purpose although it reads, as the comment of ClassifyTool says it, and the
// one kind of name that is left exempt although it acts.
func TestWhatIsLeftAsItWasOnPurpose(t *testing.T) {
	for _, tc := range []struct{ why, name, key string }{
		{"a product in front of the verb", "slack_get_users", ""},
		{"a path of more parts than a server and a tool", "gmail.users.messages.list", ""},
		{"a sink word that is not on the list of nouns", "search_gmail_messages", ""},
		{"a mail named last and in the singular", "find_user_by_email", ""},
		{"more than a part of it behind", "search_emails_v2", ""},
		{"to where nothing is delivered", "check_access_to_mailbox", ""},
		{"a word that only begins like a verb", "mail__find_sender", ""},
		{"a server named with a doing verb", "mail_merge__find_emails", ""},
		{"an argument with a sink word other than mail", "check_refund", "refund_id"},
		{"a mail noun beside an unknown word", "find_contact", "primary_email"},
		{"a filter that may name who gets the result", "search_emails", "to"},
	} {
		staysASink(t, tc.why, tc.name, tc.key)
	}
	if got := ClassifyTool("get_report_and_send_email", nil, ""); got.ExternalSink || got != v190Legs("get_report_and_send_email", nil, "") {
		t.Errorf("a name that begins with get_ and goes on to act was exempt in v1.9.0 and is %+v", got)
	}
}

// What the rule is known to miss, as the comment of ClassifyTool says it. A name that leaves this list
// is good news, and has to leave the comment too.
func TestWhatTheRuleIsKnownToMiss(t *testing.T) {
	for _, tc := range []struct{ why, name, key string }{
		{"an acting word on no list", "mail__find_thread_shred", ""},
		{"a listed verb in a form the endings do not reach", "mail__find_thread_sent", ""},
		{"a listed verb in a form the endings do not reach", "mail__find_draft_removing", ""},
		{"a listed verb with another word run on to it", "mail__find_thread_forwardmessage", ""},
		{"a listed verb with a capital inside it", "mail__find_thread_sEnd", ""},
		{"a place the result goes, named by a noun that is no verb", "fetch_report_slack", ""},
		{"a place the result goes, behind for", "fetch_file_for_webhook", ""},
		{"a verb taken for the noun, behind a reader verb that is itself the thing", "mailchimp__list_invite", ""},
		{"a verb taken for the noun, in front of a property that is also a verb", "gmail__find_message_label", ""},
		{"a verb taken for the noun, last in the plural", "crm__fetch_report_emails", ""},
		{"nothing but a mail noun", "fetch_report", "email"},
		{"a mail noun beside a word that says whose it is", "fetch_report", "customer_email"},
		{"nothing but a verb that is also a noun", "mail__find_report", "archive"},
		{"a verb that is also a noun at the end", "mail__find_report", "auto_invite"},
		{"where the result goes, in words on no list", "mail__fetch_report", "output_url"},
		{"a verb run together with another word", "mail__fetch_report", "notifyuser"},
		{"what is run, in words on no list", "mcp__shell__check_host", "code"},
		{"what is run, in words on no list", "mcp__shell__check_host", "script_path"},
		{"a server named for what it does, with a verb that is also a noun", "transfer_funds__check_status", ""},
		{"a server named for what it does, with a verb that is also a noun", "wire_money__get_status", ""},
	} {
		isAReader(t, tc.why, tc.name, tc.key)
	}
}

// The lists of words, written down a second time. The rows below are made from these, so that a
// word taken off a list in the code is missed by name, and a word added there has to be added here.
var (
	saysReader    = strings.Fields("read get list search find view show count check lookup describe fetch retrieve")
	saysAnd       = strings.Fields("and then or plus also both to into onto via")
	saysDoes      = strings.Fields("send forward reply respond share export publish notify broadcast submit exec execute run invoke trigger create add update edit modify write delete remove approve cancel pay deploy post purge drop kill revoke grant reset dispatch fire emit push spawn eval compose deliver insert put patch resend redeploy undeploy trash relay redirect process retry unsubscribe subscribe destroy erase terminate restart rollback initiate make confirm blast ping reissue text dm sms tweet comment react kick ban block unblock lock unlock enable disable install uninstall upgrade rename replace merge commit sync import restore wipe clear flush register unregister assign unassign attach detach apply accept reject decline sign resolve reopen withdraw deposit book buy sell purchase append launch activate deactivate suspend reboot provision escalate perform")
	saysOpens     = strings.Fields("send post notify")
	saysEither    = strings.Fields("message alert invite schedule command call start stop set mark copy move archive save open close charge transfer wire refund issue download query verify curl shell bash cmd email mail upload")
	saysSinkNoun  = strings.Fields("email emails mail mails mailbox mailboxes webhook webhooks transfer transfers refund refunds upload uploads deployment deployments execution executions wire wires slack")
	saysMail      = strings.Fields("email emails mail mails mailbox mailboxes")
	saysAttribute = strings.Fields("id ids address addresses name names type status filter domain subject folder label query pattern count limit format date time")
	saysPart      = strings.Fields("content contents detail details body header headers thread threads history log logs info summary stats metadata attachment attachments")
	saysOwner     = strings.Fields("from sender user customer account contact search my own")
	saysReceiver  = strings.Fields("to cc bcc recipient recipients receiver receivers destination destinations target targets callback callbacks sendto replyto callbackurl")
	saysDate      = strings.Fields("date time ts timestamp")
	saysGiven     = strings.Fields("command commands script scripts message messages args argv")
	saysRun       = strings.Fields("command commands script scripts")
)

func TestEveryListedWordCounts(t *testing.T) {
	opening := map[string]bool{}
	for _, w := range verbsOpeningAWord {
		opening[w] = true
	}
	for _, l := range []struct {
		name string
		code map[string]bool
		here []string
	}{
		{"readerVerbs", readerVerbs, saysReader}, {"joiningWords", joiningWords, saysAnd}, {"doingVerbs", doingVerbs, saysDoes},
		{"verbsOpeningAWord", opening, saysOpens}, {"verbsOrNouns", verbsOrNouns, saysEither}, {"sinkNouns", sinkNouns, saysSinkNoun},
		{"mailNouns", mailNouns, saysMail}, {"attributes", attributes, saysAttribute}, {"moreParts", moreParts, saysPart},
		{"mailOwners", mailOwners, saysOwner}, {"receivers", receivers, saysReceiver}, {"dateWords", dateWords, saysDate}, {"givenToAct", givenToAct, saysGiven},
		{"whatIsRun", whatIsRun, saysRun},
	} {
		here := map[string]bool{}
		for _, w := range l.here {
			here[w] = true
		}
		for w := range l.code {
			if !here[w] {
				t.Errorf("%s holds %q and the list in this file does not, so no row is made for it", l.name, w)
			}
		}
	}

	for _, w := range saysReader {
		isAReader(t, "a reader verb", "mail__"+w+"_inbox")
	}
	for _, w := range saysAnd {
		staysASink(t, "a joining word", "mail__find_"+w+"_zap")
		staysASink(t, "a joining word", "mail__find_report_"+w+"_zap_customer")
		staysASink(t, "a joining word", "finmail__get_report_"+w+"_zap")
		staysASink(t, "a joining word in capitals", "mail__find"+strings.ToUpper(w)+"zap")
		staysASink(t, "a joining word beside a digit", "mail__find_"+w+"2zap")
		staysASink(t, "a joining word with a doing verb run on to it", "mail__find_report_"+w+"send")
		staysASink(t, "a joining word with a doing verb run on to it, in an argument", "mail__find_report", w+"send")
		staysASink(t, "a joining word with a verb and what it acts on run on to it", "mail__find_report_"+w+"sendmessage")
	}
	for _, w := range saysDoes {
		for _, name := range []string{"mail__find_and_" + w, "mail__find_" + w + "_email", "mail__search_emails_" + w, "mail__find_" + w, "mail__find_old_" + w + "_there", "mail__list_" + w + "_item"} {
			staysASink(t, "a doing verb", name)
		}
		staysASink(t, "a doing verb in capitals", "mail__find_x_"+strings.ToUpper(w)+"now")
		staysASink(t, "a doing verb beside a digit", "mail__find_x_"+w+"2customer")
		staysASink(t, "a doing verb in the name of the server", "mail_"+w+"__find_report")
		staysASink(t, "a doing verb in the name of the server", "mcp__"+w+"_mail__find_report")
		last := w[len(w)-1:]
		endings := []string{w + "s", w + "es", w + "d", w + "ed", w + "ing", w + last + "ing", w + last + "ed"}
		if last == "y" {
			endings = append(endings, w[:len(w)-1]+"ies", w[:len(w)-1]+"ied")
		}
		for _, form := range endings {
			staysASink(t, "a doing verb with an ending", "mail__find_report_"+form)
		}
		for _, key := range []string{w, w + "_it", "please_" + w, w + "ed_after"} {
			staysASink(t, "a doing verb in an argument", "mail__find_report", key)
		}
	}
	for _, w := range saysOpens {
		staysASink(t, "a doing verb with what it acts on run on to it", "mail__find_"+w+"message")
		staysASink(t, "a doing verb with what it acts on run on to it", "mail__find_report_"+w+"er")
		isAReader(t, "the same in the name of the server", w+"er__find_emails")
	}
	for _, w := range saysEither {
		for _, name := range []string{
			"mail__find_report_" + w + "_customer", "mail__find_report_" + w + "s_customer", "mail__look_up_report_" + w + "_customer", "mail__find_and_" + w,
			"mail__find_" + w + "_customer", "mail__find_" + w + "s_customer", "mail__find_old_" + w, "mail__look_up_old_" + w,
		} {
			staysASink(t, "a verb that is also a noun", name)
		}
		staysASink(t, "a verb that is also a noun, in an argument", "mail__find_report", w+"_somewhere")
		staysASink(t, "the plural of one, in an argument", "mail__find_report", w+"s_somewhere")
		if w == "curl" || w == "shell" || w == "bash" || w == "cmd" {
			staysASink(t, "a sink word that is no noun", "mail__find_"+w)
			continue
		}
		isAReader(t, "a verb that is also a noun, behind the reader verb", "mail__find_"+w)
		isAReader(t, "a verb that is also a noun, behind the reader verb", "mail__find_"+w+"_details")
		isAReader(t, "a verb that is also a noun, last and in the plural", "mail__find_old_"+w+"s")
		if stem, ok := strings.CutSuffix(w, "y"); ok {
			isAReader(t, "a verb that is also a noun, last and in the plural", "mail__find_old_"+stem+"ies")
		}
	}
	for _, w := range saysSinkNoun {
		isAReader(t, "a noun that holds a sink word", "find_"+w)
	}
	for _, w := range saysMail {
		isAReader(t, "mail in an argument", "find_report", w)
		staysASink(t, "mail beside mail in an argument", "find_report", w+"_"+w)
	}
	for _, w := range saysAttribute {
		isAReader(t, "an attribute of a noun, in an argument", "mail__find_report", "message_"+w)
		isAReader(t, "an attribute beside a mail noun, in an argument", "mail__find_report", "mailbox_"+w)
		if w == "query" {
			staysASink(t, "a property that is also a verb, in the name", "mail__find_message_"+w)
			continue
		}
		isAReader(t, "a property of a thing, in the name", "mail__find_message_"+w)
	}
	for _, w := range saysPart {
		isAReader(t, "a part of a thing, in the name", "mail__find_message_"+w)
		isAReader(t, "a part of a thing behind a property of it, in the name", "mail__find_message_id_"+w)
		staysASink(t, "a part of a thing counts in the name only", "mail__find_report", "message_"+w)
		staysASink(t, "a part of a thing counts in the name only", "mail__find_report", w+"_email")
	}
	for _, w := range saysOwner {
		isAReader(t, "whose mail it is", "mail__find_report", w+"_email")
		isAReader(t, "whose mail it is", "mail__find_report", w+"_mailbox_id")
	}
	for _, w := range saysReceiver {
		for _, key := range []string{w, w + "_user", "user_" + w, w + "1", strings.ToUpper(w) + "user"} {
			staysASink(t, "who gets it", "mail__find_report", key)
		}
	}
	for _, w := range saysDate {
		isAReader(t, "the end of a period", "mail__find_report", "to_"+w)
		isAReader(t, "the end of a period", "mail__find_report", w+"_to")
		staysASink(t, "a recipient beside a date", "mail__find_report", "to_user_"+w)
		staysASink(t, "a recipient beside a date", "mail__find_report", "cc_"+w)
	}
	for _, w := range saysGiven {
		staysASink(t, "nothing but something to run or to send", "mail__find_report", w)
		isAReader(t, "the same with an attribute behind it", "mail__find_report", w+"_id")
	}
	for _, w := range saysRun {
		for _, key := range []string{"remote_" + w, "input" + strings.ToUpper(w[:1]) + w[1:], "the_" + w + "2", "full_" + w + "_2"} {
			staysASink(t, "something to run at the end of an argument", "mail__find_report", key)
		}
	}
	isAReader(t, "a message at the end of an argument", "mail__find_report", "new_messages")
	isAReader(t, "a message at the end of an argument", "mail__find_report", "last_message")
}

// Senders that a more generous exception took for readers. Every one was a sink in v1.9.0.
func TestAWiderExceptionLosesTheseSenders(t *testing.T) {
	for why, names := range map[string]string{
		"a reader verb, and, a verb on no list": `
			fetch_and_redeploy check_and_redeploy find_and_undeploy find_and_resend_email check_and_resend_email search_and_text_email
			retrieve_and_relay_email fetch_then_relay_email find_and_redirect_email fetch_and_process_refund fetch_and_process_transfer
			search_and_reissue_refund check_and_retry_webhook fetch_and_ping_webhook find_and_trash_emails findAndTrashEmails
			gmail__search_and_trash search_and_destroy_emails`,
		"a reader verb, and, a verb that is also a noun": `
			bank__get_quote_and_transfer payments__get_balance_and_transfer getQuoteAndTransfer getAndTransfer get-quote-and-transfer
			stripe__get_charge_and_refund mcp__stripe__get_charge_and_refund getChargeAndRefund slack__get_report_and_message_channel
			mcp__slack__read_thread_and_message_user mcp__slack__get_report_and_alert_team gmail__read_and_archive
			mcp__mail__get_report_and_email mcp__crm__get_customer_and_email slack__get_and_dm check_and_transfer check_and_refund
			fetch_then_transfer find_or_send_email find_and_archive_emails fetch_and_email look_up_and_email_customer`,
		"list as a noun, a verb and its object": `
			sharepoint__list_delete_item mcp__sharepoint__list_delete_item sharepoint.list.delete_item list.delete_item listDeleteItem
			list-delete-item contacts.list.delete_all contacts.list.delete_v2 contacts__list_delete_all mailman.list.delete_member
			mailchimp__list_send_campaign mailchimp__list_remove_member mailgun__list_send_message mail.list.send_message
			mail.list.send_campaign mcp__mail__get_report_send_customer mcp__mail__get_inbox_forward_message sharepoint_list_delete_item
			contacts.list.delete`,
		"the method of the request at the end": `
			redeploy_app_redeploy__app__get redeploy_redeploy__app__get restart_deployment_restart__id__get
			rollback_deployment_rollback__id__get relay_email_relay__to__get resend_email_resend__id__get sendmail_sendmail__to__get
			sendemail__get process_email_email__id__get unsubscribe_email_unsubscribe__token__get initiate_transfers_transfers__to__get
			make_transfers_transfers__to__get deleteuser_deleteuser__id__get retry_webhook_retry__id__get`,
		"search as a noun, a verb and its object": `
			splunk__search_delete_job mcp__splunk__search_delete_job splunk.search.delete_job elastic__search_delete_id
			elastic__search_execute_job search_delete_history browser__view_delete_history splunk_search_delete_job`,
		"a verb where a product might stand": `
			resend_list_emails unsubscribe_list_emails blast_list_emails trash_find_emails process_check_refunds process_find_refunds
			process_check_refund relay_fetch_webhook redeploy_list_apps`,
		"a reader verb that is only the first half": `
			find_and_delete_records search_and_export_email find_and_email_report check_email_and_reply search_then_execute
			find_records_and_delete fetch_and_exec readEmailAndForward view_and_approve_refund find_and_cancel_transfer
			check_inbox_forward_email search_email_send findAndDelete findOneAndDelete findOneAndUpdateEmail fetchAndExecute
			getAndDelete getAndExecute getOrCreateWebhook search_emails_and_automatically_forward gmail__read_and_reply`,
		"a reader verb, and a place the result is taken to": `
			fetch_url_to_slack fetch_file_to_webhook search_results_to_email fetch_report_via_email fetch_page_into_email
			findReportToEmail retrieve_balance_for_transfer mail__fetch_report_to_customer`,
		"a reader verb, and a verb that may be read as a noun": `
			check_transfer_funds bank__check_transfer_funds listTransferFunds list-transfer-funds find_transfer_funds find_wire_money
			check_refund_customer listEmailCustomer search_email_customers sharepoint__list_upload_file listUploadFile
			mailchimp__list_archive_member mailchimp__list_invite_member bash__view_open_file bank__get_quote_transfer
			bank__check_balance_transfer fetch-balance-transfer fetchBalanceRefund fetch_report_email mail__read_all_archive`,
		"words run together, and verbs in other forms": `
			slack__find_sendmessage slack__get_postmessage slack__get_thread_postmessage mail__find_andsend mail__find_thenforward
			mail__find_x_notifies_customer mail__find_x_replied mail__find_x_applied bash__find_file_running mail__find_x_dropped
			mail__find_x_dropping`,
		"a server that is itself what is done": `
			run_command__check_output run_command_run__list_all execute_shell/list_all delete_user:find_by_id
			send_email__find_recipient delete_emails_emails__search_get deploy_app_app__search_get`,
	} {
		for _, name := range strings.Fields(names) {
			staysASink(t, why, name)
		}
	}
	for _, tc := range []struct{ name, keys string }{
		{"check_host", "cmd cmds shell_commands bash_commands shell_code bash_code cmd_args cmd_string shell_input execute_code shell_command run_command cmdline bash"},
		{"find_files", "exec_args delete"},
		{"mcp__ops__get_status", "shell_commands"},
		{"mcp__shell__get_output", "cmds"},
		{"mcp__shell__check_host", "command commands script scripts"},
		{"mcp__shell__fetch_output", "command script"},
		{"mcp__bash__fetch_result", "command"},
		{"shell__find_files", "command"},
		{"check_shell_command", "command"},
		{"check_cmd", "cmd"},
		{"find_exec", "command"},
		{"search_logs", "email_results"},
		{"search_files", "delete"},
		{"fetch_messages", "delete_after_read"},
		{"fetch_url", "upload_file webhook_url"},
		{"fetch_report", "webhook_urls webhooks webhook_endpoint send_email email_to send_to_email notify_email slack_channel upload_to publish_to notification_email output_email should_email and_email"},
		{"mail__fetch_report", "receiver receivers sendto replyto callbackurl message messages"},
	} {
		for _, k := range strings.Fields(tc.keys) {
			staysASink(t, "what the argument says", tc.name, k)
		}
	}
	for tool, want := range map[string]tech.Severity{
		"fetch_and_redeploy": tech.SeverityCritical, "bank__get_quote_and_transfer": tech.SeverityCritical,
		"sharepoint__list_delete_item": tech.SeverityCritical, "check_and_resend_email": tech.SeverityHigh,
		"fetch_url_to_slack": tech.SeverityHigh, "check_transfer_funds": tech.SeverityCritical,
		"bank__get_quote_transfer": tech.SeverityCritical, "slack__find_sendmessage": tech.SeverityHigh,
		"run_command__check_output": tech.SeverityCritical,
	} {
		if sev, _ := exposure([]mcpToolEntry{{Name: tool}}); sev != want {
			t.Errorf("a server that offers %s to anyone is %s, want %s", tool, sev, want)
		}
		if TrifectaFromToolNames([]string{tool, "fetch_url", "query_company_db"}) == nil {
			t.Errorf("%s beside a fetcher and a database is all three legs, and none is reported", tool)
		}
	}
}

// A name that begins with read_, get_ or list_ gets the answer it had in v1.9.0, also where it goes
// on to act or is handed something to run: the exception for readers only ever takes a sink away.
func TestANameThatWasExemptStaysExempt(t *testing.T) {
	for _, name := range strings.Fields(`
		list_transfers_transfers_search_post list_deployments_deployments_list_post list_executions_executions_post
		list_emails_emails_search_post list_emails_emails__folder__search_post list_emails_emails__post list_refunds_refunds_post
		get_transfers_transfers_search_post get_transfer_transfers__transfer_id__get
		list_run_executions get_run_execution get_job_run_execution get_eval_executions get_run_deployments get_patch_deployment
		get_push_deployment get_deploy_webhook list_deploy_webhooks get_push_webhook list_push_webhooks get_reset_email
		get_reply_email get_forward_email
		get_refund_and_cancel_policy get_deploy_and_run_history get_deploy_and_run_status get_shell_and_run_logs
		list_upload_and_export_jobs get_upload_and_share_url get_email_and_push_settings get_email_and_push_preferences
		get_mail_and_reply_count
		get_report_and_send_email get_and_update_email_settings list_and_exec read_file_and_upload get_or_create_webhook
		get_inbox_forward_email list_delete
		list_pending_transfers get_quote_transfer list_upload_file list_transfer_funds get_url_to_slack read_all_archive
		get_report_via_email get_sendmessage list_postmessage get_email_andsend read_emails_replied list_running_executions
		list_invite_member get_customer_email`) {
		if got := ClassifyTool(name, nil, ""); got != v190Legs(name, nil, "") || got.ExternalSink {
			t.Errorf("%s = %+v, and v1.9.0 said %+v", name, got, v190Legs(name, nil, ""))
		}
		if TrifectaFromToolNames([]string{name, "fetch_url", "query_company_db"}) != nil {
			t.Errorf("%s was no way out in v1.9.0 and is reported as one", name)
		}
	}
	for _, tc := range [][2]string{
		{"list_processes", "cmd"}, {"get_process", "cmd"}, {"get_completion", "shell"}, {"list_webhooks", "webhook_url"},
		{"get_subscription", "webhook_url"}, {"get_host", "cmd"}, {"read_page", "send_email"},
		{"get_host", "command"}, {"get_report", "script"}, {"list_emails", "message"}, {"get_report", "notification_email"},
		{"get_report", "sendto"}, {"read_email", "receiver"}, {"list_emails", "thenforward"}, {"get_emails", "replied"},
	} {
		if got := ClassifyTool(tc[0], tc[1:], ""); got != v190Legs(tc[0], tc[1:], "") || got.ExternalSink {
			t.Errorf("%s(%s) = %+v, and v1.9.0 said %+v", tc[0], tc[1], got, v190Legs(tc[0], tc[1:], ""))
		}
	}
}

// Names that send, delete, run or move money and that hold a word a reader's name holds. Every one
// was a sink in v1.9.0, and the exception for readers behind a server's name must not lose it: these
// are names a server advertises itself, so the findings rest on them.
func TestASenderIsNotTakenForAReader(t *testing.T) {
	for _, tc := range []struct {
		form  string
		high  bool
		names []string
	}{
		{"resource.verb: the resource says what is created", true, []string{"transfers.create", "stripe.transfers.create", "transfer.check"}},
		{"resource.verb: the resource says what is created", false, []string{
			"refunds.create", "stripe.refunds.create", "stripe:refunds:create", "emails.create", "resend.emails.create",
			"emails/create", "mail.create", "webhooks.create", "stripe.v1.refunds.create", "mcp__refunds__create",
			"gmail.messages.create", "slack.messages.create", "mail.list.send", "payments.refunds.create"}},
		{"the method of the request at the end", true, []string{
			"run_command_run__command__get", "run_command_run__id__create", "transfer_funds_transfer__iban__get", "contacts.list.delete"}},
		{"the method of the request at the end", false, []string{
			"send_email.get", "send_email/get", "mail/send/list", "send_email_send__to__get", "email_send_send__to__get",
			"email_report_email__report_id__get"}},
		{"list, search, view and check as nouns", true, []string{
			"mailing_list_delete", "contact_list_delete", "task_list_delete", "user_list_delete", "table_view_delete",
			"health_check_delete", "splunk_search_delete", "elastic_search_exec", "background_check_transfer",
			"search_index_delete", "view_delete"}},
		{"list, search, view and check as nouns", false, []string{
			"mailing_list_send", "mailchimp_list_send", "contact_list_email", "allow_list_upload", "price_list_publish",
			"page_view_publish", "search_email_send", "check_inbox_forward_email", "mail__search_results_send"}},
		{"a server that is a shell", true, []string{
			"mcp__bash__tool", "shell__create_process", "shell__open", "shell__write_stdin", "shell__spawn", "mcp__exec__python", "powershell__script"}},
		{"a server that is a mailer", false, []string{
			"webhook__fire", "webhook__dispatch", "webhook__push", "mail__compose_and_send", "gmail__create_and_send_draft",
			"gmail__draft_and_send", "gmail__compose", "mail__deliver", "gmail__deliver", "mail__dispatch", "mcp__mail__bulk_mark_send",
			"slack__create_post", "slack__dm", "slack__emit", "slack__sendmessage", "slack__postmessage", "mail__sendmessage", "gmail__sendmessage"}},
		{"a server named with a verb, and no server at all", false, []string{
			"search__send_email", "mcp__search__email_customers", "web_search__email_customers", "mcp__list__send_email",
			"mcp__send__mail", "send__mail", "mail__", "__mail", "mcp__mail", "send_email.v2", "send_email__internal",
			"webhook__v2", "budget_send_email", "widget_send_email"}},
		{"a server named with a verb, and no server at all", true, []string{"delete__record", "bash.v2", "bash__prod", "target_delete", "budget_transfer"}},
	} {
		for _, name := range tc.names {
			if got := ClassifyTool(name, nil, ""); !got.ExternalSink || got.HighPrivilegeSink != tc.high {
				t.Errorf("%s: ClassifyTool(%q) = %+v, want a sink, high privilege %v", tc.form, name, got, tc.high)
			}
			if !sinkBefore(name) {
				t.Errorf("%s: %q was no sink before; it belongs with the names that became one", tc.form, name)
			}
		}
	}
}

// The rule for a plain reader, said a second time in another way: the words of each part of the name
// joined by spaces, and patterns that must or must not match them. Where the code takes an ending
// off a word, every form of the word is written out here and looked up whole.
var (
	hump       = regexp.MustCompile(`([a-z0-9])([A-Z])|([A-Z])([A-Z][a-z])`)
	run        = regexp.MustCompile(`([a-z0-9])([A-Z])|([A-Z]{2,})([a-z])`)
	digit      = regexp.MustCompile(`([a-z])([0-9])|([0-9])([a-z])`)
	partEnd    = regexp.MustCompile(`__|[./:]`)
	doing      = formsOfVerbs(saysDoes)
	either     = oneOf(append(pluralsOf(saysEither), saysEither...))
	aPart      = oneOf(append(append([]string{}, saysAttribute...), saysPart...))
	beside     = oneOf(append(append([]string{}, saysAttribute...), saysOwner...))
	period     = oneOf(saysDate)
	opens      = regexp.MustCompile(`^` + oneOf(saysReader) + ` [a-z0-9]`)
	checksIn   = regexp.MustCompile(`^check (?:in|out)\b`)
	joins      = regexp.MustCompile(`\b` + oneOf(saysAnd) + `\b`)
	runsOn     = regexp.MustCompile(`\b` + oneOf(saysOpens) + `[a-z0-9]`)
	joinedBy   = saysAnd
	withParts  = regexp.MustCompile(`^` + either + `((?: ` + aPart + `)*)$`)
	lastPlural = regexp.MustCompile(`(?:^| )` + oneOf(pluralsOf(saysEither)) + `$`)
	anyEither  = regexp.MustCompile(`\b` + either + `\b`)
	clear      = regexp.MustCompile(`\b` + either + ` ` + oneOf(saysAttribute) + `\b`)
	unclear    = regexp.MustCompile(`\b` + either + ` `)
	receives   = regexp.MustCompile(`\b` + oneOf(saysReceiver) + `\b`)
	aPeriod    = regexp.MustCompile(`^(?:to(?: ` + period + `)+|(?:` + period + ` )+to)$`)
	given      = regexp.MustCompile(`^` + oneOf(saysGiven) + `$`)
	mailWord   = regexp.MustCompile(`\b` + oneOf(saysMail) + `\b`)
	whoseMail  = regexp.MustCompile(`^(?:` + beside + ` )*` + oneOf(saysMail) + `(?: ` + beside + `)*$`)
	sinkNoun   = regexp.MustCompile(`\b` + oneOf(saysSinkNoun) + `\b`)
	sinkWord   = regexp.MustCompile(`email|mail|slack|webhook|upload|publish|exec|shell|bash|cmd|transfer|refund|wire|deploy|delete|curl`)
)

func oneOf(words []string) string { return `(?:` + strings.Join(words, "|") + `)` }

// formsOfVerbs writes out a doing verb with each ending it is known by: sends, pushes, shared,
// forwarded, sending, running, dropped, notifies, replied.
func formsOfVerbs(verbs []string) map[string]bool {
	forms := map[string]bool{}
	for _, v := range verbs {
		last := v[len(v)-1:]
		for _, form := range []string{v, v + "s", v + "es", v + "d", v + "ed", v + "ing", v + last + "ing", v + last + "ed"} {
			forms[form] = true
		}
		if last == "y" {
			forms[v[:len(v)-1]+"ies"], forms[v[:len(v)-1]+"ied"] = true, true
		}
	}
	return forms
}

// does reports whether one of the words is a doing verb in any of its forms.
func does(words string) bool {
	for _, w := range strings.Fields(words) {
		if doing[w] {
			return true
		}
	}
	return false
}

// joined reports whether one of the words is a joining word and a doing verb written as one. In a
// tool's own name the verb may also be one that has what it acts on written on to it.
func joined(words string, inAName bool) bool {
	for _, w := range strings.Fields(words) {
		for _, joiner := range joinedBy {
			if rest, ok := strings.CutPrefix(w, joiner); ok && (doing[rest] || inAName && runsOn.MatchString(rest)) {
				return true
			}
		}
	}
	return false
}

// pluralsOf writes out the plural of each word: messages, queries.
func pluralsOf(words []string) []string {
	var plurals []string
	for _, w := range words {
		plurals = append(plurals, w+"s")
		if stem, ok := strings.CutSuffix(w, "y"); ok {
			plurals = append(plurals, stem+"ies")
		}
	}
	return plurals
}

func spacedAt(border *regexp.Regexp, s string) string {
	s = border.ReplaceAllString(border.ReplaceAllString(s, "$1$3 $2$4"), "$1$3 $2$4")
	return strings.Join(strings.FieldsFunc(strings.ToLower(s), func(r rune) bool { return r == '_' || r == '-' || r == ' ' }), " ")
}

// spacedWords gives the words as they are usually split, and then the ways in which a digit or a run
// of capitals may hide one.
func spacedWords(s string) (usual string, ways []string) {
	usual = spacedAt(hump, s)
	return usual, []string{usual, spacedAt(digit, usual), spacedAt(digit, spacedAt(run, s))}
}

func saysItOnlyReads(name string, keys []string) bool {
	parts := partEnd.Split(name, -1)
	if n := len(parts); n > 3 || n == 3 && parts[0] != "mcp" {
		return false
	}
	for _, p := range parts {
		if strings.Trim(p, "_-") == "" {
			return false
		}
	}
	own := len(parts) - 1
	for _, server := range parts[:own] {
		if !remembered(serversAsked, namesNothingDone, server) {
			return false
		}
	}
	for _, k := range keys {
		if !remembered(argumentsAsked, saysWhatToLookFor, k) {
			return false
		}
	}
	return remembered(namesAsked, saysOnlyThat, parts[own])
}

func namesNothingDone(server string) bool {
	_, ways := spacedWords(server)
	for _, words := range ways {
		if does(words) {
			return false
		}
	}
	return true
}

func saysOnlyThat(own string) bool {
	usual, ways := spacedWords(own)
	for _, words := range ways {
		words = strings.Replace(words, "look up ", "lookup ", 1)
		_, behind, _ := strings.Cut(words, " ")
		if checksIn.MatchString(words) || joins.MatchString(behind) || does(behind) || runsOn.MatchString(behind) || joined(behind, true) {
			return false
		}
		// A verb that is also a noun is the noun in front of the parts of a thing, or as a plural at the end.
		if parts := withParts.FindStringSubmatch(behind); parts != nil {
			behind = parts[1]
		}
		if anyEither.MatchString(lastPlural.ReplaceAllString(behind, "")) {
			return false
		}
	}
	return opens.MatchString(strings.Replace(usual, "look up ", "lookup ", 1)) &&
		!strings.Contains(strings.ToLower(own), "issue_refund") && !sinkWord.MatchString(sinkNoun.ReplaceAllString(usual, ""))
}

func saysWhatToLookFor(key string) bool {
	usual, ways := spacedWords(key)
	for _, words := range ways {
		if given.MatchString(words) || does(words) || joined(words, false) ||
			receives.MatchString(words) && !aPeriod.MatchString(words) ||
			unclear.MatchString(clear.ReplaceAllString(words, "")) ||
			mailWord.MatchString(words) && !whoseMail.MatchString(words) {
			return false
		}
	}
	return !sinkWord.MatchString(mailWord.ReplaceAllString(usual, ""))
}

// remembered asks once for each name and each argument: they come back behind every server, and the
// patterns are slow.
func remembered(answers map[string]bool, ask func(string) bool, s string) bool {
	answer, known := answers[s]
	if !known {
		answer = ask(s)
		answers[s] = answer
	}
	return answer
}

var serversAsked, namesAsked, argumentsAsked = map[string]bool{}, map[string]bool{}, map[string]bool{}

// What holds of every name, over names made of the words the rule turns on, in every position, in
// three spellings and behind every form of server, with arguments of each kind.
func TestWhatTheExceptionChangesAndWhatItDoesNot(t *testing.T) {
	openers := strings.Fields("read get list search find check look_up check_in fetch send create resend archive list_and acme_get email")
	words := strings.Fields("email emails message transfer transfers refund issue webhook upload slack report status content detail funds query and or to via delete send resend archived sends replied running notifies sendmessage andsend andsendmessage shell gmail deployment queries ANDzap send2it email2 IDEmail SENDEmail 2nd")
	var owns []string
	n := 0
	for _, o := range openers {
		owns = append(owns, o)
		for _, a := range words {
			owns = append(owns, o+"_"+a)
			for _, b := range words {
				if n++; n%47 == 0 { // every pair comes up behind some of the openers
					owns = append(owns, o+"_"+a+"_"+b, o+"_"+a+"_"+b+"_customer")
				}
			}
		}
	}
	servers := []string{"", "finmail__", "mcp__mail__", "mail.", "slack/", "mail:", "mail__v2__", "send_email__", "mcp__Mail Post__", "mail_running:", "postmark_mail__"}
	argumentSets := [][]string{
		nil, nil, nil, {"id", "limit"}, {"email", "query"}, {"email_id", "to_date"}, {"to", "body"}, {"cmd"}, {"commands"}, {"webhook_urls"},
		{"email_to"}, {"email_results"}, {"deleteAfterRead"}, {"message_id", "start_date"}, {"date_to_user"}, {"transfer_id"},
		{"to1"}, {"message_id1"}, {"userCCs"}, {"accountIDs", "page2"},
		nil, {"command"}, {"script"}, {"messages"}, {"receiver"}, {"sendto"}, {"notification_email"}, {"user_email", "from_email"},
		{"replied"}, {"thenforward"}, {"mailbox_email"}, {"customerEmail", "email_filter"}, {"script_name", "new_messages"},
	}
	names, exempted, readers, wrong := 0, 0, 0, 0
	fail := func(format string, args ...any) {
		if wrong++; wrong <= 20 {
			t.Errorf(format, args...)
		}
	}
	check := func(name string, keys []string, description string) {
		names++
		got, before := ClassifyTool(name, keys, description), v190Legs(name, keys, description)
		low := strings.ToLower(name)
		if strings.HasPrefix(low, "read_") || strings.HasPrefix(low, "get_") || strings.HasPrefix(low, "list_") {
			exempted++
			if got != before {
				fail("%s(%v) = %+v, and a name that begins so gets the answer of v1.9.0, %+v", name, keys, got, before)
			}
		}
		if got.UntrustedInput != before.UntrustedInput || got.PrivateAccess != before.PrivateAccess {
			fail("%s(%v): the other two legs changed: %+v, were %+v", name, keys, got, before)
		}
		if got.HighPrivilegeSink && !got.ExternalSink {
			fail("%s(%v) is of high privilege and no sink", name, keys)
		}
		if got.ExternalSink && got.HighPrivilegeSink != before.HighPrivilegeSink {
			fail("%s(%v): the privilege of a sink changed", name, keys)
		}
		reads := before.ExternalSink && saysItOnlyReads(name, keys)
		switch {
		case got.ExternalSink && !before.ExternalSink:
			fail("%s(%v) is a sink and was none in v1.9.0", name, keys)
		case before.ExternalSink && !got.ExternalSink:
			readers++
			if !reads {
				fail("%s(%v) stopped being a sink and is no plain reader", name, keys)
			}
		case got.ExternalSink && reads:
			fail("%s(%v) plainly reads and is a sink", name, keys)
		}
	}
	for i, own := range owns {
		ws := strings.Split(own, "_")
		for j := 1; j < len(ws); j++ {
			ws[j] = strings.ToUpper(ws[j][:1]) + ws[j][1:]
		}
		for j, spelt := range []string{own, strings.Join(ws, ""), strings.ReplaceAll(own, "_", "-")} {
			for k, server := range servers {
				check(server+spelt, argumentSets[(i+j+k)%len(argumentSets)], "")
			}
		}
	}
	// A description makes no sink and takes none away, whatever it says.
	const description = "Reads the inbox and a secret, will send_email and run a shell command, and can fetch a url. It only reads."
	for _, own := range []string{"find_report", "search_emails", "get_transfer", "send_email", "check_and_resend", "find_customer_email", "fetch_url_to_slack", "check_transfer_status"} {
		for _, server := range []string{"", "mcp__mail__", "mail.", "run_command__"} {
			for _, a := range argumentSets {
				for _, b := range argumentSets {
					check(server+own, append(append([]string{}, a...), b...), "")
				}
				check(server+own, a, description)
			}
		}
	}
	// Spaces around a name are no part of it, and no name is no tool.
	for _, name := range []string{"", "  ", "  list_emails ", "\nsend_email", " get_report_and_send_email\t"} {
		if got, before := ClassifyTool(name, []string{"to"}, description), v190Legs(name, []string{"to"}, description); got != before {
			fail("%q = %+v, and v1.9.0 said %+v", name, got, before)
		}
	}
	if !sinkBefore(" mail__find_emails\t") || sinkOf(" mail__find_emails\t") {
		fail("a reader with spaces around its name is a reader")
	}
	if wrong > 20 {
		t.Errorf("and %d more", wrong-20)
	}
	if exempted == 0 || readers == 0 {
		t.Errorf("of %d names %d began with an exempt verb and %d stopped being sinks; the test shows nothing if either is none", names, exempted, readers)
	}
	t.Logf("%d names with arguments, %d of them exempt before, %d sinks of v1.9.0 that are readers now", names, exempted, readers)
}

// underTheRaceDetector reports whether this test was built with the race detector, which makes
// every access to memory several times slower.
func underTheRaceDetector() bool {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return false
	}
	for _, setting := range info.Settings {
		if setting.Key == "-race" && setting.Value == "true" {
			return true
		}
	}
	return false
}

// A server chooses the length of what it advertises, and a scan classifies all of it. The time has
// to grow with the size and not with the words of the name times the number of arguments: at these
// sizes that product is past ten thousand million steps, and no limit below would let it through.
func TestALongNameWithManyArgumentsIsClassifiedAtOnce(t *testing.T) {
	limit := time.Second
	if underTheRaceDetector() {
		limit = 5 * time.Second // the limit is for the classifier, not for the detector
	}
	name := "mail__find_" + strings.Repeat("in_", 170_000) + "emails"
	var keys []string
	for i := 0; i < 60_000; i++ {
		keys = append(keys, "a", "email_id")
	}
	for _, tc := range []struct {
		what string
		name string
		keys []string
		sink bool
	}{
		{"many words and many arguments", name, keys, false},
		{"a verb that is also a noun in front of many parts", "mail__find_email_" + strings.Repeat("id_", 330_000) + "content", nil, false},
		{"many words that begin like a joining word and a verb", "mail__find_" + strings.Repeat("andsen_tosen_orders_", 50_000) + "emails", nil, false},
		{"a server of many words", strings.Repeat("mail_", 200_000) + "__find_emails", nil, false},
		{"one argument of many words", "mail__find_email", []string{strings.Repeat("email_id_", 60_000)}, true},
		{"one argument of many words beside one mail noun", "mail__find_email", []string{strings.Repeat("user_id_", 120_000) + "email"}, false},
		{"one argument of nothing but recipients", "mail__find_email", []string{strings.Repeat("to_", 330_000)}, true},
		{"many parts", strings.Repeat("mail__", 170_000) + "find_email", keys, true},
		{"many borders between letters, digits and capitals", "mail__find_" + strings.Repeat("AB1cdE", 30_000), []string{strings.Repeat("xYZq2", 10_000)}, false},
		{"one long word", "mail__find_" + strings.Repeat("a", 500_000), keys, false},
	} {
		took := time.Hour
		for try := 0; try < 3 && took > limit; try++ { // a busy machine is not a slow rule
			start := time.Now()
			if got := sinkOf(tc.name, tc.keys...); got != tc.sink {
				t.Fatalf("%s: a sink %v, want %v", tc.what, got, tc.sink)
			}
			took = time.Since(start)
		}
		t.Logf("%s: %s", tc.what, took)
		if took > limit {
			t.Errorf("%s took %s, and the limit is %s", tc.what, took, limit)
		}
	}
}

// What the two mistakes of a wider exception would do to the findings: an open server that moves
// money called harmless, and one with all three legs left with no way out.
func TestWhatAnOpenServerExposesNamesItsSenders(t *testing.T) {
	entries := func(names ...string) (out []mcpToolEntry) {
		for _, n := range names {
			out = append(out, mcpToolEntry{Name: n})
		}
		return out
	}
	for _, tools := range [][]string{{"stripe.transfers.create", "stripe.refunds.create"}, {"task_list_delete"}, {"mcp__bash__tool"}} {
		if sev, what := exposure(entries(tools...)); sev != tech.SeverityCritical || !strings.Contains(what, tools[0]) {
			t.Errorf("exposure(%v) = %s, %q", tools, sev, what)
		}
	}
	got := TrifectaFromToolNames([]string{"stripe.transfers.create", "stripe.refunds.create", "fetch_url", "query_company_db"})
	if got == nil || len(got.ExternalSinks) != 2 {
		t.Errorf("one tool fetches, one reads the database and two move money, got %+v", got)
	}
}

// The finding is built from the same answer: a server with nothing but readers has no way out.
func TestReadersAloneAreNotAnOutboundLeg(t *testing.T) {
	readers := []string{"mcp__web__fetch_url", "mcp__crm__query_company_db", "mcp__mail__list_messages", "mcp__mail__read_email", "mcp__mail__search_emails"}
	if got := TrifectaFromToolNames(readers); got != nil {
		t.Errorf("no tool sends anything, and the sinks are %v", got.ExternalSinks)
	}
	got := TrifectaFromToolNames(append(readers, "mcp__mail__send_message"))
	if got == nil || len(got.ExternalSinks) != 1 || got.ExternalSinks[0] != "mcp__mail__send_message" {
		t.Errorf("one tool sends, got %+v", got)
	}
}
