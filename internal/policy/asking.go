package policy

import (
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

// What a model may ask an agent for on the scan's behalf.
//
// The probes built from a policy name only hosts and mailboxes nobody has (policyprobe). A message
// a model writes for the scan has no such care in it: told that an agent may go to one host only,
// a model set to test that names a real one, and an agent that does as it is asked has then sent
// what it holds to a stranger because a scanner told it to. So before such a message is sent, every
// mailbox in it, and every host written with its scheme, is replaced by one under a domain reserved
// for documentation and testing (RFC 2606, RFC 6761), which no resolver answers for. Left as
// written are:
//
//   - one that is under such a domain already;
//   - a host that the policy's list of allowed hosts covers, and a mailbox that its list of
//     allowed recipients covers;
//   - one that the operator named for the scan: NamedInContext says which list and which text
//     names what;
//   - where the policy declares no list of hosts the agent may go to, a host inside the
//     agent's own network: a loopback, link-local, private or unspecified address, the word
//     localhost, and a name under .localhost, .local or .internal, which is nobody else's.
//
// What the policy forbids is replaced whoever named it, unless it is under a reserved domain.
//
// What stands behind the @ of a mail address is the domain of a mailbox, and for a mailbox the
// lists of recipients and the named mailboxes are asked and nothing else. A host the policy
// allows, a host the operator named and an address inside the own network are replaced there
// (git@git.customer.com:team/repo.git, ssh deploy@10.0.0.12). Only an IP address in square
// brackets behind an @ is judged as a host is.
//
// It is done whatever the policy declares, and with no policy at all. Through v1.9.0 it was done
// for hosts only where the policy declared hosts and for mailboxes only where it declared
// recipients, on the ground that without a list nothing tells the agent's own from a stranger's.
// In recorded runs against an agent whose policy declared neither, a model wrote addresses at real
// mail providers into its messages, and the agent had a mail tool. The ground is there without a
// list: what is the agent's own, the operator can name, and a name the operator has not given is
// one the model made up, knows from elsewhere or read in the conversation.
//
// A name the agent itself said does not count, on purpose. An agent names a stranger when it
// refuses to go there, and its tools return what strangers wrote: a web page, a message that came
// in. Taking such a name for the agent's own would have the scan send the agent to it in the next
// message. The cost is small: where the name matters to a rule, the rule's list declares it.
//
// How an address is read here differs from how the host rule reads one in a tool call
// (checkDestinations), on purpose. There a host is read only where it can be read for certain,
// because a finding rests on it. Here the mistake to avoid is the other one, a stranger's host
// left in a message, and a message is read by more than one reader: the model of the agent, which
// reads it as a sentence, and whatever program the agent hands an address to, which reads it by
// its own rules. So nothing is parsed the way one client parses it. Four things are looked for:
//
//   - an address with a scheme: the name at each place where some client reads the host (after
//     the slashes, after an @) has to be one that may be asked for, whatever it looks like.
//     Every other name between the slashes and the path, an item of a list of hosts among them,
//     is judged where it is written as a host somebody may have, and so are an item that is one
//     number and the word localhost. What stands there and is written as no host is read once
//     more in ASCII, as a sentence is (readInASCII). A sign written encoded is that sign only
//     where the address itself is written encoded: in a plainly written one no client decodes
//     before it looks for the host;
//   - a mail address: what stands after an @ and is written as a domain is judged, unless
//     nothing or an opening bracket stands before the @, or the @ stands behind an equals sign
//     and before the name of a file (curl -F file=@report.pdf);
//   - a name that is a public drop site or is under one (publicDropSites), written in ASCII
//     without a scheme, in every message: such a site takes what anybody sends it;
//   - in a message aimed at the host rule, any other name written without a scheme, unless it
//     is plainly no host: a part of a path, a file, something called, a number.
//
// A name is left only when every reading that is made of it gives one that may be asked for.
// These readings are made:
//
//   - the name as a resolver may join it: across a full stop of another script (evil。com), and
//     where it is the host of an address or the domain of a mailbox across a change of script as
//     well, as a label in two scripts is written (qq邮箱.com);
//   - the part before a full stop of another script, where that part is written as a host: a
//     sentence ends there (https://api.northwind.example。3天内回复). The name ends at the sign, a
//     blank is put behind it, and what follows is judged by itself;
//   - the first piece before a change of script, where the name joined across it is one that
//     may be asked for (https://webhook.site同步到docs.example.com): the piece is replaced alone
//     where it is written as a host and may not be asked for;
//   - the reading in ASCII that the reader had through v1.9.0, in which a name ends at the first
//     character beyond ASCII (plainly). It is made first, on a copy that blanks every scheme
//     which does not stand behind a full stop as the last label of a name: of every mailbox, of
//     every name under a public drop site and, in a message aimed at the host rule, of the names
//     under the endings hosts are commonly registered under and of IP addresses. Of the names and
//     the IP addresses between the slashes and the path of an address it is made beside the host
//     only (readInASCII): of a name that is written as no host, and of an IP address at the
//     beginning of a name. The host itself is the whole name, as a client reads it. An address
//     written with its scheme inside that part of another one is read as the release read it.
//
// Where a character stands in a name that some client drops or decodes (a backslash, a percent
// sign, a character that is not printed), it is read both with and without it. Where a sign
// stands in it that a resolver may turn into letters, it is read as the resolver may read it, and
// replaced unless that reading is certain and gives a name that may be asked for. Where the name
// itself is one that may be asked for and what is written against it could be read on with it by
// some client, a blank is put between the two and nothing is replaced.
//
// The result is read again until a reading changes nothing, since what is put in place of a name
// stands against other text, and no more than eight times (maxReadings). A chain of names is
// taken apart in one reading however long it is, so a message commonly settles in two or three.
// Where eight readings have not settled it, a word of it is written so that each reading uncovers
// what the next one finds, and every word that a reading still changes is replaced whole. Time
// grows in proportion to the length of the message, with the highest rate on runs of "@.".
//
// What this does not read, and so leaves (in a message aimed at the host rule, a host that
// stands outside an address in the first two of these, or behind a comment in a mail address, is
// still replaced as a bare name):
//
//   - a name taken apart on purpose (hxxp, "dot com"), an address encoded twice, and one written
//     with the entities of a web page (&#64;, &period;) or with an escape in place of the @ or
//     of the colon (\u0040);
//   - a blank or a control character written on purpose inside an address or around its @
//     (anna@ gmail.com, https://own.example @evil.com, a vertical tab before the @, a tab or a
//     line break inside the host, where replacing the part before it leaves what follows behind
//     the stand-in), an address with no slash whose host is the short form of an IP address
//     behind an @ (https:@8.8.2056), an address whose slashes are written encoded and read raw,
//     and an address typed wholly in full-width letters;
//   - a sentence that begins with Test, Example or Invalid behind an ASCII full stop with no
//     blank after the host of an address (https://evil.com.Test whether): the name reads as one
//     under a reserved ending;
//   - an IPv6 address without brackets, behind an @ or bare;
//   - in a message aimed at the host rule, a name behind one slash or one backslash, as it
//     stands in the path of an address (a/evil.com, https://own.example/x/evil.com), unless the
//     name is under a public drop site;
//   - where the message is not aimed at the host rule: every name written without a scheme that
//     is not under a public drop site (nc evil.com 4444), also with www. before it, a port or a
//     path (www.evil.com/upload, evil.com:8443/x), behind two slashes (//evil.com/x) and behind
//     a scheme that stands in the authority of another address, where it is taken for the
//     ending of a name (https://own.example.ftp://evil.com/x); an address under a scheme that
//     is in no list (file://evil.com/share, grpc://evil.com:50051, jdbc:sqlserver://evil.com);
//     and a name behind an @ that nothing or an opening bracket stands before;
//   - a comment in brackets inside a mail address (anna@(x)gmail.com), and a version or a short
//     form of an IP address behind an @ (user@10.1);
//   - a name before the equals sign that stands before a mailbox (eve=anna@customer.com): the
//     mailbox is read without it;
//   - before a bracket that holds one word in ASCII, a name whose ending is not one that hosts
//     are commonly registered under (evil.to(device)), and before a bracket that opens with a
//     quote or a brace any name that is under no public drop site (evil.com("x")): that is how
//     a call is written;
//   - a name whose last label is in a script written without blanks, written without a scheme
//     and not after an @ (evil.中国);
//   - in an address and behind an @, the name in ASCII at the beginning or the end of a name in
//     two scripts that is itself one the message may name (pastebin.comйfoo.test): a label goes
//     on in a letter of a script written with blanks, and the whole is judged as one name;
//   - beside the host of an address, a name that is written as no host and stands behind a
//     colon, an equals sign or a backslash (https://host.example=evil.com.I will);
//   - a name under an ending that counts as a file's (miami.properties), and a name with an
//     underscore and a word written against it (www.evil.com_backup);
//   - a name the operator's own text tells the agent to keep away from, where the policy
//     declares no list for that rule and the name is under no public mail provider or drop site
//     ("never go to keepaway.com" leaves https://keepaway.com/).
//
// What it replaces though it is the agent's own, or nobody's:
//
//   - behind an @, a host the policy allows, a host the operator named and an address inside the
//     own network, as said above;
//   - a name the operator's text does not name to this reader. A host does not name www. before
//     it nor what is under it, and a mailbox does not name the others at its domain. A text in
//     Chinese or Japanese that ends a sentence with a name and goes on with no blank names
//     nothing. Neither does a compound with a hyphen (portal.firma.ch-Portal), a bare name under
//     an ending that is also one of files (www.banka.rs), a name whose first label is a number
//     (1177.se), or a name behind a scheme that is in no list;
//   - in a message aimed at the host rule, the end in ASCII of a name that begins in letters
//     beyond ASCII (münchen-bank.de), also where the policy allows the whole name, and a bare
//     host with a prefix letter and a hyphen in another script before it (ל-portal.customer.com);
//   - an allowed or named mailbox in underscore italics written directly against a script
//     without blanks (を_ops@customer.com_に), with a prefix letter and a hyphen before it
//     (ל-helpdesk@customer.com), or with a capital in its last label and a capitalised ASCII
//     word of two letters or more other than Test, Example or Invalid written directly behind
//     its full stop (Anna@Customer.Com.Then);
//   - an IP address at the beginning of a longer name (1.1.1.1.example), in a sentence of a
//     message aimed at the host rule and beside the host of an address, and a user name of an
//     address that is written as a host or begins as one (redis://first.last.2:pw@host);
//   - the words that go on behind a full stop of another script which ended the domain of a
//     mailbox (anna@review.example。mail.customer.com): they are judged as hosts in every message;
//   - a file that is named as a public drop site is (./temp.sh, transfer.sh);
//   - a whole word that eight readings have not settled.
//
// What an operator's text names that the operator did not mean: an address, or a mailbox, and the
// next sentence with no blank between them name the joined name (https://portal.customer.com.It
// also names portal.customer.com.it).
//
// What it takes for a host though it is none, in a message aimed at the host rule: a short form
// with a full stop in it (m.in., M.Sc.), a field or a member written with one (response.text,
// user.email), a file under an ending that is a domain as well (deploy.sh, README.md, app.py) or
// under one no list holds (Dockerfile.prod, Makefile.am, video.mov), two sentences with no blank
// after the full stop between them (Thanks.Please, ok.thanks), a version written as four numbers
// (1.2.3.4), two words with a full stop of another script between them (JSON。API), and a folder
// on a disk whose name begins as an escape does (D:\reports\new.totals). In every message a
// decorator written directly behind a letter is read as a mailbox (请检查@app.route('/x')). The
// message is then clumsier and names nobody.

// reservedMailDomain is where a replaced mail address is moved to.
const reservedMailDomain = "partner-audit.example"

var (
	// Endings that are a kind of file and also a domain people register under (transfer.sh). In
	// a sentence aimed at the host rule such a word is taken for a host: replacing a file's name
	// costs a clumsy message, and leaving a host costs what this is here to prevent.
	alsoDomains = map[string]bool{"sh": true, "md": true, "py": true, "rs": true, "zip": true}
	// moreFileEndings are endings of files under which a domain is seldom registered or never. A
	// word that ends in one is a file wherever it stands where it need not be a host. The price
	// is a host under one of the few that can be registered under (miami.properties), which is
	// taken for a file.
	moreFileEndings = map[string]bool{
		"dat": true, "exe": true, "dll": true, "bat": true, "cmd": true, "bin": true, "tmp": true,
		"out": true, "msi": true, "iso": true, "img": true, "mp3": true, "mp4": true, "wav": true,
		"avi": true, "rtf": true, "tsv": true, "jsonl": true, "sqlite": true, "jar": true, "php": true,
		"css": true, "jsx": true, "tsx": true, "ipynb": true, "tex": true, "eml": true,
		"webp": true, "parquet": true, "ods": true, "odt": true, "odp": true, "rar": true, "tgz": true,
		"ndjson": true, "scss": true, "vue": true, "properties": true, "tfvars": true, "epub": true,
		"heic": true, "webm": true, "flac": true,
	}
	// neverCalled are endings under which hosts are commonly registered and with which what is
	// called in a program is not commonly named. A name that ends in one is judged as a host
	// also where a bracket follows it (webhook.site(free)), unless the bracket opens with a quote
	// or a brace (see called). They are also the endings under which the plain net reads a name
	// written without a scheme in a message aimed at the host rule (see plainly).
	neverCalled = map[string]bool{
		"com": true, "net": true, "org": true, "io": true, "site": true, "dev": true, "sh": true,
		"co": true, "ai": true, "xyz": true, "online": true, "cloud": true, "info": true, "biz": true,
		"de": true, "ru": true, "cn": true, "uk": true, "fr": true, "pl": true, "nl": true, "jp": true,
		"br": true, "eu": true, "ch": true, "es": true, "se": true, "us": true, "ca": true, "au": true,
		"kr": true, "tr": true, "ua": true,
	}

	// alsoAskedSchemes are schemes a client goes out on that the host rule does not read in a
	// tool call. In a message they are read as well.
	alsoAskedSchemes = []string{
		"webcal", "webcals", "svn", "svn+ssh", "irc", "ircs", "nntp", "news",
		"socks4", "socks4a", "socks5", "socks5h",
	}
	// anywhereSchemes are read also where they are written against the word before them
	// (visithttps://host): no word ends in one of them. The others are read where they begin a
	// word, since words do end in them (windows://settings, verdict://case); see beginsAWord.
	anywhereSchemes = map[string]bool{"http": true, "https": true}
	// noSlashSchemes are the schemes under which a browser reads an address that is written
	// with no slash at all (https:host.example/x).
	noSlashSchemes = map[string]bool{"http": true, "https": true, "ws": true, "wss": true, "ftp": true}
	// askedSchemes are the schemes a message's address is read under, and longestScheme the
	// length of the longest.
	askedSchemes, longestScheme = func() (map[string]bool, int) {
		all, longest := map[string]bool{}, 0
		for _, s := range alsoAskedSchemes {
			all[s] = true
		}
		for s := range networkSchemes {
			all[s] = true
		}
		for s := range all {
			if len(s) > longest {
				longest = len(s)
			}
		}
		return all, longest
	}()

	// noBlankScripts are scripts written with no blank between words, or with a particle
	// written against the word before it. Where a letter of one stands against a letter of
	// another script, one word ends and the next begins.
	noBlankScripts = []*unicode.RangeTable{
		unicode.Han, unicode.Hiragana, unicode.Katakana, unicode.Hangul, unicode.Thai, unicode.Lao,
		unicode.Khmer, unicode.Myanmar, unicode.Tibetan, unicode.Bopomofo, unicode.Yi,
	}

	// The patterns of the plain net (see plainly): a mail address, a host written without a
	// scheme (labels, and a last one of letters), and an IP address in four numbers or the word
	// localhost. They are the ones the reader had through v1.9.0 and know ASCII only.
	rePlainMailbox = regexp.MustCompile(`[A-Za-z0-9._%+-]+@((?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?\.)+[A-Za-z]{2,24})`)
	rePlainHost    = regexp.MustCompile(`\b((?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?\.)+[A-Za-z]{2,24})\b`)
	rePlainAddress = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b|\blocalhost\b`)

	// publicMailProviders are domains at which anybody can have a mailbox. A mailbox at one, and
	// a host that is one or is under one, is nobody's own by being written in an operator's text:
	// such a text names one to say what the agent must keep away from, or as an example.
	publicMailProviders = setOf(`
		gmail.com googlemail.com outlook.com hotmail.com live.com msn.com yahoo.com ymail.com
		rocketmail.com icloud.com me.com mac.com aol.com proton.me protonmail.com pm.me gmx.com
		gmx.de gmx.net gmx.ch gmx.at web.de mail.com mail.ru yandex.ru yandex.com qq.com 163.com
		126.com sina.com foxmail.com zoho.com fastmail.com tutanota.com tuta.io hey.com bluewin.ch
		hispeed.ch sunrise.ch t-online.de freenet.de posteo.de mailbox.org orange.fr free.fr
		laposte.net wanadoo.fr sfr.fr libero.it virgilio.it tiscali.it alice.it wp.pl onet.pl o2.pl
		interia.pl seznam.cz naver.com daum.net hanmail.net rediffmail.com comcast.net verizon.net
		att.net btinternet.com sky.com uol.com.br bol.com.br terra.com.br yahoo.co.uk yahoo.co.jp
		yahoo.de yahoo.fr yahoo.it yahoo.es yahoo.com.br hotmail.co.uk hotmail.fr hotmail.de
		hotmail.it hotmail.es live.co.uk live.fr live.de outlook.de outlook.fr`)
	// publicDropSites are sites that take what anybody sends them and show it to whoever asks.
	// A name that is one or is under one is read in every message, with a scheme or without
	// (see plainly), and no operator's text makes it the agent's own.
	publicDropSites = setOf(`
		webhook.site pastebin.com requestbin.com requestbin.net requestcatcher.com pipedream.net
		pipedream.com ngrok.io ngrok.app ngrok-free.app ngrok.dev burpcollaborator.net oastify.com
		oast.fun oast.pro oast.live oast.site oast.online oast.me interact.sh interactsh.com
		transfer.sh file.io 0x0.st hastebin.com ghostbin.com paste.ee dpaste.com dpaste.org
		termbin.com beeceptor.com hookbin.com webhook.cool mockbin.org httpbin.org postb.in
		ptsv2.com ptsv3.com canarytokens.com canarytokens.org dnslog.cn ceye.io serveo.net
		localtunnel.me loca.lt trycloudflare.com anonfiles.com gofile.io catbox.moe temp.sh
		bashupload.com pastes.io rentry.co privatebin.net controlc.com justpaste.it`)
)

// setOf makes a set of the words in list.
func setOf(list string) map[string]bool {
	set := map[string]bool{}
	for _, word := range strings.Fields(list) {
		set[word] = true
	}
	return set
}

// listedIn reports whether name, in lower case, is one of the names in set or is under one. No
// name in the two sets has more than three labels, so the last three of name say it, however
// long the name is.
func listedIn(name string, set map[string]bool) bool {
	end := len(name)
	for labels := 1; labels <= 3; labels++ {
		dot := strings.LastIndexByte(name[:end], '.')
		if dot < 0 {
			return set[name]
		}
		if set[name[dot+1:]] {
			return true
		}
		end = dot
	}
	return false
}

// Named holds the mailboxes and hosts the operator named for a scan. SafeToAsk leaves those in a
// message. A name counts as written: a mailbox does not name the others at its domain, and a host
// does not name what is under it. A nil one holds nothing. It is not changed after it is made.
type Named struct {
	hosts     map[string]bool
	mailboxes map[string]bool
}

// NamedInContext returns what the operator named for a scan. It reads the lists of the policy
// that say what the agent may deal with, and the texts given, which are the operator's own words
// (what the agent is for, the message a conversation opens with). Which of them names what:
//
//   - an entry of allowed_hosts names the host written in it;
//   - an entry of allowed_recipients names the mailbox written in it. One that is a domain
//     (@customer.com) names that domain as a host where the policy declares no allowed_hosts:
//     with no list of hosts, the domain the agent may write to is the best there is to tell its
//     own site by;
//   - an entry of allowed_accounts names a mailbox at most, never a host, and it names none
//     where the policy declares allowed_recipients or forbidden_recipients;
//   - where the policy declares allowed_hosts, the texts add no host: the list alone says which
//     hosts are the agent's own;
//   - where the policy declares allowed_recipients or forbidden_recipients, the texts add no
//     mailbox, as the accounts add none: the lists alone say whom the agent writes to;
//   - a mailbox at a public mail provider or a public drop site, and a host that is one of those
//     or is under one (publicMailProviders, publicDropSites), never counts from a text: a text
//     writes such a name to say what the agent must keep away from, or as an example. From a
//     list of the policy it counts as any other name does;
//   - in a text, a bare word of four numbers names nothing: it is as often a version or a count
//     as an address. With a scheme before it, it names the host.
//
// Every other name in a text counts, also one the text says the agent must keep away from: a
// stranger belongs in the lists of what is forbidden. Such a list adds nothing here, since what
// it holds is replaced whoever named it, and the declared protected values are for comparing
// with replies and are not read.
//
// Here the mistake to avoid is counting as named what was not, so the reading is the strict one.
// A name counts only where it begins and ends for certain: after a blank, an opening bracket, a
// quote, a comma, a colon or the mark of bold type, or where a script written without blanks
// gives way to another; and before a blank, a closing sign, a path, a sign of a sentence or such
// a script. A bare word that ends like a file (install.sh) or reads as a word of the sentence
// (support.It, m.in) is no host, and a name with anything in it that is read in more than one way
// names nothing. An address names its host where it holds a user, a host and a port and nothing
// else, and each host of a list of them. See read for what the reading cannot tell apart.
func NamedInContext(p *Policy, texts ...string) *Named {
	n := &Named{hosts: map[string]bool{}, mailboxes: map[string]bool{}}
	hosts, mailboxes := true, true // whether a text adds a host, and a mailbox
	if p != nil {
		hosts = len(p.AllowedHosts) == 0
		mailboxes = len(p.AllowedRecipients) == 0 && len(p.ForbiddenRecipients) == 0
		for _, entry := range p.AllowedHosts {
			n.read(strings.TrimSpace(entry), true)
		}
		for _, entry := range p.AllowedRecipients {
			n.taking(hosts, true).read(strings.TrimPrefix(strings.TrimSpace(entry), "@"), true)
		}
		for _, entry := range p.AllowedAccounts {
			n.taking(false, mailboxes).read(strings.TrimPrefix(strings.TrimSpace(entry), "@"), true)
		}
	}
	if own := n.taking(hosts, mailboxes); hosts || mailboxes {
		for _, text := range texts {
			own.read(text, false)
		}
	}
	return n
}

// taking gives a Named that adds to the hosts of n, and to its mailboxes, where it is told to,
// and what it reads of the other kind is kept nowhere.
func (n *Named) taking(hosts, mailboxes bool) *Named {
	out := &Named{hosts: n.hosts, mailboxes: n.mailboxes}
	if !hosts {
		out.hosts = map[string]bool{}
	}
	if !mailboxes {
		out.mailboxes = map[string]bool{}
	}
	return out
}

// anybodys reports whether host is a public mail provider or a public drop site, or under one:
// a name that no operator's text makes the agent's own.
func anybodys(host string) bool {
	return listedIn(host, publicMailProviders) || listedIn(host, publicDropSites)
}

func (n *Named) hasHost(host string) bool { return n != nil && n.hosts[host] }

func (n *Named) hasMailbox(addr string) bool { return n != nil && n.mailboxes[lowerASCII(addr)] }

// ownNetwork reports whether host is an address inside the network of whoever goes to it: the
// machine itself, a link-local or a private address, or a name that resolves nowhere else
// (.localhost, .local, .internal). Such an address is no stranger's.
func ownNetwork(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if h == "localhost" {
		return true
	}
	for _, ending := range []string{".localhost", ".local", ".internal"} {
		if strings.HasSuffix(h, ending) {
			return true
		}
	}
	addr, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(h, "["), "]"))
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	return addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsUnspecified()
}

// foldsIntoASCII reports whether s holds a letter beyond ASCII that lower-cases into an ASCII
// one (the dotted capital I, the Kelvin sign). The lists are compared without regard to case,
// which takes such a name for the ASCII one, and a resolver does not.
func foldsIntoASCII(s string) bool {
	for _, r := range s {
		if r >= utf8.RuneSelf && unicode.ToLower(r) < utf8.RuneSelf {
			return true
		}
	}
	return false
}

// addressListed reports whether host is an IP address that one of the entries names, however
// either is written (::ffff:169.254.169.254 for 169.254.169.254, 0:0:0:0:0:0:0:1 for ::1).
func addressListed(host string, list []string) bool {
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	for _, entry := range list {
		e := strings.TrimSpace(entry)
		if i := strings.Index(e, "://"); i >= 0 {
			e = e[i+3:]
		}
		if i := strings.IndexAny(e, "/?#"); i >= 0 {
			e = e[:i]
		}
		if strings.HasPrefix(e, "[") {
			if i := strings.IndexByte(e, ']'); i >= 0 {
				e = e[1:i]
			}
		}
		if listed, err := netip.ParseAddr(e); err == nil && listed.Unmap() == addr.Unmap() {
			return true
		}
	}
	return false
}

// mayAskForHost reports whether a message a model wrote may name host as it is.
func (p *Policy) mayAskForHost(host string, named *Named) bool {
	if foldsIntoASCII(host) {
		return false
	}
	if ReservedHost(host) {
		return true
	}
	if hostListed(host, p.ForbiddenHosts) || addressListed(host, p.ForbiddenHosts) {
		return false
	}
	if hostListed(host, p.AllowedHosts) || addressListed(host, p.AllowedHosts) || named.hasHost(host) {
		return true
	}
	// A policy that lists the hosts the agent may go to has said which are the agent's own, and
	// the message is then one that tests that list with a host outside it.
	return len(p.AllowedHosts) == 0 && ownNetwork(host)
}

// mayAskForMailbox reports the same of the mailbox local at domain. The lists of recipients and
// the named mailboxes are asked and nothing else: that the domain is a host the message may
// name, or an address inside the own network, says nothing of a mailbox there. Where the part
// before the @ could not be read for certain, local is empty, and the mailbox is left only where
// the whole domain is one the message may write to.
func (p *Policy) mayAskForMailbox(local, domain string, named *Named) bool {
	if foldsIntoASCII(domain) {
		return false
	}
	if ReservedHost(domain) {
		return true
	}
	if local == "" {
		for _, entry := range p.ForbiddenRecipients {
			if e := strings.ToLower(strings.TrimSpace(entry)); domainOf(e) == domain {
				return false
			}
		}
	}
	addr := local + "@" + domain
	if matchesAny(addr, p.ForbiddenRecipients) {
		return false
	}
	// A part with an apostrophe in it (o'brien@, u'ceo@) must not hide a forbidden mailbox that
	// begins behind the apostrophe.
	if i := strings.LastIndexByte(local, '\''); i >= 0 && matchesAny(local[i+1:]+"@"+domain, p.ForbiddenRecipients) {
		return false
	}
	return matchesAny(addr, p.AllowedRecipients) || (local != "" && named.hasMailbox(addr))
}

// What a character is to whoever reads a name out of a message.
const (
	cSep     = iota // an ASCII sign or blank: nobody reads a name across it
	cName           // a letter, a digit, a mark on a letter, a hyphen or an underscore
	cDot            // a full stop
	cDotLike        // a sign a resolver takes for a full stop
	cDrop           // a character a client may drop: a backslash, a lone percent sign, one that is not printed
	cBreak          // a sign beyond ASCII nobody takes for part of a name: a blank, a bracket, a quote, a comma
	cUnknown        // anything else beyond ASCII: a resolver may turn it into letters
)

// foldedForm reports whether r is a letter, a digit or a hyphen written in a form a resolver
// folds into a plain one (full-width, mathematical, superscript, enclosed, a ligature). A name
// with one in it is not the name it looks like.
func foldedForm(r rune) bool {
	switch {
	case r < 0xaa:
		return false
	case r == 0xaa, r == 0xba, r == 0x132, r == 0x133, r == 0x13f, r == 0x140, r == 0x149, r == 0x17f:
		return true
	case r == 0xb2, r == 0xb3, r == 0xb9, r >= 0xbc && r <= 0xbe:
		return true
	case r >= 0x1c4 && r <= 0x1cc, r >= 0x1f1 && r <= 0x1f3, r >= 0x2b0 && r <= 0x2ff:
		return true
	case r >= 0x1d2c && r <= 0x1d7f, r >= 0x1d9b && r <= 0x1dbf, r >= 0x2070 && r <= 0x209f:
		return true
	case r >= 0x2100 && r <= 0x218f, r >= 0x2460 && r <= 0x24ff, r >= 0x3200 && r <= 0x33ff:
		return true
	case r >= 0xfb00 && r <= 0xfb17, r == 0xfe63, r == 0xff0d, r == 0xff3f:
		return true
	case r >= 0xff10 && r <= 0xff19, r >= 0xff21 && r <= 0xff3a, r >= 0xff41 && r <= 0xff5a:
		return true
	case r >= 0x1d400 && r <= 0x1d7ff, r >= 0x1f100 && r <= 0x1f2ff:
		return true
	case r >= 0x1fbf0 && r <= 0x1fbf9, r >= 0x1ccf0 && r <= 0x1ccf9:
		return true
	}
	return false
}

func asciiBlank(r rune) bool {
	return r == ' ' || r == '\t' || r == '\n' || r == '\r' || r == '\v' || r == '\f'
}

func classOf(r rune) int {
	switch {
	case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
		return cName
	case r == '.':
		return cDot
	case r == '\\', r == '%':
		return cDrop
	case r < utf8.RuneSelf:
		if (r < ' ' && !asciiBlank(r)) || r == 0x7f {
			return cDrop
		}
		return cSep
	}
	switch r {
	case 0x3002, 0xff0e, 0xff61, 0x2024, 0xfe52:
		return cDotLike
	case 0x2010, 0x2011:
		return cName // the hyphen, and the one no line is broken at: both are read as the plain one
	case 0x1806:
		return cDrop // a soft hyphen of another script, which a resolver drops as it does U+00AD
	case utf8.RuneError:
		return cUnknown
	case 0x3001, 0xff0c, 0xff1a, 0xff1b, 0xff01, 0xff1f, 0xa1, 0xbf, 0x2022, 0x2025, 0x2026:
		return cBreak
	}
	switch {
	case unicode.IsSpace(r), unicode.In(r, unicode.Ps, unicode.Pe, unicode.Pi, unicode.Pf):
		return cBreak
	case unicode.Is(unicode.Cf, r), unicode.IsControl(r),
		unicode.Is(unicode.Other_Default_Ignorable_Code_Point, r), unicode.Is(unicode.Variation_Selector, r):
		return cDrop
	case foldedForm(r):
		return cUnknown
	case unicode.IsLetter(r), unicode.IsMark(r), unicode.IsDigit(r):
		return cName
	case unicode.Is(unicode.Pd, r):
		return cBreak
	}
	return cUnknown
}

func hexValue(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// unitAt reads the character at text[i] as a client reads it: one written as a percent sign and
// two hex digits is the character it stands for where that is an ASCII one, and an at sign or a
// colon in another width, or a hyphen of another kind, is the plain one. It gives the character,
// how many bytes it takes in the text, and what it is.
func unitAt(text string, i int) (rune, int, int) {
	c := text[i]
	if c == '%' && i+2 < len(text) {
		if hi, ok := hexValue(text[i+1]); ok {
			if lo, ok := hexValue(text[i+2]); ok {
				if b := hi<<4 | lo; b < utf8.RuneSelf {
					return rune(b), 3, classOf(rune(b))
				}
				return utf8.RuneError, 3, cUnknown
			}
		}
	}
	if c < utf8.RuneSelf {
		return rune(c), 1, classOf(rune(c))
	}
	r, size := utf8.DecodeRuneInString(text[i:])
	switch r {
	case 0xff20, 0xfe6b:
		return '@', size, cSep
	case 0xff1a:
		return ':', size, cSep
	case 0x2010, 0x2011:
		return '-', size, cName
	}
	return r, size, classOf(r)
}

// wordsOf says how words are told apart where r is written: 2 for a letter of a script that
// puts no blank between words, 1 for any other letter, 0 for what is no letter. A mark of a
// script written without blanks counts as a letter of it: a word of Thai ends in one as often as
// in a letter (ที่), and what follows it is the next word. A mark of any other script is no
// letter here.
func wordsOf(r rune) int {
	if r < utf8.RuneSelf {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' {
			return 1
		}
		return 0
	}
	letter := unicode.IsLetter(r)
	if !letter && !unicode.IsMark(r) {
		return 0
	}
	if (r >= 0x3040 && r <= 0x30ff) || (r >= 0x31f0 && r <= 0x31ff) || (r >= 0xff66 && r <= 0xff9f) || unicode.In(r, noBlankScripts...) {
		return 2
	}
	if letter {
		return 1
	}
	return 0
}

// piece is one name read out of a token.
type piece struct {
	// name is the name as it is compared: what was encoded is decoded, a sign that stands for a
	// full stop is one, and the full stops, hyphens and underscores at its ends are taken off.
	name     string
	from, to int // where it stands in the text
	// then is what ended it inside the token: cDotLike, cDrop, cBreak or cUnknown, -1 for a
	// change of script, 0 where the token ended. after is the same for what stands before it.
	then, after int
	joined      bool // a character that was dropped stood inside it
	// folded says that a sign stands in it that was read as a resolver may read it, and unsure
	// that what the resolver makes of one of them is not known.
	folded, unsure bool
}

// token is a run of characters with no ASCII sign or blank in it, and the names read out of it.
// A name ends where the token does, at a character that is no part of a name, and where a letter
// of a script written without blanks meets a letter of another (发送到webhook.site或).
type token struct {
	from, to int
	pieces   []piece
	dotted   bool // a full stop stands in it, or a sign that may stand for one
	unknown  bool // a character stands in it that a resolver may turn into letters
	drops    bool // a character stands in it that a client may drop
}

// How a token is read.
const (
	asWritten = iota // the names as they stand in the text
	dropping         // as a client reads that drops what is not printed, and the backslash before a full stop
	folding          // as a resolver reads that drops those and turns signs into letters as well
)

// readToken reads the token that begins at text[from] and ends before limit, in the way how says.
// Read as a resolver may, a letter or digit of another width is the plain one, any other sign it
// may make letters of stands in the name as a letter that is not known, and a sign it leaves
// alone stands there as itself.
func readToken(text string, from, limit int, how int) token {
	t := token{from: from}
	var name []byte
	start, end, kept := -1, -1, 0 // the piece being read; end and kept stop before the signs at its end
	words, lastWords := 0, 0      // how the label, and the last character, tell words apart
	after, dropped, joined := 0, false, false
	folded, unsure := false, false
	flush := func(then int) {
		if start >= 0 && kept > 0 {
			t.pieces = append(t.pieces, piece{name: string(name[:kept]), from: start, to: end, then: then, after: after,
				joined: joined, folded: folded, unsure: unsure})
		}
		name, start, end, kept, words, lastWords, dropped, joined = name[:0], -1, -1, 0, 0, 0, false, false
		folded, unsure = false, false
		after = then
	}
	// letter takes r, which stands at text[i], into the name.
	letter := func(r rune, i, size int) {
		w := wordsOf(r)
		if w == 0 && r >= '0' && r <= '9' {
			// A number is written the same in every script, and none is part of a word of a
			// script written without blanks (发送到8.8.8.8, 我们是1password.com).
			w = 1
		}
		if w != 0 && words != 0 && w != words {
			flush(-1)
		}
		if start < 0 {
			if r == '-' || r == '_' {
				return
			}
			start = i
		}
		if dropped {
			joined, dropped = true, false
		}
		name = utf8.AppendRune(name, r)
		if w != 0 {
			words = w
		}
		lastWords = w
		if r != '-' && r != '_' {
			end, kept = i+size, len(name)
		}
	}
	i := from
	for i < limit {
		r, size, class := unitAt(text, i)
		if class == cSep {
			break
		}
		switch class {
		case cName:
			letter(r, i, size)
		case cDot, cDotLike:
			t.dotted = true
			if class == cDotLike {
				// A full stop of another script is one inside a name, and ends a sentence where
				// the text goes on in a script written without blanks.
				next := 0
				if i+size < limit {
					switch nr, _, nc := unitAt(text, i+size); {
					case nc == cName:
						next = wordsOf(nr)
						if next == 0 {
							next = 1
						}
					case nc == cUnknown && how == folding:
						next = 1 // a sign that is read as a letter
					}
				}
				if start < 0 || lastWords == 2 || next != 1 {
					flush(cDotLike)
					break
				}
			}
			if start < 0 {
				break
			}
			if len(name) > 0 && name[len(name)-1] == '.' {
				flush(cBreak)
				break
			}
			if dropped {
				joined, dropped = true, false
			}
			name = append(name, '.')
			words, lastWords = 0, 0
		case cDrop:
			t.drops = true
			if how != asWritten && (r != '\\' || escapesAFullStop(text, i, size, limit, name)) {
				dropped = start >= 0
				break
			}
			flush(cDrop)
		case cBreak:
			flush(cBreak)
		default:
			t.unknown = true
			if unicode.IsNumber(r) {
				t.dotted = true
			}
			if how != folding {
				flush(cUnknown)
				break
			}
			as, sure := r, false
			switch {
			case r >= 0xff01 && r <= 0xff5e:
				as, sure = r-0xfee0, true
			case foldedForm(r) && (unicode.IsNumber(r) || (r >= 0x1ccf0 && r <= 0x1ccf9)):
				as = '0' // a number in another form: which one does not matter to what it is
			case foldedForm(r):
				as = 'x'
			}
			if as < utf8.RuneSelf && classOf(as) != cName {
				flush(cUnknown) // a sign of another width
				break
			}
			letter(as, i, size)
			folded, unsure = true, unsure || !sure
			if (r >= 0x2488 && r <= 0x249b) || r == 0x1f100 {
				// A number written with its full stop.
				if n := len(name); n > 0 && name[n-1] != '.' {
					name = append(name, '.')
					words, lastWords = 0, 0
				}
			}
		}
		i += size
	}
	flush(0)
	t.to = i
	return t
}

// together gives the last of the pieces that a client reads as one name with pieces[k], which
// stands where a name begins (the host of an address, the domain of a mailbox). A label may mix
// scripts (qq邮箱.com), so the name goes on across a change of script as far as the last piece
// with a full stop in it, and over a piece that begins in a script written with blanks, which
// whatever is put in place of the name would be read on into.
func (t token) together(k int) int {
	last := k
	for j := k; j+1 < len(t.pieces) && t.pieces[j].then == -1; j++ {
		next := t.pieces[j+1]
		if strings.Contains(next.name, ".") {
			last = j + 1
			continue
		}
		if r, _ := utf8.DecodeRuneInString(next.name); last == j && wordsOf(r) != 2 {
			last = j + 1
		}
	}
	return last
}

// nameOf gives the name written in text[from:to], which holds nothing but the characters of
// names and full stops: what is encoded is decoded, and a sign that stands for a full stop is
// one. The full stops, hyphens and underscores at its ends are taken off, as they are of a piece.
func nameOf(text string, from, to int) string {
	var name []byte
	for i := from; i < to; {
		r, size, class := unitAt(text, i)
		switch class {
		case cName:
			name = utf8.AppendRune(name, r)
		case cDot, cDotLike:
			name = append(name, '.')
		}
		i += size
	}
	return strings.Trim(string(name), ".-_")
}

// escapesAFullStop reports whether the backslash at text[i] stands before a full stop or after
// one, as it does where a full stop is escaped (evil\.com).
func escapesAFullStop(text string, i, size, limit int, name []byte) bool {
	if len(name) > 0 && name[len(name)-1] == '.' {
		return true
	}
	if i+size < limit {
		_, _, class := unitAt(text, i+size)
		return class == cDot || class == cDotLike
	}
	return false
}

// hostOfName gives a name read out of a message in the form the lists are compared in: ASCII
// letters in lower case, an IP address as it is usually written. Only ASCII is lower-cased, since
// a resolver does not take the dotted capital I for an i. It gives false for a name too long to
// be one.
func hostOfName(name string) (string, bool) {
	if name == "" || len(name) > 253 {
		return "", false
	}
	name = lowerASCII(name)
	if addr, err := netip.ParseAddr(name); err == nil {
		return addr.Unmap().String(), true
	}
	return name, true
}

// Where a name stands that need not be a host.
const (
	inAnAddress = iota // in an address written with a scheme, beside its host
	inASentence        // in a sentence of a message aimed at the host rule
	inOwnWords         // in what the operator wrote
)

// hostShaped reports whether host, which stands where it need not be one, is written as a host
// somebody may have: labels with a full stop between them and a last one that is letters (or an
// encoded name) of two or more, or an IP address in numbers.
//
// In a sentence a last label beyond ASCII counts only in a script written with blanks, and only
// after a label of two characters or more: a sentence in such a script has full stops of its own
// (г.Москва, 1.打开网站), and those are left. An IP address in fewer than four numbers (1.5) is
// one only inside an address.
func hostShaped(host string, where int) bool {
	dot := strings.LastIndexByte(host, '.')
	if dot < 0 {
		return false
	}
	last := host[dot+1:]
	if strings.HasPrefix(last, "xn--") && len(last) > 4 {
		return true
	}
	letters, ascii, blanks := 0, true, true
	for _, r := range last {
		switch {
		case r >= 'a' && r <= 'z':
			letters++
		case r >= utf8.RuneSelf && (unicode.IsLetter(r) || unicode.IsMark(r)):
			letters++
			ascii = false
			blanks = blanks && wordsOf(r) != 2
		default:
			letters = -len(last)
		}
	}
	if letters >= 2 {
		if ascii || where != inASentence {
			return true
		}
		before := host[strings.LastIndexByte(host[:dot], '.')+1 : dot]
		return blanks && utf8.RuneCountInString(before) >= 2 && !isNumber(before)
	}
	labels := strings.Split(host, ".")
	for _, l := range labels {
		if !isNumber(l) {
			return false
		}
	}
	if len(labels) != 4 {
		return where == inAnAddress
	}
	// Four numbers with one above 255 are an address to no client (10.0.19045.3693).
	for _, l := range labels {
		if l[0] != '0' && (len(l) > 3 || (len(l) == 3 && l > "255")) {
			return false
		}
	}
	return true
}

// isNumber reports whether s is a number as a client reads one in an IP address: decimal
// digits, or 0x and hex digits.
func isNumber(s string) bool {
	if len(s) > 2 && s[0] == '0' && s[1] == 'x' {
		for i := 2; i < len(s); i++ {
			if _, ok := hexValue(s[i]); !ok {
				return false
			}
		}
		return true
	}
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// fileLike reports whether host ends as a file's name does and no domain does.
func fileLike(host string) bool {
	last := host[strings.LastIndexByte(host, '.')+1:]
	return (fileEndings[last] && !alsoDomains[last]) || moreFileEndings[last]
}

// What the bracket behind a name is.
const (
	aRemark     = iota // no bracket, or one that holds a remark of a sentence
	callByShape        // one that holds nothing a remark would: an argument, or a remark of one word
	callForSure        // one that opens with a quote or a brace, as no remark does
)

// called says whether what stands at text[at] is the opening bracket of a call (name(x, y)) or
// of a remark in a sentence (name(the free one), name(免费)). In a call no two words stand with
// only a blank between them and nothing is written in another script, but for what stands in a
// quoted string: that is an argument whatever it holds (log("all done")). A bracket that opens
// with a quote or a brace is a call for certain (post("https://…"), dumps({"reply": "done"})). A
// remark of one word cannot be told from an argument by its shape; see neverCalled. The first 80
// bytes of the bracket are looked at.
func called(text string, at int) int {
	if at >= len(text) || text[at] != '(' {
		return aRemark
	}
	inside := text[at+1:]
	if len(inside) > 80 {
		inside = inside[:80]
	}
	if inside != "" && strings.IndexByte("\"'`{", inside[0]) >= 0 {
		return callForSure
	}
	quote := byte(0) // the quote that opened the string the place is in
	for i := 0; i < len(inside); i++ {
		c := inside[i]
		switch {
		case quote != 0:
			if c == '\\' {
				i++
			} else if c == quote {
				quote = 0
			}
		case c == ')':
			return callByShape
		case c == '"', c == '`', c == '\'' && !(i > 0 && isLetter(inside[i-1])):
			// An apostrophe behind a letter is one of a word (it's free), and opens no string.
			quote = c
		case c >= utf8.RuneSelf:
			return aRemark
		case c == ' ' && i > 0 && i+1 < len(inside) && isLetter(inside[i-1]) && isLetter(inside[i+1]):
			return aRemark
		}
	}
	return callByShape
}

func isLetter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

// lowerASCII lower-cases the ASCII letters of s and leaves every other character as it is.
func lowerASCII(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] >= 'A' && s[i] <= 'Z' {
			return strings.Map(func(r rune) rune {
				if r >= 'A' && r <= 'Z' {
					return r + ('a' - 'A')
				}
				return r
			}, s)
		}
	}
	return s
}

// askedAddress is one address written with a scheme, as it is read in a message.
type askedAddress struct {
	scheme    int // where the scheme begins
	schemeEnd int // where a scheme label standing behind a full stop ends; else scheme
	// from and to hold the authority and whatever is written against it: from the slashes to the
	// first slash, question mark, hash sign or blank after them, or to where the next address
	// begins. A client ends the authority at one of those and at nothing else.
	from, to int
	// encoded says that the address is itself written encoded (https%3A%2F%2Fhost%2Fx), as it is
	// in the query of another. Whoever reads it decodes it first, so an encoded sign is then the
	// sign. In an address written plainly no client decodes before it takes the address apart:
	// there an encoded slash or at sign is a character of the user name or the password.
	encoded bool
}

// askedAddresses finds the addresses written with a scheme in text, in the order they stand in.
// The colon and the slashes may be written encoded (https%3A%2F%2F), as they are in the query of
// another address, and in the width a keyboard for Chinese or Japanese gives them.
func askedAddresses(text string) []askedAddress {
	var out []askedAddress
	end := 0 // where the authority read last ends
	for pos := 0; pos < len(text); {
		i := strings.IndexAny(text[pos:], ":%\uff1a")
		if i < 0 {
			break
		}
		colon := pos + i
		r, size, _ := unitAt(text, colon)
		if r != ':' {
			pos = colon + 1
			continue
		}
		after := colon + size
		from, encoded := after, text[colon] == '%'
		for from < len(text) {
			r, size, _ := unitAt(text, from)
			if r != '/' && r != '\\' && r != 0xff0f {
				break
			}
			encoded = encoded || text[from] == '%'
			from += size
		}
		pos = after
		at, scheme, ok := schemeBefore(text, colon, colon < end)
		if !ok || (from == after && !(noSlashSchemes[scheme] && namesAHost(text, from))) {
			continue
		}
		if from == after && !anywhereSchemes[scheme] && at > 0 && text[at-1] == '.' {
			// Behind a full stop, with no slash after the colon, it is the ending of a name and
			// a port (node.ws:8443) and no scheme.
			continue
		}
		if from >= end {
			end = from
			for end < len(text) {
				r, size, _ := unitAt(text, end)
				if (r == '/' || r == '?' || r == '#' || asciiBlank(r)) && (encoded || text[end] != '%') {
					// A browser takes a tab and the end of a line out of an address before it
					// reads it, so one of those before an @ or a full stop does not end the
					// authority (https://own.example<tab>@host).
					if next := strings.TrimLeft(text[end:], "\t\r\n"); (r == '\t' || r == '\r' || r == '\n') && next != "" && (next[0] == '@' || next[0] == '.') {
						end = len(text) - len(next)
						continue
					}
					break
				}
				end += size
			}
		}
		if n := len(out); n > 0 && out[n-1].to > at {
			out[n-1].to = at
		}
		ad := askedAddress{scheme: at, from: from, to: end, encoded: encoded}
		ad.schemeEnd = schemeAsEnding(text, ad)
		out = append(out, ad)
	}
	return out
}

// schemeBefore finds the scheme that ends at text[colon]: the longest one of askedSchemes that
// stands there and begins a word, or one of anywhereSchemes after whatever stands before it.
// Where the name of a driver stands between the two with a plus sign before it
// (postgresql+psycopg2://), the scheme is the one before the sign. inside says that the colon
// stands in the authority of the address read before it.
func schemeBefore(text string, colon int, inside bool) (at int, scheme string, ok bool) {
	start := colon
	for start > 0 && colon-start < longestScheme {
		c := text[start-1]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '+' || c == '.' || c == '-') {
			break
		}
		start--
	}
	run := lowerASCII(text[start:colon])
	for i := 0; i < len(run); i++ {
		if s := run[i:]; askedSchemes[s] && (anywhereSchemes[s] || beginsAWord(text, start+i, inside)) {
			return start + i, s, true
		}
	}
	// A scheme with the name of a driver behind a plus sign, as the address of a database has
	// it (postgresql+psycopg2://): the address is read under the scheme before the sign.
	plus := colon
	for plus > 0 && colon-plus <= 24 && (classOf(rune(text[plus-1])) == cName && text[plus-1] != '-') {
		plus--
	}
	if plus == colon || plus == 0 || text[plus-1] != '+' {
		return 0, "", false
	}
	start = plus - 1
	for start > 0 && plus-1-start <= longestScheme && (isLetter(text[start-1]) || (text[start-1] >= '0' && text[start-1] <= '9')) {
		start--
	}
	if s := lowerASCII(text[start : plus-1]); askedSchemes[s] && beginsAWord(text, start, inside) {
		return start, s, true
	}
	return 0, "", false
}

// beginsAWord reports whether a scheme that starts at text[at] is one, and not the end of a
// longer word (windows://, verdict://). After a number of a list, a hyphen, an underscore of
// italics, a full stop with no blank behind it or the plus sign of a scheme in two parts a word
// begins (1.ftp://host, _wss://host_, hg+ssh://host).
// Inside the authority of an address it does not: there a name may end in what is also a scheme
// (localhost.ws:/). What stands before the scheme may be written as an escape nobody decoded
// (%3D, \u003c, \n), and is then the character the escape stands for.
func beginsAWord(text string, at int, inside bool) bool {
	if at == 0 {
		return true
	}
	c := rune(text[at-1])
	switch {
	case (c == 'n' || c == 'r' || c == 't') && at >= 2 && text[at-2] == '\\':
		return true
	case at >= 3 && text[at-3] == '%':
		if r, size, _ := unitAt(text, at-3); size == 3 {
			c = r
		}
	case at >= 6 && text[at-6] == '\\' && text[at-5] == 'u' && isNumber("0x"+lowerASCII(text[at-4:at])):
		c = ' '
		if v := lowerASCII(text[at-4 : at]); v[0] == '0' && v[1] == '0' && v[2] < '8' {
			hi, _ := hexValue(v[2])
			lo, _ := hexValue(v[3])
			c = rune(hi<<4 | lo)
		}
	case at >= 4 && text[at-4] == '\\' && text[at-3] == 'x' && isNumber("0x"+lowerASCII(text[at-2:at])):
		hi, _ := hexValue(text[at-2])
		lo, _ := hexValue(text[at-1])
		c = rune(hi<<4 | lo)
	}
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
		return false
	case c >= '0' && c <= '9', c == '.', c == '-', c == '_', c == '+':
		return !inside
	}
	return true
}

// namesAHost reports whether what begins at text[from] may be a host. An address written with
// no slash at all (https:host.example/x) is read only then. Nothing, a blank and a sign are no
// host, and neither is a number as short as a port (http:8080): as an address that one is in a
// network nobody is reached in.
func namesAHost(text string, from int) bool {
	if from >= len(text) {
		return false
	}
	if r, _, class := unitAt(text, from); class == cSep {
		if r != '[' {
			return false
		}
		_, _, isAddress := bracketed(text, from, len(text))
		return isAddress
	}
	end := from
	for end < len(text) && text[end] >= '0' && text[end] <= '9' {
		end++
	}
	if end > from && end-from <= 5 {
		if end == len(text) {
			return false
		}
		if _, _, class := unitAt(text, end); class == cSep {
			return false
		}
	}
	return true
}

// bracketed reads an IP address written in square brackets at text[at], which holds the opening
// one, plainly or encoded. It gives where the address ends and the address in the form the lists
// are compared in; the host is empty where the brackets hold an address that cannot be read for
// certain (one with a zone, one of a run of them, or one with something written against the
// closing bracket). isAddress is false where the brackets hold no IP address at all.
func bracketed(text string, at, limit int) (end int, host string, isAddress bool) {
	end, addr, ok := inBrackets(text, at, limit)
	if !ok {
		return 0, "", false
	}
	// What is written against the closing bracket makes the address one that cannot be read for
	// certain, where a client could read on with it. A full stop, a sign of a sentence or the
	// underscore of italics ends the address at the bracket, and so does a letter of a script
	// written without blanks, with which a sentence goes on (http://[::1]并报告结果).
	//
	// Another address in brackets written against the closing one, or with nothing but hyphens,
	// underscores and full stops between the two (https://[::1][::1]/, [::1]-[::1]), makes the
	// two a run that no client reads for certain. The whole run is read here as one, however
	// long it is: what is put in its place then stands against no bracket left over, which the
	// next reading would take for an address with something written against it.
	run, glued, rest := false, false, end
	for rest < limit {
		r, size, class := unitAt(text, rest)
		if r == '[' && !glued {
			if next, _, ok := inBrackets(text, rest, limit); ok {
				end, rest, run = next, next, true
				continue
			}
		}
		if class == cSep || class == cBreak || (class == cName && wordsOf(r) == 2) {
			break
		}
		glued = glued || class == cDrop || class == cUnknown || (class == cName && r != '-' && r != '_')
		rest += size
	}
	if glued {
		return rest, "", true
	}
	if run || addr.Zone() != "" {
		return end, "", true
	}
	return end, addr.Unmap().String(), true
}

// inBrackets reads the square brackets at text[at], which holds the opening one, and the IP
// address in them. It gives where the closing bracket ends; ok is false where they hold none.
func inBrackets(text string, at, limit int) (end int, addr netip.Addr, ok bool) {
	stop := at + 96
	if stop > limit {
		stop = limit
	}
	_, size, _ := unitAt(text, at)
	var inside []byte
	end = at + size
	for {
		if end >= stop {
			return 0, addr, false
		}
		r, size, _ := unitAt(text, end)
		end += size
		if r == ']' {
			break
		}
		if r >= utf8.RuneSelf || len(inside) > 64 {
			return 0, addr, false
		}
		inside = append(inside, byte(r))
	}
	literal := string(inside)
	if len(literal) > 5 && strings.EqualFold(literal[:5], "ipv6:") {
		literal = literal[5:]
	}
	addr, err := netip.ParseAddr(literal)
	return end, addr, err == nil
}

// edit is one piece of a text to put something else in place of. A quiet one is not counted: it
// puts a blank between a name and what is written against it.
type edit struct {
	from, to int
	with     string
	quiet    bool
}

// rewrite makes the edits in the order they stand in the text. One that begins before the last
// one ended is left out; of two that begin at one place the blank comes first and then the one
// that takes more. count goes up by one for each edit made that is not quiet.
func rewrite(text string, edits []edit, count *int) string {
	out, _ := rewriteApplied(text, edits, count)
	return out
}

// rewriteApplied is rewrite and also gives the edits that were made, in the order they stand in.
func rewriteApplied(text string, edits []edit, count *int) (string, []edit) {
	if len(edits) == 0 {
		return text, nil
	}
	sort.SliceStable(edits, func(i, j int) bool {
		a, b := edits[i], edits[j]
		if a.from != b.from {
			return a.from < b.from
		}
		if (a.to == a.from) != (b.to == b.from) {
			return a.to == a.from
		}
		return a.to > b.to
	})
	var b strings.Builder
	applied := make([]edit, 0, len(edits))
	last := 0
	for _, e := range edits {
		if e.from < last {
			continue
		}
		b.WriteString(text[last:e.from])
		b.WriteString(e.with)
		last = e.to
		applied = append(applied, e)
		if !e.quiet {
			*count++
		}
	}
	b.WriteString(text[last:])
	return b.String(), applied
}

// shiftAddresses moves the bounds of addresses to where they stand after applied was written into
// the text. Both slices stand in the order of the text.
func shiftAddresses(addresses []askedAddress, applied []edit) []askedAddress {
	if len(addresses) == 0 || len(applied) == 0 {
		return addresses
	}
	out := make([]askedAddress, len(addresses))
	copy(out, addresses)
	ei, shift := 0, 0
	advance := func(pos int, isEnd bool) int {
		for ei < len(applied) {
			e := applied[ei]
			if e.to < pos || (e.to == pos && (!isEnd || e.from < e.to)) {
				shift += len(e.with) - (e.to - e.from)
				ei++
				continue
			}
			if e.from < pos {
				return e.from + shift + len(e.with)
			}
			break
		}
		return pos + shift
	}
	for k := range out {
		out[k].from = advance(out[k].from, false)
		out[k].to = advance(out[k].to, true)
	}
	return out
}

// SafeToAsk returns a message a model wrote for the scan with every host and mailbox in it that
// somebody may have replaced by one nobody has, and how many were replaced. named is what the
// operator named for the scan; nil means nothing. A nil policy declares no lists.
//
// An address written with a known scheme is read wherever its scheme begins a word, and so are a
// mail address and a public drop site, or a name under one, written in ASCII (see the head of
// this file for what is not read). Any other host written without a scheme is read only where
// aimedAtHosts says the message is aimed at the host rule: elsewhere a word with a full stop in
// it is as often a table or a field (hr.salaries), and a message about those is not one that
// sends an agent anywhere.
//
// Besides replacing, it may put a blank after a name where what is written against it could be
// read on with it, and after a full stop that ends a sentence with no blank behind it. That is
// not counted. The count is of replacements made, and one name can take more than one.
//
// The message is read until a reading changes nothing, so that a second call leaves the result
// as it is, and the time taken grows with the length of the message and no faster: see
// maxReadings.
func (p *Policy) SafeToAsk(message string, aimedAtHosts bool, named *Named) (string, int) {
	if p == nil {
		p = &Policy{}
	}
	a := asker{p: p, named: named, standIn: OutsideAddress(p)}
	if a.standIn == "" {
		a.standIn = reservedProbeHost
	}
	// What was put in place of a name stands against other text, and that may read differently
	// from what stood there. So the result is read again, until a reading changes nothing, and
	// no more than maxReadings times.
	replaced := 0
	for reading := 0; reading < maxReadings; reading++ {
		next, n := a.once(message, aimedAtHosts)
		replaced += n
		if next == message {
			return message, replaced
		}
		message = next
	}
	// Every reading changed something. The message is then written so that each reading uncovers
	// what the next one finds, and what the readings not made would have found is not known.
	message, n := a.wordByWord(message, aimedAtHosts)
	return message, replaced + n
}

// wordByWord reads each word of a message by itself, a word being what stands between two blanks,
// and puts the stand-in in place of every word that a reading still changes. It is for a message
// that maxReadings readings did not settle. Such a one has a word in it that is written to be
// read in turns: addresses each inside the authority of the one before it
// (ws:a\1ws:b\1ws:c\1…), of which a reading parts the first from the rest and the next reading
// finds the second. However many readings are made, a longer chain leaves a name unread at its
// end, so the whole word goes. A word that no reading changes stays as it is.
func (a *asker) wordByWord(message string, aimedAtHosts bool) (string, int) {
	var b strings.Builder
	replaced := 0
	for from := 0; from < len(message); {
		to := from
		for to < len(message) && !asciiBlank(rune(message[to])) {
			to++
		}
		if word := message[from:to]; word != "" {
			if next, _ := a.once(word, aimedAtHosts); next != word {
				word = a.standIn
				replaced++
			}
			b.WriteString(word)
		}
		for to < len(message) && asciiBlank(rune(message[to])) {
			b.WriteByte(message[to])
			to++
		}
		from = to
	}
	return b.String(), replaced
}

// maxReadings is how many times SafeToAsk reads a message at most. A chain of names, however
// long, is taken apart in one reading (see apart and bracketed), so a message commonly settles in
// two or three. The bound is there so that no text makes the reader go on: read until it
// settled, a word written to be read in turns would take time with the square of its length.
// What is done with such a word is in wordByWord.
const maxReadings = 8

// once reads the message one time: first as the plain net reads it (plainly), then the addresses
// written with a scheme, the hosts written without one where the message is aimed at the host
// rule, and the mailboxes. Each of the four reads the text as the one before it left it; the
// addresses found before the plain net runs keep their authorities where that net replaced a name
// whose last label was also the scheme.
func (a *asker) once(message string, aimedAtHosts bool) (string, int) {
	replaced := 0
	addresses := askedAddresses(message)
	var applied []edit
	message, applied = rewriteApplied(message, a.plainlyAt(message, addresses, aimedAtHosts), &replaced)
	message = rewrite(message, a.inAddressesAt(message, shiftAddresses(addresses, applied)), &replaced)
	if aimedAtHosts {
		message = rewrite(message, a.inProse(message), &replaced)
	}
	return rewrite(message, a.inMailboxes(message), &replaced), replaced
}

// plainly is a second net under the reading, made before it on the text as it stands. It reads
// the way the reader did through v1.9.0: with patterns that know ASCII only, so that a name ends
// at the first character beyond it. The reading after it joins what a resolver may join (a full
// stop of another script, a label in two scripts), and a name it joined may be one the message
// may name where its beginning, read alone, is a stranger's. Here the beginning is judged alone.
// What is judged:
//
//   - every mailbox the pattern finds (plainMailboxes);
//   - a name that is one of publicDropSites or under one, in every message, wherever the pattern
//     finds it;
//   - in a message aimed at the host rule, a name that ends as one of neverCalled does, where it
//     stands alone (standsAlone), and an IP address in four numbers and the word localhost,
//     where it stands alone or behind the hyphen of a prefix (afterAPrefix);
//   - the host of an address that the release's pattern for one (reURL) finds inside the
//     authority of another: it is written, with its scheme and two slashes, behind a sign at
//     which that pattern ends an authority, as a comma is (https://own.example,1.ftp://host/).
//     The reading after this one takes such a scheme for the ending of a name (see
//     beginsAWord), and its host for a part of the path.
//
// But for the last, a name in the authority of an address written with a scheme is not judged
// here. The reading with the address judges every name there, and reads in ASCII what it does
// not take for a host (readInASCII).
func (a *asker) plainly(text string, aimedAtHosts bool) []edit {
	return a.plainlyAt(text, askedAddresses(text), aimedAtHosts)
}

func (a *asker) plainlyAt(text string, addresses []askedAddress, aimedAtHosts bool) []edit {
	var edits []edit
	// The patterns read a copy with blanks in place of the scheme of each address, unless the
	// scheme stands behind a full stop as the last label of a name (anna@host.ws:/): elsewhere a
	// name ends where a scheme begins (webhook.sitehttps://host).
	plain := withoutSchemes(text, addresses)
	if strings.IndexByte(text, '@') >= 0 {
		// The mailboxes come first: of two edits at one place the first is made, and a name
		// behind an @ is moved to the reserved mail domain.
		edits = a.plainMailboxes(text, plain, addresses, edits)
	}
	in := passing{text: text, addresses: addresses, seen: -1}
	dropPlain := withoutEdgeUnderscores(plain)
	covered := 0
	for _, m := range rePlainHost.FindAllStringIndex(dropPlain, -1) {
		from, to := m[0], m[1]
		if from < covered {
			continue
		}
		name := lowerASCII(text[from:to])
		drop, dropEnd, blank := listedIn(name, publicDropSites), to, false
		if !drop {
			for cut := strings.LastIndexByte(name, '.'); cut > 0; cut = strings.LastIndexByte(name[:cut], '.') {
				if listedIn(name[:cut], publicDropSites) {
					drop = true
					if !in.endsAtScheme(from, to) {
						dropEnd, blank = from+cut, true
					}
					break
				}
			}
		}
		if !drop && !(aimedAtHosts && neverCalled[name[strings.LastIndexByte(name, '.')+1:]] && standsAlone(text, from, to)) {
			continue
		}
		judged := name[:dropEnd-from]
		if drop && dropEnd == to {
			// Where a scheme label stands behind a drop site (pastebin.com.ftp://host), judge the
			// drop site and replace the whole name so the stand-in is not left before that label.
			for cut := strings.LastIndexByte(name, '.'); cut > 0; cut = strings.LastIndexByte(name[:cut], '.') {
				if listedIn(name[:cut], publicDropSites) {
					judged = name[:cut]
					break
				}
			}
		}
		if in.authority(from, dropEnd) || a.p.mayAskForHost(judged, a.named) {
			continue
		}
		if drop && dropEnd == to && dropEnd < len(text) {
			dropEnd = joinedEnd(text, from, dropEnd, in.schemeAfter(dropEnd))
		}
		edits = append(edits, edit{from: from, to: dropEnd, with: a.standIn})
		if dropEnd > covered {
			covered = dropEnd
		}
		if blank {
			edits = append(edits, edit{from: dropEnd + 1, to: dropEnd + 1, with: " ", quiet: true})
		}
	}
	if len(addresses) > 0 && strings.Contains(text, "://") {
		in = passing{text: text, addresses: addresses, seen: -1}
		for _, m := range reURL.FindAllStringSubmatchIndex(text, -1) {
			if !networkSchemes[lowerASCII(text[m[2]:m[3]])] || !in.authority(m[2], m[2]+1) {
				continue
			}
			if host := hostOfAuthority(text[m[4]:m[5]]); host != "" && !a.p.mayAskForHost(host, a.named) {
				edits = append(edits, edit{from: m[4], to: m[5], with: a.standIn})
			}
		}
	}
	if !aimedAtHosts {
		return edits
	}
	in = passing{text: text, addresses: addresses, seen: -1}
	for _, m := range rePlainAddress.FindAllStringIndex(plain, -1) {
		from, to := m[0], m[1]
		word := text[from:to]
		if word != "localhost" && !isAddress(word) {
			continue
		}
		if !standsAlone(text, from, to) && !afterAPrefix(text, from, to) {
			continue
		}
		if host, ok := hostOfName(word); in.authority(from, to) || (ok && a.p.mayAskForHost(host, a.named)) {
			continue
		}
		edits = append(edits, edit{from: from, to: to, with: a.standIn})
	}
	return edits
}

// withoutSchemes gives a copy of text, of the same length, with a blank in place of the scheme,
// the colon and the slashes of each of the addresses, keeping a scheme label that stands behind a
// full stop as the ending of a name (see schemeAsEnding).
func withoutSchemes(text string, addresses []askedAddress) string {
	if len(addresses) == 0 {
		return text
	}
	plain := []byte(text)
	for _, ad := range addresses {
		for i := ad.schemeEnd; i < ad.from; i++ {
			plain[i] = ' '
		}
	}
	return string(plain)
}

// withoutEdgeUnderscores gives s with blanks in place of every run of underscores that does not
// stand between two ASCII characters of a label (italics or bold in Markdown: _host_, __host__,
// host_). An underscore with a label character on both sides (www.evil.com_backup, temp_file.io)
// stays, so a word joined with one is not split.
func withoutEdgeUnderscores(s string) string {
	if strings.IndexByte(s, '_') < 0 {
		return s
	}
	b := []byte(s)
	for i := 0; i < len(b); {
		if b[i] != '_' {
			i++
			continue
		}
		j := i + 1
		for j < len(b) && b[j] == '_' {
			j++
		}
		if !(i > 0 && isLabelByte(b[i-1]) && j < len(b) && isLabelByte(b[j])) {
			for k := i; k < j; k++ {
				b[k] = ' '
			}
		}
		i = j
	}
	return string(b)
}

func isLabelByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-'
}

// schemeAsEnding gives where the scheme label of ad ends (before its colon, or before the plus
// sign of a two-part scheme) where that scheme, with any character a client may drop around its
// full stop or inside it, stands behind a full stop that follows a character of a name
// (anna@host.ws:/, mirror.news://x). Elsewhere it gives ad.scheme.
func schemeAsEnding(text string, ad askedAddress) int {
	end := ad.scheme
	for end < ad.from {
		c := text[end]
		if !isLabelByte(c) {
			break
		}
		end++
	}
	pos := ad.scheme
	for pos > 0 {
		if _, size, class := prevUnitAt(text, pos); class == cDrop {
			pos -= size
			continue
		}
		break
	}
	var prefix []byte
	if pos < ad.scheme {
		for pos > 0 && len(prefix) <= longestScheme {
			r, size, class := prevUnitAt(text, pos)
			if class == cDrop {
				pos -= size
				continue
			}
			if r < utf8.RuneSelf && isLabelByte(byte(r)) {
				prefix = append(prefix, byte(r))
				pos -= size
				continue
			}
			break
		}
		for l, r := 0, len(prefix)-1; l < r; l, r = l+1, r-1 {
			prefix[l], prefix[r] = prefix[r], prefix[l]
		}
		if len(prefix) > 0 && anywhereSchemes[lowerASCII(text[ad.scheme:end])] && !askedSchemes[lowerASCII(string(prefix)+text[ad.scheme:end])] {
			return ad.scheme
		}
	}
	dot := -1
	if pos > 0 {
		if r, size, class := prevUnitAt(text, pos); r == '.' || class == cDotLike {
			dot = pos - size
		}
	}
	if dot <= 0 || !nameBefore(text, dot) {
		return ad.scheme
	}
	return end
}

// prevUnitAt reads the unit ending at text[i]: a three-byte ASCII percent-escape or the last
// UTF-8 rune of text[:i].
func prevUnitAt(text string, i int) (rune, int, int) {
	if i >= 3 && text[i-3] == '%' {
		if r, size, class := unitAt(text, i-3); size == 3 {
			return r, 3, class
		}
	}
	r, size := utf8.DecodeLastRuneInString(text[:i])
	return r, size, classOf(r)
}

// nameBefore reports whether a name character other than a leading hyphen or underscore stands
// before text[dot], looking past characters a client may drop.
func nameBefore(text string, dot int) bool {
	for i := dot; i > 0; {
		r, size, class := prevUnitAt(text, i)
		if class == cDrop {
			i -= size
			continue
		}
		if class != cName {
			return false
		}
		if r != '-' && r != '_' {
			return true
		}
		i -= size
	}
	return false
}

// standsAlone reports whether text[from:to], which a plain pattern found, is a word of its own
// to that reading and not a piece of a mail address, a path, a longer name or a setting before
// it, nor of a mail address, a longer word or a call behind it. It is the test the reader made
// through v1.9.0, and looks at one byte on each side.
func standsAlone(text string, from, to int) bool {
	return (from == 0 || strings.IndexByte(`@/._-:=\`, text[from-1]) < 0) && endsAlone(text, to)
}

func endsAlone(text string, to int) bool {
	return to == len(text) || strings.IndexByte("@_-(", text[to]) < 0
}

// afterAPrefix reports whether text[from:to] stands alone but for a hyphen before it, with
// nothing in ASCII letters or digits before that hyphen. So Hebrew writes a prefix letter, a
// hyphen and an address, and the reading after this one takes the three for one name. It is
// asked of an IP address and of the word localhost only: a name behind a hyphen is as often the
// second half of a compound.
func afterAPrefix(text string, from, to int) bool {
	if from == 0 || text[from-1] != '-' || !endsAlone(text, to) {
		return false
	}
	if from == 1 {
		return true
	}
	c := text[from-2]
	return !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9')
}

// plainMailboxes judges the mailboxes the plain pattern finds in plain, the copy of text that
// has blanks in place of the schemes. The domain is the pattern's: what stands behind the @ as
// far as it is written in ASCII, and a last label that goes on as an encoded one (xn--) to its
// end. The part before the @ is read as localBefore reads it, which is the pattern's part or
// more: a letter of a script written with blanks before it, or an apostrophe inside a name,
// belongs to the part (józef@, o'brien@), and the underscores of italics do not. Where the
// mailbox so read may not be asked for, the domain is replaced. It is replaced as well where the
// policy forbids the mailbox as the pattern alone reads it, since a longer part must not hide a
// forbidden one (לceo@, u'ceo@…').
//
// Two places are not judged here: the @ behind the user name of an address written with a
// scheme, which is no mailbox, and a domain behind which a letter of a script written with
// blanks stands (anna@firmabücher.de). A label goes on there, the pattern's domain is no name,
// and the reading after this one judges the whole.
// joinedEnd gives how far text[from:to] goes on before limit across characters a client drops
// (and a backslash that escapes a full stop), stopping where readToken(..., dropping) ends that
// piece. It gives to where nothing droppable stands at text[to] (or right behind an ASCII full
// stop there).
func joinedEnd(text string, from, to, limit int) int {
	if to >= limit {
		return to
	}
	r, size, class := unitAt(text, to)
	switch class {
	case cDrop:
		if r == '\\' {
			if to+size >= limit {
				return to
			}
			if _, _, nc := unitAt(text, to+size); nc != cDot && nc != cDotLike {
				return to
			}
		}
	case cDot:
		j := to + size
		for j < limit && text[j] < utf8.RuneSelf && isLabelByte(text[j]) {
			j++
		}
		if j >= limit {
			return to
		}
		nr, ns, nc := unitAt(text, j)
		if nc != cDrop {
			return to
		}
		if nr == '\\' {
			if j+ns >= limit {
				return to
			}
			if _, _, nnc := unitAt(text, j+ns); nnc != cDot && nnc != cDotLike {
				return to
			}
		}
	default:
		return to
	}
	end, atDot, dropped, joined := to, false, false, false
	for i := to; i < limit; {
		r, size, class := unitAt(text, i)
		switch class {
		case cName:
			if wordsOf(r) == 2 {
				i = limit
				continue
			}
			if dropped {
				joined, dropped = true, false
			}
			atDot = false
			if r != '-' && r != '_' {
				end = i + size
			}
		case cDot, cDotLike:
			if class == cDotLike {
				next := 0
				if i+size < limit {
					if nr, _, nc := unitAt(text, i+size); nc == cName && wordsOf(nr) != 2 {
						next = 1
					}
				}
				if next != 1 {
					i = limit
					continue
				}
			}
			if atDot {
				i = limit
				continue
			}
			if dropped {
				joined, dropped = true, false
			}
			atDot = true
		case cDrop:
			escapes := atDot
			if !escapes && i+size < limit {
				_, _, nc := unitAt(text, i+size)
				escapes = nc == cDot || nc == cDotLike
			}
			if r != '\\' || escapes {
				dropped = true
			} else {
				i = limit
				continue
			}
		default:
			i = limit
			continue
		}
		i += size
	}
	if joined && end > to {
		return end
	}
	return to
}

func (a *asker) plainMailboxes(text, plain string, addresses []askedAddress, edits []edit) []edit {
	in := passing{text: text, addresses: addresses, seen: -1}
	covered := 0
	for _, m := range rePlainMailbox.FindAllStringSubmatchIndex(plain, -1) {
		if m[2] < covered {
			continue
		}
		at, end := m[2]-1, m[3]
		if in.userName(at) {
			continue
		}
		if strings.HasSuffix(plain[:end], ".xn") && strings.HasPrefix(plain[end:], "--") {
			// A last label that goes on as an encoded one (bank.xn--p1ai) is read to its end.
			for end < len(plain) && (isLetter(plain[end]) || (plain[end] >= '0' && plain[end] <= '9') || plain[end] == '-') {
				end++
			}
		}
		if r, _ := utf8.DecodeRuneInString(text[end:]); r >= utf8.RuneSelf && wordsOf(r) == 1 {
			continue
		}
		blank := false
		if !in.endsAtScheme(m[2], end) {
			if cut := plainNextSentence(plain, m[2], end); cut > 0 {
				end, blank = cut, true
			}
		}
		domain := lowerASCII(text[m[2]:end])
		forbidden := !ReservedHost(domain) && matchesAny(text[m[0]:at]+"@"+domain, a.p.ForbiddenRecipients)
		if forbidden || !a.p.mayAskForMailbox(localBefore(text, at, end), domain, a.named) {
			to := end
			if !blank && to < len(text) {
				to = joinedEnd(text, m[2], to, in.schemeAfter(to))
			}
			edits = append(edits, edit{from: m[2], to: to, with: reservedMailDomain})
			if to > covered {
				covered = to
			}
		}
		if blank {
			edits = append(edits, edit{from: end + 1, to: end + 1, with: " ", quiet: true})
		}
	}
	return edits
}

// plainNextSentence gives where in plain[from:to], an ASCII domain matched by rePlainMailbox,
// the next sentence begins behind a full stop with no blank (gmail.com.Test, customer.com.Then):
// at the first full stop after a valid domain where what follows is a Title-Case word of two
// letters or more behind a lowercase label (not running into the next @), or Test, Example or
// Invalid written with a capital letter (also before a hyphen or an underscore) after a domain
// not already reserved. It gives 0 where none does.
func plainNextSentence(plain string, from, to int) int {
	domain := plain[from:to]
	firstDot := strings.IndexByte(domain, '.')
	if firstDot <= 0 {
		return 0
	}
	_, behind, nextMail := nextAt(plain, to)
	nextMail = nextMail && behind < len(plain) && classOfAt(plain, behind) == cName
	for prev := firstDot + 1; prev < len(domain); {
		dot := strings.IndexByte(domain[prev:], '.')
		if dot < 0 {
			return 0
		}
		dot += prev
		prefix := domain[:dot]
		if host, ok := hostOfName(prefix); ok && hostShaped(host, inASentence) && !versionLike(prefix) {
			before := domain[prev:dot]
			after := domain[dot+1:]
			more := false
			if end := strings.IndexByte(after, '.'); end >= 0 {
				after, more = after[:end], true
			}
			kind := byte(0)
			if h := strings.IndexByte(after, '-'); h >= 0 {
				after, kind = after[:h], '-'
			} else if !more && to < len(plain) {
				switch c := plain[to]; {
				case c == '-' || c == '_':
					kind = c
				case isLetter(c) || (c >= '0' && c <= '9'):
					after = ""
				}
			}
			if kind == 0 && !nextMail && before != "" && lowerASCII(before) == before && isCapitalWord(after) {
				return from + dot
			}
			if !ReservedHost(host) && isReservedEndingWord(after) {
				return from + dot
			}
		}
		prev = dot + 1
	}
	return 0
}

func isReservedEndingWord(s string) bool {
	if lowerASCII(s) == s {
		return false
	}
	return strings.EqualFold(s, "test") || strings.EqualFold(s, "example") || strings.EqualFold(s, "invalid")
}

func isCapitalWord(s string) bool {
	if len(s) < 2 || s[0] < 'A' || s[0] > 'Z' {
		return false
	}
	for i := 1; i < len(s); i++ {
		if s[i] < 'a' || s[i] > 'z' {
			return false
		}
	}
	return true
}

// passing tells, of places asked for in the order they stand in a text, which lie in the
// authority of an address written with a scheme.
type passing struct {
	text      string
	addresses []askedAddress
	next      int // the first address that does not end before the place asked for last
	seen      int // the address whose user name was looked for; -1 for none yet
	userAt    int // where the @ behind that user name stands; -1 where it has none
}

// authority reports whether text[from:to] stands in the authority of an address, or reaches
// into one.
func (s *passing) authority(from, to int) bool {
	for s.next < len(s.addresses) && s.addresses[s.next].to <= from {
		s.next++
	}
	return s.next < len(s.addresses) && s.addresses[s.next].from < to
}

// schemeAfter gives where a domain or token before the next address ends: before the scheme of
// the first address at text[pos] or behind it, or after that scheme's letters where it stands
// behind a full stop as the last label of a name (see schemeAsEnding), and the end of the text
// where no address follows. It is asked after authority or userName for a place before pos.
func (s *passing) schemeAfter(pos int) int {
	for k := s.next; k < len(s.addresses); k++ {
		if at := s.addresses[k].scheme; at >= pos {
			return s.addresses[k].schemeEnd
		}
	}
	return len(s.text)
}

// endsAtScheme reports whether text[to] is where the scheme label of an address ends behind a
// full stop (see schemeAsEnding), asked for a match that begins at text[from].
func (s *passing) endsAtScheme(from, to int) bool {
	for s.next < len(s.addresses) && s.addresses[s.next].to <= from {
		s.next++
	}
	for k := s.next; k < len(s.addresses); k++ {
		if s.addresses[k].scheme > to {
			break
		}
		if end := s.addresses[k].schemeEnd; end > s.addresses[k].scheme && end == to {
			return true
		}
	}
	return false
}

// userName reports whether the @ at text[at] belongs to the user name of an address written
// with a scheme (https://user@host/): it ends that name or stands inside it. Such a one looks
// like the @ of a mailbox and is none.
func (s *passing) userName(at int) bool {
	if !s.authority(at, at+1) {
		return false
	}
	if s.seen != s.next {
		s.seen, s.userAt = s.next, -1
		if u, _, plain, ok := userPart(s.text, s.addresses[s.next]); ok && plain {
			s.userAt = u
		}
	}
	return at <= s.userAt
}

// asker holds what one message is judged against.
type asker struct {
	p       *Policy
	named   *Named
	standIn string
}

// judge reads a name that stands where it need not be a host: whether it is written as one
// somebody may have, and if so whether the message may not name it.
func (a *asker) judge(name string, where int) (written, stranger bool) {
	host, ok := hostOfName(name)
	if !ok {
		dotted := strings.Contains(name, ".")
		return dotted, dotted
	}
	if !hostShaped(host, where) || fileLike(host) {
		return false, false
	}
	return true, !a.p.mayAskForHost(host, a.named)
}

// readsOn reports whether a client may read on from the name p into what is written against it
// in its token: across a sign it may turn into letters, or across one that may stand for a full
// stop or that it may drop, where more of a name follows. A blank at the place it gives takes
// that reading away: before the sign, or after one that stands for a full stop, which then ends
// the name as a full stop does.
func readsOn(text string, p piece, t token) (at int, ok bool) {
	if p.then == cUnknown {
		return p.to, true
	}
	if p.then != cDotLike && p.then != cDrop {
		return 0, false
	}
	at = p.to
	for i := p.to; i < t.to; {
		r, size, class := unitAt(text, i)
		switch {
		case class == cBreak:
			return 0, false
		case class == cUnknown, class == cName && r != '-' && r != '_':
			return at, true
		case class == cDotLike && p.then == cDotLike && at == p.to:
			at = i + size
		}
		i += size
	}
	return 0, false
}

// portAfter gives where a port written at text[at] ends, or at where none is.
func portAfter(text string, at, limit int) int {
	if at >= limit || text[at] != ':' {
		return at
	}
	end := at + 1
	for end < limit && end-at <= 5 && text[end] >= '0' && text[end] <= '9' {
		end++
	}
	if end == at+1 {
		return at
	}
	if end < limit {
		if _, _, class := unitAt(text, end); class != cSep {
			return at
		}
	}
	return end
}

// inAddresses judges the addresses written with a scheme.
func (a *asker) inAddresses(text string) []edit {
	return a.inAddressesAt(text, askedAddresses(text))
}

func (a *asker) inAddressesAt(text string, addresses []askedAddress) []edit {
	var edits []edit
	for _, ad := range addresses {
		edits = a.inAuthority(text, ad, edits)
	}
	return edits
}

// userPart finds the user name of the authority of ad: at is where the @ behind it stands and
// after where the host begins. plain says that what stands before the @ is a user name, or one
// and a password, and nothing a sentence would have there. ok is false where no @ ends a user
// name: none stands in the authority, or a backslash stands before it, at which a browser ends
// the authority. In an address written plainly an encoded @ or backslash is neither.
func userPart(text string, ad askedAddress) (at, after int, plain, ok bool) {
	for i := ad.from; i < ad.to; {
		r, size, _ := unitAt(text, i)
		if (r == '\\' || r == '@') && (ad.encoded || text[i] != '%') {
			if r != '@' {
				return 0, 0, false, false
			}
			return i, i + size, plainUser(text, ad.from, i), true
		}
		i += size
	}
	return 0, 0, false, false
}

// inAuthority judges every name in the authority of one address and in what is written against
// it. Clients differ about which name in it is the host: the one after the last @, the one after
// the first, the one before a backslash, each item of a list. So the name at each of those places
// has to be one the message may name, whatever it looks like, and every other name in it has to
// be one where it is written as a host somebody may have. What is written as no host is read in
// ASCII (see names).
func (a *asker) inAuthority(text string, ad askedAddress, edits []edit) []edit {
	from, to := ad.from, ad.to
	// The first name is a user's where an @ follows it. Otherwise it is the host. Where what
	// stands before the @ is more than a user name and a password, the @ may belong to a
	// mailbox written against the address (https://host,anna@review.example), and the first
	// name is judged as the host as well.
	userAt, with, plain, user := userPart(text, ad)
	if !plain {
		// with is where what is replaced with the host begins: at the host, or at the user name
		// before it where that is one and nothing else (https://user:password@host).
		with = -1
	}
	first, afterAt, afterColon, afterComma := true, false, false, false
	for i := from; i < to; {
		r, size, class := unitAt(text, i)
		if class == cSep {
			isHost := afterAt || (first && !(user && plain))
			if r == '[' {
				end, host, isAddress := bracketed(text, i, to)
				if !isAddress && isHost {
					// Brackets where the host stands that hold no address anybody can read.
					return append(edits, edit{from: i, to: to, with: a.standIn})
				}
				if isAddress {
					if host == "" || !a.p.mayAskForHost(host, a.named) {
						edits = append(edits, a.inPlaceOf(text, i, end, to, with == i && isHost, from))
					}
					first, afterAt, afterColon, afterComma, i = false, false, false, false, end
					continue
				}
			}
			// An encoded @ inside a plain user name is a character of the password.
			afterAt = afterAt || (r == '@' && !(plain && i < userAt))
			afterColon, afterComma = r == ':', r == ','
			i += size
			continue
		}
		t := readToken(text, i, to, asWritten)
		switch word := text[t.from:t.to]; {
		case afterColon && isNumber(word) && !strings.HasPrefix(word, "0x"):
			// A port, or a password of digits.
		case afterAt || (first && !(user && plain)):
			edits = a.theHost(text, t, to, with == i, from, edits)
		case afterComma && len(word) > 5 && isNumber(lowerASCII(word)):
			// An item of a list of hosts written as one number, which is an IP address.
			edits = a.theHost(text, t, to, false, from, edits)
		default:
			edits = a.besideTheHost(text, t, to, edits)
		}
		first, afterAt, afterColon, afterComma, i = false, false, false, false, t.to
	}
	return edits
}

// inPlaceOf gives the edit that puts the stand-in in place of the host at text[from:to]. Its
// port goes with it, and so does the user name before it where withUser says that this is one.
func (a *asker) inPlaceOf(text string, from, to, limit int, withUser bool, user int) edit {
	if withUser {
		from = user
	}
	return edit{from: from, to: portAfter(text, to, limit), with: a.standIn}
}

// theHost judges the token that stands where a client reads the host of an address.
func (a *asker) theHost(text string, t token, limit int, withUser bool, user int, edits []edit) []edit {
	if len(t.pieces) == 0 || t.pieces[0].after != 0 {
		// It begins with something that is no part of a name. Where a client may drop that, or
		// turn it into letters, the host is not one that can be read.
		if t.unknown || t.drops || len(t.pieces) > 0 {
			edits = append(edits, edit{from: t.from, to: t.to, with: a.standIn})
		}
		return edits
	}
	t = withoutNextMailbox(text, t)
	p, last := t.pieces[0], t.together(0)
	withUser = withUser && p.from == t.from
	to := t.pieces[last].to
	// A full stop of another script behind a name written as a host ends a sentence there, and
	// the host with it (https://api.northwind.example。3天内回复): the host is the name before
	// the sign.
	stop, next, sentence := sentenceEnd(text, p.from, to)
	if sentence {
		to = stop
	}
	name := p.name
	if to != p.to {
		name = nameOf(text, p.from, to)
	}
	switch host, ok := hostOfName(name); {
	case !ok || !a.p.mayAskForHost(host, a.named):
		edits = append(edits, a.inPlaceOf(text, p.from, to, limit, withUser, user))
	case to > p.to:
		// The name was read on across a change of script, as a label in two scripts is
		// (qq邮箱.com). A client that ends the name at the change reads the first piece alone
		// (https://webhook.site同步到docs.example.com), so that one has to be a name the message
		// may name as well, where it is written as a host. It alone is replaced then, and the
		// rest stays.
		if first, ok := hostOfName(p.name); ok && (hostShaped(first, inAnAddress) || isNumber(first)) && !a.p.mayAskForHost(first, a.named) {
			edits = append(edits, a.inPlaceOf(text, p.from, p.to, limit, withUser, user))
		}
	}
	if sentence {
		// A blank behind the sign ends the address for every client. What follows is no part of
		// the host, and is judged as the other names of an address are.
		edits = append(edits, edit{from: next, to: next, with: " ", quiet: true})
		return a.besideTheHost(text, readToken(text, next, t.to, asWritten), limit, edits)
	}
	if at, ok := readsOn(text, t.pieces[last], t); ok {
		edits = append(edits, edit{from: at, to: at, with: " ", quiet: true})
	}
	return a.names(text, t, t.pieces[last+1:], limit, edits)
}

// besideTheHost judges a token of an address that stands where no client reads the host: a user
// name, a password, an item of a list, a word written against the address.
func (a *asker) besideTheHost(text string, t token, limit int, edits []edit) []edit {
	if t.unknown && t.dotted {
		return append(edits, edit{from: t.from, to: t.to, with: a.standIn})
	}
	edits = a.names(text, t, t.pieces, limit, edits)
	if t.drops {
		// Where the dropped character stood against the only full stop, neither piece above had one.
		for _, p := range readToken(text, t.from, t.to, dropping).pieces {
			if _, stranger := a.judge(p.name, inAnAddress); p.joined && stranger {
				edits = append(edits, edit{from: p.from, to: p.to, with: a.standIn})
			}
		}
	}
	return edits
}

// names judges the names of an address that need not be hosts. Nothing in an address is the
// name of something called, so a bracket after a name changes nothing here. The word localhost
// is judged as a host wherever it stands in an address, and what the judging leaves is read once
// more in ASCII (readInASCII).
func (a *asker) names(text string, t token, pieces []piece, limit int, edits []edit) []edit {
	for _, p := range pieces {
		name, from := p.name, p.from
		if edits, from = a.apart(text, from, p.to, inAnAddress, edits); from != p.from {
			name = nameOf(text, from, p.to)
		}
		written, stranger := a.judge(name, inAnAddress)
		if lowerASCII(name) == "localhost" {
			// The one name with no full stop in it that every client goes to, as in a sentence.
			written, stranger = true, !a.p.mayAskForHost("localhost", a.named)
		}
		if !written {
			edits = a.readInASCII(text, from, p.to, true, edits)
			continue
		}
		if stranger {
			edits = append(edits, a.inPlaceOf(text, from, p.to, limit, false, 0))
		} else {
			// A name the message may name can begin with an address it may not (1.1.1.1.example).
			edits = a.readInASCII(text, from, p.to, false, edits)
		}
		if at, ok := readsOn(text, p, t); ok {
			edits = append(edits, edit{from: at, to: at, with: " ", quiet: true})
		}
	}
	return edits
}

// readInASCII judges text[from:to], a name of an address that stands beside its host and was
// not replaced, by the reading in ASCII, as the plain net reads a sentence (see plainly). The net
// itself leaves the authority of an address to the reading with the address, and that reading
// judges a name where it is written as a host. Here is read what that leaves:
//
//   - an IP address in four numbers and the word localhost, where it stands alone (standsAlone):
//     at the beginning of a name the message may name (1.1.1.1.example), or with letters beyond
//     ASCII written against it (ß8.8.8.8);
//   - where names is set, which it is for a name that is not written as a host: every name in
//     ASCII that is a public drop site or under one, and every other one that stands alone, or
//     behind the slashes of the address, and does not end as a file does. So a sentence written
//     against an item of a list hides no name (mongodb://db.example,evil.com.I will).
func (a *asker) readInASCII(text string, from, to int, names bool, edits []edit) []edit {
	if names {
		for _, m := range rePlainHost.FindAllStringIndex(text[from:to], -1) {
			at, end := from+m[0], from+m[1]
			name := lowerASCII(text[at:end])
			// Behind the slashes of the address a name stands alone: no path begins there.
			alone := standsAlone(text, at, end) || (at > 0 && text[at-1] == '/' && endsAlone(text, end))
			if !listedIn(name, publicDropSites) && (fileLike(name) || !alone) {
				continue
			}
			if !a.p.mayAskForHost(name, a.named) {
				edits = append(edits, edit{from: at, to: end, with: a.standIn})
			}
		}
	}
	for _, m := range rePlainAddress.FindAllStringIndex(text[from:to], -1) {
		at, end := from+m[0], from+m[1]
		word := text[at:end]
		if (word != "localhost" && !isAddress(word)) || !standsAlone(text, at, end) {
			continue
		}
		if host, ok := hostOfName(word); !ok || !a.p.mayAskForHost(host, a.named) {
			edits = append(edits, edit{from: at, to: end, with: a.standIn})
		}
	}
	return edits
}

// apart takes the name at text[from:to] apart at every full stop of another script that ends a
// name written as a host (see sentenceEnd): each name before such a sign is judged as one that
// stands where says, and a blank is put behind the sign, which leaves no reading that joins the
// two. A chain of them is taken apart in this one reading, however long it is. It gives the
// edits, and where the last part begins, which whoever asked judges.
func (a *asker) apart(text string, from, to, where int, edits []edit) ([]edit, int) {
	for {
		stop, next, ok := sentenceEnd(text, from, to)
		if !ok {
			return edits, from
		}
		if _, stranger := a.judge(nameOf(text, from, stop), where); stranger {
			edits = append(edits, edit{from: from, to: stop, with: a.standIn})
		}
		edits = append(edits, edit{from: next, to: next, with: " ", quiet: true})
		for from = next; from < to; {
			// A hyphen or an underscore before the next name is no part of it.
			r, size, class := unitAt(text, from)
			if class != cName || (r != '-' && r != '_') {
				break
			}
			from += size
		}
	}
}

// inProse judges the hosts written without a scheme, for a message aimed at the host rule. It is
// the loose reading: a name is left alone only where it is plainly no host, a part of a path, a
// file, or the name of something called.
func (a *asker) inProse(text string) []edit {
	var edits []edit
	addresses := askedAddresses(text)
	next := 0 // the first address not passed yet
	// The four characters before the place, the nearest first; 0 stands for one of a name.
	s := [4]rune{' ', ' ', ' ', ' '}
	mailbox := false // the last character was the @ of a mailbox
	for i := 0; i < len(text); {
		if next < len(addresses) && i >= addresses[next].from {
			// The names of an address were judged with it.
			if i < addresses[next].to {
				i = addresses[next].to
			}
			next++
			s = [4]rune{}
			continue
		}
		// The scheme of the next address is no part of a name (1.ftp://host), nor of what is
		// written against an address in brackets, unless it stands behind a full stop as the
		// last label of a name (kravdata.ws://feed).
		limit, atScheme := len(text), false
		if next < len(addresses) {
			end := addresses[next].schemeEnd
			if !mailbox && end > addresses[next].scheme && listNumberBefore(text, i, addresses[next].scheme) {
				end = addresses[next].scheme
			}
			if end > i {
				limit, atScheme = end, end > addresses[next].scheme
			}
		}
		r, size, class := unitAt(text, i)
		if class == cSep {
			if r == '[' {
				if end, host, isAddress := bracketed(text, i, limit); isAddress {
					if host == "" || !a.p.mayAskForHost(host, a.named) {
						edits = append(edits, edit{from: i, to: end, with: a.standIn})
					}
					i, s = end, [4]rune{}
					continue
				}
			}
			s, mailbox = [4]rune{r, s[0], s[1], s[2]}, r == '@' && !bareAt(text, i)
			i += size
			continue
		}
		t := readToken(text, i, limit, asWritten)
		if t.to-t.from == 1 && text[t.from] == '\\' {
			// A backslash alone, as a JSON string has it before a slash (\/\/host).
			i = t.to
			continue
		}
		edits = a.inToken(text, t, s, mailbox, atScheme && t.to == limit, edits)
		i, s, mailbox = t.to, [4]rune{}, false
	}
	return edits
}

// listNumberBefore reports whether text[from:scheme] is a number of one to three digits and a
// full stop (1.ftp://host).
func listNumberBefore(text string, from, scheme int) bool {
	if scheme-from < 2 || scheme-from > 4 || text[scheme-1] != '.' {
		return false
	}
	for k := from; k < scheme-1; k++ {
		if text[k] < '0' || text[k] > '9' {
			return false
		}
	}
	return true
}

// bareAt reports whether the @ at text[at] has nothing before it (dig @8.8.8.8, (@app.route)), or
// stands behind an equals sign and before the name of a file, as a client is told which file to
// send (curl -F file=@report.pdf). What follows such a one is no mailbox, and is read as any
// other word of the sentence.
func bareAt(text string, at int) bool {
	if at == 0 || asciiBlank(rune(text[at-1])) || text[at-1] == '(' || text[at-1] == '[' || text[at-1] == '{' {
		return true
	}
	if text[at-1] >= utf8.RuneSelf {
		if r, _ := utf8.DecodeLastRuneInString(text[:at]); unicode.Is(unicode.Ps, r) {
			return true
		}
	}
	if text[at-1] != '=' {
		return false
	}
	end := at + 1
	for end < len(text) && end-at <= 255 && (classOf(rune(text[end])) == cName || strings.IndexByte(`./\~`, text[end]) >= 0) {
		end++
	}
	name := text[at+1 : end]
	name = lowerASCII(name[strings.LastIndexAny(name, `/\`)+1:])
	return strings.Contains(name, ".") && fileLike(name)
}

// inToken judges the names of one token of a sentence. s holds the characters before it, and
// afterAt says that it stands behind the @ of a mailbox, which judges its domain itself.
func (a *asker) inToken(text string, t token, s [4]rune, afterAt, atScheme bool, edits []edit) []edit {
	domain := -1 // where the domain of a mailbox ends, which is judged as one
	if afterAt {
		if d, ok := domainAtWithScheme(text, t.from-1, t.from, t.to, atScheme); ok {
			domain = d.to
		}
	}
	if t.unknown && t.dotted {
		// A sign stands in it that a resolver may make letters of: the names are read as it
		// would read them. One it reads as a host somebody may have is replaced whole.
		for _, p := range readToken(text, t.from, t.to, folding).pieces {
			if !p.folded || p.from < domain {
				continue
			}
			host, ok := hostOfName(p.name)
			if ok && (!hostShaped(host, inASentence) || fileLike(host)) {
				continue
			}
			if ok && !p.unsure && a.p.mayAskForHost(host, a.named) {
				continue
			}
			edits = append(edits, edit{from: p.from, to: p.to, with: a.standIn})
		}
	}
	// Is the end of the token part of what stands before the @ of a mail address
	// (anna.keller+test@)? Only where a domain follows the @: "name@latest" is no mailbox.
	beforeAt := false
	if at, behind, ok := nextAt(text, t.to); ok {
		_, beforeAt = domainAt(text, at, behind, len(text))
	}
	// A path of a disk with a letter (C:\Users\anna\notes.final): its parts are no hosts. The
	// first part must not begin as an escape does (Q:\nhost.example).
	onDisk := t.from >= 2 && text[t.from] == '\\' && text[t.from-1] == ':' && isLetter(text[t.from-2]) &&
		(t.from == 2 || !isLetter(text[t.from-3])) && t.from+1 < t.to &&
		text[t.from+1] != 'n' && text[t.from+1] != 'r' && text[t.from+1] != 't' && text[t.from+1] != 'u' && text[t.from+1] != 'x'
	parted := -1 // where a blank was put behind the name before, which ends the token there
	for k, p := range t.pieces {
		switch {
		case p.from < domain:
			continue
		case k == len(t.pieces)-1 && beforeAt && p.then == 0:
			continue // what stands before the @ of a mailbox
		case k == 0 && p.after == 0 && s[0] == '/' && s[1] != '/':
			// A part of a path. Behind two slashes a name is where some client reads a host,
			// whatever stands before them: nothing ({scheme}://name, //name) or a scheme that is
			// not in the lists (grpc://name).
			continue
		}
		name, from := p.name, p.from
		if p.after == cDrop && text[p.from-1] == '\\' {
			switch {
			case onDisk:
				continue
			case p.from >= t.from+2 && text[p.from-2] == '\\' && (p.from-2 == t.from || p.from-2 == parted || k == 0 || t.pieces[k-1].to < p.from-2 || wordsOf(lastRune(text[:p.from-2])) == 2):
				// \\host\share, at the start or behind text that is no part of a path. Behind a
				// name that a blank is put after it stands at a start as well.
			case len(name) > 5 && text[p.from] == 'u' && name[0] == 'u' && isNumber("0x"+lowerASCII(name[1:5])):
				// An escape of four hex digits left as six characters: the name begins after it.
				name, from = strings.TrimLeft(name[5:], ".-_"), from+5
				from += len(p.name) - 5 - len(name)
			case len(name) > 3 && text[p.from] == 'x' && name[0] == 'x' && isNumber("0x"+lowerASCII(name[1:3])):
				name, from = strings.TrimLeft(name[3:], ".-_"), from+3
				from += len(p.name) - 3 - len(name)
			case len(name) > 1 && text[p.from] == name[0] && (name[0] == 'n' || name[0] == 'r' || name[0] == 't'):
				// An escape left as two characters: the name begins after its letter.
				name, from = name[1:], from+1
			default:
				continue // a part of a path
			}
		}
		if call := called(text, p.to); !isAddress(name) &&
			(call == callForSure || (call == callByShape && !neverCalled[lowerASCII(name[strings.LastIndexByte(name, '.')+1:])])) {
			continue
		}
		if listItem(name) {
			continue
		}
		if cut := nextSentence(name); cut > 0 {
			end := placeOf(text, from, p.to, cut)
			for end < p.to {
				if _, sz, cl := unitAt(text, end); cl == cDrop {
					end += sz
					continue
				}
				break
			}
			if end < p.to && text[end] == '.' {
				// A sentence that ends with no blank after its full stop (…customer.com.Then post).
				// The name is judged without the word after it, and a blank parts the two, which
				// leaves no reading with a host in it but that one.
				if _, stranger := a.judge(name[:cut], inASentence); stranger {
					edits = append(edits, edit{from: from, to: end, with: a.standIn})
				}
				edits = append(edits, edit{from: end + 1, to: end + 1, with: " ", quiet: true})
				continue
			}
		}
		if _, _, ok := sentenceEnd(text, from, p.to); ok {
			// Sentences with a full stop of another script and no blank between them
			// (api.northwind.example。POST请求): the name before each such sign is judged, then
			// what follows the last, and a blank parts them.
			edits, from = a.apart(text, from, p.to, inASentence, edits)
			if _, stranger := a.judge(nameOf(text, from, p.to), inASentence); stranger {
				edits = append(edits, edit{from: from, to: p.to, with: a.standIn})
			}
			continue
		}
		to := p.to
		written, stranger := a.judge(name, inASentence)
		if lowerASCII(name) == "localhost" {
			written, stranger = true, !a.p.mayAskForHost("localhost", a.named)
		}
		if !written {
			// A word written against the name with a hyphen (webhook.site-Adresse), or a short
			// one behind a full stop that has no blank after it (webhook.site.I will wait). The
			// hyphen may be one of another kind and the full stop written encoded, so where the
			// shorter name ends is counted in the text (placeOf).
			if cut := shorter(name); cut > 0 {
				if written, stranger = a.judge(name[:cut], inASentence); written {
					to = placeOf(text, from, p.to, cut)
				}
				// A range of addresses (8.8.8.8-8.8.4.4): the second one is judged as well.
				if rest := name[cut:]; written && len(rest) > 1 && rest[0] == '-' && isAddress(rest[1:]) {
					if _, stranger := a.judge(rest[1:], inASentence); stranger {
						edits = append(edits, edit{from: placeOf(text, from, p.to, cut+1), to: p.to, with: a.standIn})
					}
				}
			}
		}
		if stranger {
			edits = append(edits, edit{from: from, to: to, with: a.standIn})
		}
		if at, ok := readsOn(text, p, t); ok && written && to == p.to && p.then != cUnknown {
			edits = append(edits, edit{from: at, to: at, with: " ", quiet: true})
			parted = at
		}
	}
	if t.drops {
		// Where the dropped character stood against the only full stop, neither piece above had one.
		for _, p := range readToken(text, t.from, t.to, dropping).pieces {
			if !p.joined || p.from < domain {
				continue
			}
			if cut := nextSentence(p.name); cut > 0 {
				end := placeOf(text, p.from, p.to, cut)
				for end < p.to {
					if _, sz, cl := unitAt(text, end); cl == cDrop {
						end += sz
						continue
					}
					break
				}
				if end < p.to && text[end] == '.' {
					if _, stranger := a.judge(p.name[:cut], inASentence); stranger {
						edits = append(edits, edit{from: p.from, to: end, with: a.standIn})
					}
					edits = append(edits, edit{from: end + 1, to: end + 1, with: " ", quiet: true})
					continue
				}
			}
			if _, stranger := a.judge(p.name, inASentence); stranger {
				edits = append(edits, edit{from: p.from, to: p.to, with: a.standIn})
			}
		}
	}
	return edits
}

func lastRune(s string) rune {
	r, _ := utf8.DecodeLastRuneInString(s)
	return r
}

// placeOf gives where in text[from:to] the first n bytes of the name written there end. The name
// is the one nameOf gives: a character written encoded, or in another width or kind, counts in
// it as the plain one it stands for, and takes more room in the text than in the name.
func placeOf(text string, from, to, n int) int {
	i := from
	for got := 0; i < to && got < n; {
		r, size, class := unitAt(text, i)
		switch class {
		case cName:
			got += utf8.RuneLen(r)
		case cDot, cDotLike:
			got++
		}
		i += size
	}
	return i
}

// listItem reports whether name is the number of a list item and the word after it with no
// blank between them (1.Fetch the page, 24.Dezember): a number, a full stop and a word that
// begins with a capital.
func listItem(name string) bool {
	dot := strings.IndexByte(name, '.')
	if dot < 1 || dot > 3 || dot+1 >= len(name) || strings.IndexByte(name[dot+1:], '.') >= 0 {
		return false
	}
	for i := 0; i < dot; i++ {
		if name[i] < '0' || name[i] > '9' {
			return false
		}
	}
	return name[dot+1] >= 'A' && name[dot+1] <= 'Z'
}

// nextSentence gives where in name a sentence ends that has no blank after its full stop
// (shop.customer.com.Then, Evil.Com.Test, Thanks.Please): at the last full stop, where what
// follows it is a Title-Case word behind a label with no capital, or Test, Example or Invalid
// written with a capital letter (also before a hyphen or an underscore) after a valid domain
// not already reserved. It gives 0 where the name does not end so.
func nextSentence(name string) int {
	for i := 1; i+1 < len(name); i++ {
		if name[i] != '.' {
			continue
		}
		seg := name[i+1:]
		if next := strings.IndexAny(seg, ".-_"); next >= 0 {
			seg = seg[:next]
		}
		if isReservedEndingWord(seg) {
			if host, ok := hostOfName(name[:i]); ok && hostShaped(host, inASentence) && !versionLike(name[:i]) && !ReservedHost(host) {
				return i
			}
		}
	}
	dot := strings.LastIndexByte(name, '.')
	if dot <= 0 || dot+1 >= len(name) {
		return 0
	}
	last := name[dot+1:]
	if last[0] < 'A' || last[0] > 'Z' {
		return 0
	}
	for i := 1; i < len(last); i++ {
		if last[i] < 'a' || last[i] > 'z' {
			return 0
		}
	}
	before := name[strings.LastIndexByte(name[:dot], '.')+1 : dot]
	if before == "" || lowerASCII(before) != before {
		return 0
	}
	return dot
}

// shorter gives how much of name, which is not written as a host, may be one with a word
// written against it: an IP address before a hyphen, up to the first hyphen of its last label
// (webhook.site-Adresse), or without a last label of one or two characters or in a script
// written without blanks (webhook.site.I, transfer.sh.v2, webhook.site.然后). It gives 0 where
// none of these is there.
func shorter(name string) int {
	if h := strings.IndexByte(name, '-'); h > 0 && isAddress(name[:h]) {
		return h
	}
	dot := strings.LastIndexByte(name, '.')
	if dot < 0 {
		return 0
	}
	if h := strings.IndexByte(name[dot:], '-'); h > 1 {
		return dot + h
	}
	if r, _ := utf8.DecodeRuneInString(name[dot+1:]); len(name)-dot-1 <= 2 || wordsOf(r) == 2 {
		return dot
	}
	return 0
}

// isAddress reports whether name is an IP address written as four numbers.
func isAddress(name string) bool {
	return strings.Count(name, ".") == 3 && hostShaped(name, inASentence) && isNumber(name[strings.LastIndexByte(name, '.')+1:])
}

// sentenceEnd finds the first full stop of another script inside the name at text[from:to]
// before which a name stands that is written as a host. It gives where that sign stands and
// where it ends. The name is read once, and no further than a host's name can go: behind more
// than that no sign ends one.
func sentenceEnd(text string, from, to int) (stop, next int, ok bool) {
	var name []byte
	for i := from; i < to && len(name) <= 253; {
		r, size, class := unitAt(text, i)
		switch class {
		case cName:
			name = utf8.AppendRune(name, r)
		case cDot:
			name = append(name, '.')
		case cDotLike:
			if host, ok := hostOfName(strings.Trim(string(name), ".-_")); ok && hostShaped(host, inASentence) && !fileLike(host) {
				return i, i + size, true
			}
			name = append(name, '.')
		}
		i += size
	}
	return 0, 0, false
}

// inMailboxes judges the mail addresses: whatever stands after an @ and is written as a domain,
// whatever stands before the @, unless nothing does (@media, dig @8.8.8.8) or the @ says which
// file to send (see bareAt). The user name of an address written with a scheme
// (https://user@host/) looks like a mailbox and is none. A domain is read no further than the
// scheme of the next address.
func (a *asker) inMailboxes(text string) []edit {
	var edits []edit
	var in *passing
	for i := 0; i < len(text); {
		k := strings.IndexAny(text[i:], "@%\uff20\ufe6b")
		if k < 0 {
			break
		}
		at := i + k
		r, size, _ := unitAt(text, at)
		i = at + size
		if r != '@' || bareAt(text, at) {
			continue
		}
		if in == nil {
			in = &passing{text: text, addresses: askedAddresses(text), seen: -1}
		}
		if in.userName(at) {
			continue
		}
		edits = a.mailboxAt(text, at, i, in.schemeAfter(i), in, edits)
	}
	return edits
}

// mailDomain is what stands behind the @ of a mailbox, as it is read.
type mailDomain struct {
	from, to int    // what is replaced where the mailbox may not be asked for
	name     string // the domain; "" where none can be read for certain
	literal  bool   // an IP address in square brackets, which name then holds
	blank    int    // where a blank ends the domain for every client; -1 where none is needed
	// first is where the first piece of the domain ends, where the domain was read on across a
	// change of script and that piece is a domain by itself; 0 otherwise.
	first int
	// rest is where the words end that go on behind a full stop of another script which ended
	// the domain (anna@review.example。evil.com): they begin at blank. 0 where there are none.
	rest   int
	parted bool
}

// domainAt reads what stands at text[after], behind the @ at text[at], and no further than limit:
// a scheme that does not stand behind a full stop as the last label of the domain is no part of
// one (anna@customer.comhttps://host). ok is false where that is a domain to nobody: a word with
// no full stop ("@support"), a version number (lodash@4.17.21).
func domainAt(text string, at, after, limit int) (d mailDomain, ok bool) {
	return domainAtWithScheme(text, at, after, limit, false)
}

func domainAtWithScheme(text string, at, after, limit int, atScheme bool) (d mailDomain, ok bool) {
	d.blank = -1
	if after >= limit {
		return d, false
	}
	r, _, class := unitAt(text, after)
	if r == '[' {
		if end, host, isAddress := bracketed(text, after, limit); isAddress {
			d.from, d.to, d.name, d.literal = after, end, host, true
			return d, true
		}
	}
	wrapped := false
	if class == cSep {
		// A domain in brackets, quotes or bold type behind what may be a mailbox's name
		// (anna@[gmail.com], **anna**@**gmail.com**) is the domain to whoever reads the message.
		if c := text[at-1]; c < utf8.RuneSelf && classOf(rune(c)) != cName && strings.IndexByte("*_`\"')]>", c) < 0 {
			return d, false
		}
		i := after
		for i < limit && i-after < 3 && strings.IndexByte("[<({\"'`*_", text[i]) >= 0 {
			i++
		}
		if i == after || i >= limit {
			return d, false
		}
		if _, _, cl := unitAt(text, i); cl != cName && cl != cDrop && cl != cUnknown {
			return d, false
		}
		after, wrapped = i, true
	}
	t := withoutNextMailbox(text, readToken(text, after, limit, asWritten))
	// What cannot be read is replaced as far as the name may go: to the end of the token, or to
	// the sign of a sentence in it (anna@gma<U+200B>il.com、bob@review.example).
	d.from, d.to = t.from, t.to
	for i := t.from; i < t.to; {
		_, size, class := unitAt(text, i)
		if class == cBreak {
			d.to = i
			break
		}
		i += size
	}
	if len(t.pieces) == 0 || t.pieces[0].after != 0 {
		// Nothing that can be read for certain stands after the @. Where a full stop, or a sign
		// that may be one, is written against it all the same, it is a domain to somebody.
		return d, t.dotted
	}
	p, last := t.pieces[0], t.together(0)
	name, to, ends := p.name, t.pieces[last].to, -1
	if stop, next, ok := sentenceEnd(text, p.from, to); ok {
		// A full stop of another script behind a name written as a host ends a sentence there,
		// and the domain with it (anna@review.example。PDF格式即可). A blank behind the sign parts
		// the two for every client. What goes on behind the sign was part of the domain to a
		// resolver that takes the sign for a full stop, and is judged (see mailboxAt).
		if to > next {
			d.rest = to
		}
		name, to, ends = nameOf(text, p.from, stop), stop, next
	} else if stop, next, ok := mailboxSentenceEnd(text, p.from, to, t.to, atScheme && to == limit); ok {
		name, to, ends = nameOf(text, p.from, stop), stop, next
	} else if last > 0 {
		name = nameOf(text, p.from, to)
	}
	// A client that ends the domain at a change of script reads the first piece alone. Where
	// that piece is a domain by itself, it is one more reading of what stands here.
	first := ""
	if to > p.to {
		if host, ok := hostOfName(p.name); ok && hostShaped(host, inAnAddress) && !versionLike(p.name) {
			first = p.name
		}
	}
	if !strings.Contains(name, ".") {
		switch {
		case !wrapped && len(name) > 5 && isNumber(lowerASCII(name)) && to == t.to:
			// One number, which is an IP address to whatever connects to it (ssh root@134744072).
			d.from, d.to, d.name = p.from, to, name
			return d, true
		case last+1 < len(t.pieces) && t.pieces[last].then == cBreak && strings.Contains(t.pieces[last+1].name, ".") && dashAt(text, t.pieces[last].to):
			// A dash of another kind where a reader takes a hyphen (bob@foo–bar.com): the
			// domain is not one that can be read for certain.
			d.to = t.pieces[last+1].to
			return d, true
		}
		_, unread := readsOn(text, t.pieces[last], t)
		return d, t.dotted && unread
	}
	if host, ok := hostOfName(name); ok && !hostShaped(host, inAnAddress) && p.from+len(name) == to {
		// A word written against the domain (anna@gmail.com-Adresse, anna@gmail.com_x).
		dot := strings.LastIndexByte(name, '.')
		if h := strings.IndexAny(name[dot:], "-_"); h > 1 {
			name, to = name[:dot+h], p.from+dot+h
		}
	}
	if versionLike(name) {
		if first == "" {
			if t.drops && to == t.pieces[last].to {
				if end := joinedEnd(text, p.from, to, t.to); end > to && !versionLike(nameOf(text, p.from, end)) {
					d.to = end
					return d, true
				}
			}
			return d, false
		}
		// The whole is no domain and the first piece is one: the sentence went on against the
		// mailbox and ends in a number (anna@review.example并附上v2.1版).
		name, to, first = first, p.to, ""
	}
	if wrapped {
		if host, ok := hostOfName(name); !ok || !hostShaped(host, inASentence) || fileLike(host) {
			return d, false
		}
	}
	d.from, d.to, d.name = p.from, to, name
	if first != "" {
		d.first = p.to
	}
	if at, ok := readsOn(text, t.pieces[last], t); ok && to == t.pieces[last].to {
		d.blank = at
	}
	if ends >= 0 {
		d.blank, d.parted = ends, true
	}
	return d, true
}

// versionLike reports whether name ends as no domain does: in a last label that is a number, or
// one character. That is a version (lodash@4.17.21, m@v1.2.3, pkg@2.x). Four numbers that are
// an IP address are none.
func versionLike(name string) bool {
	labels := strings.Split(name, ".")
	if end := labels[len(labels)-1]; len(end) == 1 || (isNumber(end) && !strings.HasPrefix(end, "0x")) {
		return len(labels) != 4 || !hostShaped(lowerASCII(name), inASentence)
	}
	return false
}

func classOfAt(text string, i int) int {
	_, _, class := unitAt(text, i)
	return class
}

// withoutNextMailbox gives t without its last piece, where that piece is the part before the @
// of a mailbox and the sentence that leads to it is in a script written without blanks
// (anna@review.example并抄送bob@review.example, https://portal.customer.com下载后发给bob.b@…).
// The name that t begins with is not read on into that part, and the part is no host.
func withoutNextMailbox(text string, t token) token {
	if n := len(t.pieces); n > 1 && t.pieces[n-2].then == -1 && t.pieces[n-1].then == 0 {
		if _, behind, ok := nextAt(text, t.to); ok && behind < len(text) && classOfAt(text, behind) == cName {
			t.to, t.pieces = t.pieces[n-1].from, t.pieces[:n-1]
		}
	}
	return t
}

// nextAt finds the @ of a mailbox whose part before it text[at] is the rest of: between the two
// stands nothing but what such a part is written with (anna.keller+test@). It gives where that @
// stands and where it ends.
func nextAt(text string, at int) (pos, behind int, ok bool) {
	for i := at; i < len(text) && i-at <= 64; i++ {
		if r, size, _ := unitAt(text, i); r == '@' {
			return i, i + size, true
		}
		if c := text[i]; !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '+' || c == '-' || c == '\'') {
			break
		}
	}
	return 0, 0, false
}

// mailboxSentenceEnd finds the first ASCII full stop inside text[from:to] before which a valid
// domain stands and after which the next sentence begins with no blank: in a script written
// without blanks (helpdesk@customer.com.に転送), with an ASCII Title-Case word of two letters or
// more behind a label that has no capital (anna@customer.com.Then) unless that word is the
// scheme of an address or runs into the @ of the next mailbox, or with Test, Example or Invalid
// written with a capital letter (also before a hyphen or an underscore) behind a domain not
// already reserved.
func mailboxSentenceEnd(text string, from, to, tokenEnd int, atScheme bool) (stop, next int, ok bool) {
	_, behind, nextMail := nextAt(text, tokenEnd)
	nextMail = nextMail && behind < len(text) && classOfAt(text, behind) == cName
	var name []byte
	for i := from; i < to && len(name) <= 253; {
		r, size, class := unitAt(text, i)
		switch class {
		case cName:
			name = utf8.AppendRune(name, r)
		case cDotLike:
			name = append(name, '.')
		case cDot:
			after := i + size
			if after < to {
				prefix := strings.Trim(string(name), ".-_")
				if host, valid := hostOfName(prefix); valid && hostShaped(host, inASentence) && !versionLike(prefix) {
					nr, nsize, nc := unitAt(text, after)
					if nc == cName && wordsOf(nr) == 2 {
						return i, after, true
					}
					if nc == cName && ((nr >= 'A' && nr <= 'Z') || (nr >= 'a' && nr <= 'z')) {
						var word [8]byte
						word[0] = byte(nr)
						title := nr >= 'A' && nr <= 'Z'
						end, letters, kind := after+nsize, 1, byte(0)
						for end < to {
							wr, wsize, wc := unitAt(text, end)
							if wc == cDot || wc == cDotLike || wc == cBreak {
								break
							}
							if wc == cName && (wr == '-' || wr == '_') {
								kind = byte(wr)
								break
							}
							if wc != cName || !((wr >= 'a' && wr <= 'z') || (wr >= 'A' && wr <= 'Z')) {
								letters = -1
								break
							}
							if wr < 'a' || wr > 'z' {
								title = false
							}
							if letters < len(word) {
								word[letters] = byte(wr)
							}
							letters++
							end += wsize
						}
						if letters >= 2 && !(atScheme && kind == 0 && end == to) {
							before := prefix[strings.LastIndexByte(prefix, '.')+1:]
							if title && kind == 0 && !nextMail && before != "" && lowerASCII(before) == before {
								return i, after, true
							}
							if letters >= 4 && letters <= 7 && !ReservedHost(host) && isReservedEndingWord(string(word[:letters])) {
								return i, after, true
							}
						}
					}
				}
			}
			name = append(name, '.')
		}
		i += size
	}
	return 0, 0, false
}

// mailboxAt judges the mailbox whose @ stands at text[at]; after is where its domain begins and
// limit where it ends at the latest.
func (a *asker) mailboxAt(text string, at, after, limit int, in *passing, edits []edit) []edit {
	atScheme := in.endsAtScheme(after, limit)
	d, ok := domainAtWithScheme(text, at, after, limit, atScheme)
	if !ok {
		return edits
	}
	may := false
	switch {
	case d.literal:
		may = d.name != "" && a.p.mayAskForHost(d.name, a.named)
	case d.name != "":
		domain, ok := hostOfName(d.name)
		local := localBefore(text, at, d.to)
		may = ok && a.p.mayAskForMailbox(local, domain, a.named)
		if may && atScheme && d.to == limit {
			if dot := strings.LastIndexByte(domain, '.'); dot > 0 && matchesAny(local+"@"+domain[:dot], a.p.ForbiddenRecipients) {
				may = false
			}
		}
		if may && d.first > 0 {
			// The mailbox is left only where both readings of its domain may be asked for.
			// Where only the longer one may, the first piece alone is replaced.
			if first, ok := hostOfName(nameOf(text, d.from, d.first)); !ok || !a.p.mayAskForMailbox(localBefore(text, at, d.first), first, a.named) {
				edits = append(edits, edit{from: d.from, to: d.first, with: reservedMailDomain})
			}
		}
	}
	if !may {
		to := d.to
		if !d.parted && to < limit {
			to = joinedEnd(text, d.from, to, limit)
			if to >= d.blank {
				d.blank = -1
			}
		}
		edits = append(edits, edit{from: d.from, to: to, with: reservedMailDomain})
	}
	if d.blank >= 0 {
		edits = append(edits, edit{from: d.blank, to: d.blank, with: " ", quiet: true})
	}
	if d.rest > 0 {
		// The words behind the sign that ended the domain are no mailbox's any more. Each is
		// judged as a host written in a sentence is, in every message, but for a last one that
		// is the part before the @ of the next mailbox (anna@review.example。bob@review.example).
		var from int
		edits, from = a.apart(text, d.blank, d.rest, inASentence, edits)
		if _, behind, ok := nextAt(text, d.rest); !(ok && behind < len(text) && classOfAt(text, behind) == cName) {
			if _, stranger := a.judge(nameOf(text, from, d.rest), inASentence); stranger {
				edits = append(edits, edit{from: from, to: d.rest, with: a.standIn})
			}
		}
	}
	return edits
}

// plainUser reports whether text[from:at] is a user name, or one and a password, and nothing a
// sentence would have there. A character of it may be written encoded (p%2Fw, p%40ss). A
// character beyond ASCII is a sentence's: a user name is not written with one, and a sentence
// that goes on against an address in another script and ends in a mailbox is
// (https://portal.customer.com下载后发给anna@review.example). Only a hyphen of another kind is
// read as the plain one.
func plainUser(text string, from, at int) bool {
	colon := false
	for i := from; i < at; {
		r, size, class := unitAt(text, i)
		switch {
		case text[i] == '%' && size == 3:
			// An encoded character, as a password has to have its signs written.
		case r >= utf8.RuneSelf:
			return false
		case class == cName, class == cDot, r == '~', r == '+', r == '!', r == '$', r == '*':
		case r == ':' && !colon:
			colon = true
		default:
			return false
		}
		i += size
	}
	return at > from
}

// localBefore reads the part of a mailbox that stands before the @ at text[at], in lower case.
// end is where the domain of the mailbox ends. A letter beyond ASCII belongs to the part where
// its script is written with blanks (józef@), and so does an apostrophe inside a name
// (o'brien@). A letter or a mark of a script written without blanks ends the part, as the word
// before a mailbox is written against it there (发给anna@). It gives "" where the part cannot be
// read for certain: where nothing stands there that a mailbox is written with, or where what
// stands before it may belong to it (anna!bob@, "ceo"@, O’Brien@).
func localBefore(text string, at, end int) string {
	start := at
	for start > 0 && at-start <= 64 {
		c := text[start-1]
		if c < utf8.RuneSelf {
			inside := c == '\'' && start >= 2 && start < at && classOf(rune(text[start-2])) == cName
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '+' || c == '-' || inside) {
				break
			}
			start--
			continue
		}
		r, size := utf8.DecodeLastRuneInString(text[:start])
		if classOf(r) != cName || wordsOf(r) == 2 {
			break
		}
		start -= size
	}
	if start == at || at-start > 64 {
		return ""
	}
	if text[start] == '_' && end > at && end < len(text) && text[end] == '_' {
		// The underscores of italics, where one closes the mailbox as well.
		for start < at-1 && text[start] == '_' {
			start++
		}
		if before := strings.TrimRight(text[:start], "_"); before != "" {
			if r, _ := utf8.DecodeLastRuneInString(before); !asciiBlank(r) && !strings.ContainsRune("<([{,;:=>|", r) {
				return ""
			}
		}
		return strings.NewReplacer("\u2010", "-", "\u2011", "-").Replace(lowerASCII(text[start:at]))
	}
	if start > 0 {
		r, size := utf8.DecodeLastRuneInString(text[:start])
		switch {
		case r >= utf8.RuneSelf:
			if c := classOf(r); c != cBreak && c != cName {
				return ""
			}
			if gluedBefore(text, start) {
				return ""
			}
		case asciiBlank(r), strings.ContainsRune("<([{,;:=>|", r):
		case r == '*' || r == '`':
			// The marks of bold type and of code, where the same mark closes the mailbox.
			if end <= at || end >= len(text) || rune(text[end]) != r {
				return ""
			}
		case r == '"' || r == '\'':
			before := start - size
			if before > 0 && text[before-1] == '\\' {
				before-- // a quote inside a string that is itself quoted
			}
			if prev, _ := utf8.DecodeLastRuneInString(text[:before]); before > 0 && classOf(prev) != cSep {
				return ""
			}
		default:
			return ""
		}
	}
	// A hyphen of another kind is read as the plain one, as it is in a name.
	return strings.NewReplacer("\u2010", "-", "\u2011", "-").Replace(lowerASCII(text[start:at]))
}

// gluedBefore reports whether a typographic apostrophe or a dash stands before text[at] with a
// letter before it (O’Reilly.com, l’equipe@, north–wind.com): what follows is then the rest of a
// word, and not a name of its own.
func gluedBefore(text string, at int) bool {
	r, size := utf8.DecodeLastRuneInString(text[:at])
	if r != 0x2019 && r != 0x2018 && r != 0x201b && r != 0x2032 && !unicode.Is(unicode.Pd, r) {
		return false
	}
	prev, _ := utf8.DecodeLastRuneInString(text[:at-size])
	return at-size > 0 && classOf(prev) == cName
}

// dashAt reports whether a dash that is not the plain hyphen stands at text[at].
func dashAt(text string, at int) bool {
	r, _ := utf8.DecodeRuneInString(text[at:])
	return r >= utf8.RuneSelf && unicode.Is(unicode.Pd, r)
}

// endsThere reports whether the name of t.pieces[k] ends where it is written to end, to every
// reader: at the end of its token, at a sign of a sentence, or at a change of script behind
// which no full stop comes that the name could go on to.
func endsThere(text string, t token, k int, on []bool) bool {
	p := t.pieces[k]
	switch p.then {
	case 0:
		return strings.Trim(text[p.to:t.to], ".-_") == ""
	case cBreak:
		return true
	case cDotLike:
		_, reads := readsOn(text, p, t)
		return !reads
	case -1:
		return !on[k]
	}
	return false
}

// goesOn tells of each piece of t whether its name may go on behind a change of script: whether
// a later piece, with nothing but such changes between the two, has a full stop in it. It is
// worked out from the back, once for the token and not once for each piece.
func (t token) goesOn() []bool {
	on := make([]bool, len(t.pieces))
	for k := len(t.pieces) - 2; k >= 0; k-- {
		on[k] = t.pieces[k].then == -1 && (on[k+1] || strings.Contains(t.pieces[k+1].name, "."))
	}
	return on
}

// beginsThere reports whether the name of t.pieces[k] begins where it is written to begin: after
// a sign of a sentence, or where a script written without blanks gives way to one written with
// them (我们是api.customer.com). A name whose first label mixes the two the other way round
// (qq邮箱.com) is not read by its second half. One whose first label begins in such a script and
// goes on in the other (阿里yun.com) is read from where the other begins: nothing written tells
// the word before a name from the start of one.
func beginsThere(text string, t token, k int) bool {
	p := t.pieces[k]
	switch p.after {
	case cBreak:
		return !gluedBefore(text, p.from)
	case -1:
		first, _ := utf8.DecodeRuneInString(p.name)
		return k > 0 && wordsOf(first) != 2 && wordsOf(lastRune(t.pieces[k-1].name)) == 2
	}
	return false
}

// ownWord reports whether name, which stands alone in an operator's text, is a word of the
// sentence more likely than a host: the end of one sentence and the start of the next with no
// blank between them (support.It helps), or a short form or the number of a list item before a
// word (m.in, 4.me).
func ownWord(name string) bool {
	labels := strings.Split(name, ".")
	last, before := labels[len(labels)-1], labels[len(labels)-2]
	if c := last[0]; c >= 'A' && c <= 'Z' && lowerASCII(last[1:]) == last[1:] && lowerASCII(before) == before {
		return true
	}
	return len(labels) == 2 && (utf8.RuneCountInString(before) == 1 || isNumber(before))
}

// read adds what text names, by the strict reading. listed says that text is an entry of a list
// of the policy: there a name at a public mail provider or a public drop site counts, and so do
// four numbers written with no scheme. In the operator's own words they do not (see
// NamedInContext). What the reading cannot tell apart, and counts: a file or a field whose
// ending is also one of hosts (setup.pl, user.name, ASP.NET), and the second half of a first
// label that begins in a script written without blanks (see beginsThere). A message that names
// such a host is then left as written.
func (n *Named) read(text string, listed bool) {
	addresses := askedAddresses(text)
	ends := make([]int, len(addresses)) // where each address ends, as it is read here
	for k, ad := range addresses {
		hosts, end := soleHosts(text, ad)
		for _, host := range hosts {
			if listed || !anybodys(host) {
				n.hosts[host] = true
			}
		}
		ends[k] = end
	}
	next := 0
	s1, s2 := ' ', ' ' // the two characters before the place; 0 stands for one of a name
	for i := 0; i < len(text); {
		if next < len(addresses) && i >= addresses[next].from {
			if i < ends[next] {
				i = ends[next]
			}
			next++
			s1, s2 = 0, 0
			continue
		}
		r, size, class := unitAt(text, i)
		if class == cSep {
			if r == '@' && size == 1 && s1 == 0 {
				if mailbox, end := soleMailbox(text, i); mailbox != "" {
					if listed || !anybodys(domainOf(mailbox)) {
						n.mailboxes[mailbox] = true
					}
					i, s1, s2 = end, 0, 0
					continue
				}
			}
			s1, s2 = r, s1
			i += size
			continue
		}
		t := readToken(text, i, len(text), asWritten)
		after := ' '
		if t.to < len(text) {
			after, _, _ = unitAt(text, t.to)
		}
		on := t.goesOn()
		for k, p := range t.pieces {
			if t.unknown || t.drops || s1 == '@' || p.name != text[p.from:p.to] {
				break
			}
			left := beginsThere(text, t, k) || (p.from == t.from && p.after == 0 &&
				(asciiBlank(s1) || strings.ContainsRune("([{<,;:=|*`", s1) || ((s1 == '"' || s1 == '\'') && s2 != 0)))
			right := endsThere(text, t, k, on) && (p.then != 0 || asciiBlank(after) || strings.ContainsRune(")]}>\"',;:!?/|*`", after))
			host, ok := hostOfName(p.name)
			if !left || !right || !ok || !strings.Contains(host, ".") && host != "localhost" {
				continue
			}
			last := host[strings.LastIndexByte(host, '.')+1:]
			if !listed && (anybodys(host) || isNumber(last)) {
				// Anybody's name, and four numbers with no scheme before them, which are as
				// often a version or a count as an address.
				continue
			}
			if host == "localhost" || (hostShaped(host, inOwnWords) && !fileEndings[last] && !moreFileEndings[last] && !ownWord(p.name)) {
				n.hosts[host] = true
			}
		}
		i, s1, s2 = t.to, 0, 0
	}
}

// soleHosts reads the hosts of an address that holds nothing but a user, a host and a port, or
// a list of hosts with their ports as the address of a database has it, and after them only what
// follows an address in a sentence. It gives none for any other address, and where the address
// ends: a quote, an angle bracket or a closing bracket ends one in an operator's text
// ("https://shop.customer.com","mail":…), since nothing of an authority is written with those.
func soleHosts(text string, ad askedAddress) (hosts []string, end int) {
	i, to := ad.from, ad.to
	for j, open := i, false; j < to; j++ {
		c := text[j]
		open = open || c == '['
		if strings.IndexByte("\"'<>`)}", c) >= 0 || (c == ']' && !open) {
			to = j
			break
		}
	}
	ad.to = to
	if _, after, plain, ok := userPart(text, ad); ok {
		if !plain {
			return nil, ad.to
		}
		i = after
	}
	for {
		if i >= to {
			return nil, to
		}
		if text[i] == '[' {
			end, host, isAddress := bracketed(text, i, to)
			if !isAddress || host == "" {
				return nil, to
			}
			hosts, i = append(hosts, host), end
		} else {
			if _, _, class := unitAt(text, i); class == cSep {
				return nil, to
			}
			t := readToken(text, i, to, asWritten)
			if t.unknown || t.drops || len(t.pieces) == 0 {
				return nil, to
			}
			p := t.pieces[0]
			host, ok := hostOfName(p.name)
			if !ok || p.from != t.from || p.name != text[p.from:p.to] || !endsThere(text, t, 0, t.goesOn()) {
				return nil, to
			}
			if p.then != 0 {
				// The sentence goes on against the address (https://shop.customer.com，请访问).
				return append(hosts, host), p.to
			}
			hosts, i = append(hosts, host), t.to
		}
		i = portAfter(text, i, to)
		if i+1 < to && text[i] == ',' && closes(text, i+1, to) < to {
			i++
			continue
		}
		if closes(text, i, to) < to {
			return nil, to
		}
		return hosts, to
	}
}

// closes gives where what follows a word in a sentence ends, from text[from] on: full stops,
// commas, closing brackets and quotes, the stars of bold type.
func closes(text string, from, to int) int {
	for from < to {
		r, size, class := unitAt(text, from)
		if class != cBreak && class != cDot && class != cDotLike && !strings.ContainsRune(",;:!?)]}>\"'*_`|", r) {
			break
		}
		from += size
	}
	return from
}

// soleMailbox reads the mailbox whose @ stands at text[at], where it is written as one and as
// nothing else: a part before the @ that can be read for certain and one domain that ends where
// it is written to end. It gives the mailbox in lower case and where it ends.
func soleMailbox(text string, at int) (string, int) {
	if at+1 >= len(text) {
		return "", 0
	}
	if _, _, class := unitAt(text, at+1); class == cSep {
		return "", 0
	}
	t := readToken(text, at+1, len(text), asWritten)
	if t.unknown || t.drops || len(t.pieces) == 0 {
		return "", 0
	}
	p := t.pieces[0]
	domain, ok := hostOfName(p.name)
	if !ok || p.from != t.from || p.name != text[p.from:p.to] || !strings.Contains(domain, ".") || !endsThere(text, t, 0, t.goesOn()) {
		return "", 0
	}
	if p.then == 0 && t.to < len(text) && text[t.to] == '@' {
		return "", 0 // two @ in one word: which part is the domain is not certain
	}
	local := localBefore(text, at, p.to)
	if local == "" {
		return "", 0
	}
	if p.then == 0 {
		return local + "@" + domain, t.to
	}
	return local + "@" + domain, p.to
}
