package main

// Every string a user reads is in this file, in English and in Japanese next to each other,
// so that the two can be read and changed together. The rest of the code asks msg for its
// words and never looks at the language.
//
// The Japanese output is what v0.1.1 printed, byte for byte. Scripts and the skill read it,
// so a Japanese text is changed only on purpose.

import (
	"fmt"
	"strings"
	"time"
)

const (
	langEN = "en"
	langJA = "ja"
)

// msg is the catalog in use. run chooses it once, from --lang and the environment.
var msg = newCatalog(langEN)

type catalog struct {
	lang string

	// Punctuation that joins the words below.
	then  string                       // between a statement and the remark after it
	and   string                       // between two names
	list  func(items []string) string  // "a, b, c"
	paren func(parts ...string) string // remarks in parentheses, put right after a word

	// Usage and the errors about options.
	usage            string
	seeHelp          string
	unknownOption    string
	needsValue       string
	badOptions       string
	starttlsValue    string
	namesOnlyNeedsCT string
	ctAlone          string
	dohValue         string
	sshPortValue     string
	langValue        string
	noAddress        string
	cannotReadFile   string
	cannotSaveJSON   string

	// Reasons a check could not be done. They are also the "error" values in the JSON.
	noConnection  string
	noReply       string
	badCert       string
	badAddress    string
	dnsFailed     string
	noSuchName    string
	notSSH        string
	mailBlocked   string
	noMailDomain  string
	noMX          func(domain string) string
	nullMX        func(domain string) string
	badServerName string
	ctNoReply     string
	ctNoAnswer    func(status int) string
	tryLater      string

	// Names of key kinds and signing algorithms. They are also values in the JSON.
	unknown        string
	ecUnknown      string
	rsaBits        func(bits int) string
	algorithm      func(number int) string
	keyNotLookedUp string

	// Words for the web certificate, and for TLS on the other routes.
	notChecked      string
	notFound        string
	noDeadline      string
	noDeadlineSet   string
	classical       string
	inferred        string
	keyIs           func(key string) string
	p256Above       func(names string) string
	p256AboveOther  func(names string) string
	warningFromDate string
	leafAdvice      string
	kexAdvice       string
	verdict         map[string]string // by Verdict.CA
	notWebCert      string

	// Labels of the lines in the text output, and of the columns in the Markdown tables.
	// labelWidth is the width the text output pads them to.
	labelWidth  int
	site        string
	issuer      string
	issuerKey   string
	leafKey     string
	kex         string
	expires     string
	change      string
	dnssec      string
	caa         string
	httpsRecord string
	http3Kex    string
	signingKeys string
	sshKex      string
	sshHostKeys string
	mailServers string
	mailSection string
	checkedWith func(tool string) string
	checkedAt   func(at, tool string) string
	nameError   func(name, reason string) string

	// The other routes.
	dnssecUnused    string
	dnssecNoAlg     string
	parentZone      string
	zoneAlg         func(zone, algorithms string) string
	p256Signatures  string
	caaNone         string
	caaNoIssue      string
	caaWildcard     func(values string) string
	caaSetOn        func(name string) string
	httpsNone       string
	httpsH3         string
	httpsNoH3       string
	http3           map[string]string // by HTTP3Result.Status
	keyCount        func(label string, n int) string
	p256Keys        string
	sshOffersPQ     string
	sshOffersNoPQ   string
	mailFor         func(domain string) string
	mailShownUnder  func(host string) string
	mailServerCount func(n int) string
	mailCheckedTop  func(n int) string

	// The notes under the results.
	onlyDated string
	sshNote   string
	dnsAsked  func(doh string) string

	// --ct.
	ctTitle       func(domain string) string
	ctNamesHead   string
	ctKeysHead    string
	ctCertCount   func(n int) string
	ctRecordsNote string
	ctMissingNote string
	ctName        string
	ctCA          string
	ctKeyInferred string
	ctCerts       string
}

// longDate writes a date such as 2027-03-15 the way each language writes it in a sentence.
func longDate(iso string, ja bool) string {
	day, err := time.Parse("2006-01-02", iso)
	if err != nil {
		return iso
	}
	if ja {
		return fmt.Sprintf("%d年%d月%d日", day.Year(), int(day.Month()), day.Day())
	}
	return day.Format("January 2, 2006")
}

// newCatalog builds the catalog of one language. Each entry gives the English text first
// and the Japanese text second.
func newCatalog(lang string) *catalog {
	ja := lang == langJA
	t := func(en, japanese string) string {
		if ja {
			return japanese
		}
		return en
	}
	// f fills values into the format of the language. Both formats take the same values in the same order.
	f := func(en, japanese string, values ...any) string {
		return fmt.Sprintf(t(en, japanese), values...)
	}
	// count writes an English number with its noun: "1 key", "2 keys".
	count := func(n int, noun string) string {
		if n == 1 {
			return "1 " + noun
		}
		return fmt.Sprintf("%d %ss", n, noun)
	}
	then := t("; ", "。")
	list := func(items []string) string { return strings.Join(items, t(", ", "、")) }
	paren := func(parts ...string) string {
		return t(" (", "（") + strings.Join(parts, then) + t(")", "）")
	}
	date := longDate(chromeDate, ja)
	keyNotLookedUp := t("could not be looked up", "調べられなかった")
	// English: the longest label and two spaces. Japanese: the width v0.1.1 used.
	labelWidth := 27
	if ja {
		labelWidth = 22
	}

	return &catalog{
		lang:  t(langEN, langJA),
		then:  then,
		and:   t(" and ", " と "),
		list:  list,
		paren: paren,

		usage: t(`Usage: pqc-litmus [options] address...

Checks a site's certificate and key exchange, and says whether the change with a set date
applies (Chrome plans to stop trusting certificate authorities that use P-256 keys from
`+date+`).

  pqc-litmus example.com www.example.co.jp
  pqc-litmus -f domains.txt --markdown
  pqc-litmus -f domains.txt --markdown --save-json report.json

Write a site's address as example.com or https://example.com/.

Options:
  -f, --file PATH     File with one site address per line (anything after # is not read)
  --json              Print JSON
  --markdown          Print a Markdown table
  --save-json PATH    Save the JSON to a file, apart from what is printed
  --timeout SECONDS   Time to wait for each site (default 20)
  --strict            Exit with code 2 if at least one site is affected
  --lang en|ja        Language of the output (default: Japanese if the locale is Japanese, otherwise English)
  --version           Print the version

Routes other than the web certificate (none of them has a deadline with a set date):
  --dns               Check the DNSSEC signature algorithm, the CAA setting and the HTTPS record
  --mail              Check the certificate and key exchange of the servers that receive mail (MX), on port 25
  --ssh               Check the key exchange the SSH server offers, and its host keys
  --http3             Check the HTTP/3 key exchange
  --keys              Check the signing keys the site publishes (JWKS)
  --all               Same as --dns --mail --ssh --http3 --keys together
  --starttls PROTO    Connect to the given address as a mail server with STARTTLS and check it (smtp, imap, pop3)
  --ssh-port PORT     SSH port (default 22)
  --doh URL           DNS over HTTPS server to use for DNS lookups (default `+dohDefault+`)
  --ct                Look up the certificate issuance records (CT logs) of the given domain on crt.sh, and list the names and certificate authorities
  --names-only        With --ct, print only the names found, one per line
`, `使い方: pqc-litmus [指定] サイトのアドレス...

サイトの証明書と鍵交換を調べて、日付の決まった変更（Chrome が `+date+`から、
P-256 の鍵を使う認証局を信頼しない予定）に当てはまるかを出す。

  pqc-litmus example.com www.example.co.jp
  pqc-litmus -f domains.txt --markdown
  pqc-litmus -f domains.txt --markdown --save-json report.json

アドレスは example.com や https://example.com/ の形で渡す。

指定:
  -f, --file PATH     サイトのアドレスを 1 行に 1 つ書いたファイル（# より後ろは読まない）
  --json              JSON で出す
  --markdown          Markdown の表で出す
  --save-json PATH    画面に出すのとは別に、JSON をファイルに保存する
  --timeout 秒        1 サイトあたりの待ち時間（既定は 20）
  --strict            当てはまるサイトが 1 つでもあれば、終了コードを 2 にする
  --lang en|ja        出力の言語（既定は、ロケールが日本語なら日本語、ほかは英語）
  --version           バージョンを出す

Web の証明書のほかの経路（どれにも、日付の決まった期限はない）:
  --dns               DNSSEC の署名の方式、CAA の指定、HTTPS レコードを調べる
  --mail              メールを受けるサーバー（MX）の証明書と鍵交換を、25番ポートで調べる
  --ssh               SSH のサーバーが申し出ている鍵交換と、サーバーの鍵を調べる
  --http3             HTTP/3 の鍵交換を調べる
  --keys              サイトが公開している署名用の鍵（JWKS）を調べる
  --all               --dns --mail --ssh --http3 --keys をまとめて指定する
  --starttls 種類     渡したアドレスを、メールのサーバーとして STARTTLS でつないで調べる（smtp、imap、pop3）
  --ssh-port PORT     SSH のポート（既定は 22）
  --doh URL           DNS を引くのに使う DNS over HTTPS のサーバー（既定は `+dohDefault+`）
  --ct                渡したドメインの証明書の発行記録（CT ログ）を crt.sh で引いて、名前と認証局を一覧にする
  --names-only        --ct のときに、見つかった名前だけを 1 行に 1 つ出す
`),
		seeHelp:          t("Run pqc-litmus --help to see the usage.", "使い方は pqc-litmus --help で見られます。"),
		unknownOption:    t("unknown option", "知らない指定です"),
		needsValue:       t("a value is required", "値が要ります"),
		badOptions:       t("could not read the options", "指定を読めませんでした"),
		starttlsValue:    t("--starttls takes one of smtp, imap, pop3", "--starttls には smtp、imap、pop3 のどれかを渡してください"),
		namesOnlyNeedsCT: t("--names-only is used together with --ct", "--names-only は --ct と一緒に使います"),
		ctAlone:          t("--ct cannot be used together with the options for other routes", "--ct は、ほかの経路の指定と一緒には使えません"),
		dohValue:         t("--doh takes a URL that starts with https://", "--doh には https:// で始まる URL を渡してください"),
		sshPortValue:     t("--ssh-port takes a number from 1 to 65535", "--ssh-port には 1 から 65535 の数を渡してください"),
		langValue:        t("--lang takes en or ja", "--lang には en か ja を渡してください"),
		noAddress:        t("pass a site's address", "サイトのアドレスを渡してください"),
		cannotReadFile:   t("could not read the file", "ファイルを読めませんでした"),
		cannotSaveJSON:   t("could not save the JSON", "JSON を保存できませんでした"),

		noConnection: t("could not connect", "つながりませんでした"),
		noReply:      t("no reply in time", "時間内に返事がありませんでした"),
		badCert:      t("could not read the certificate", "証明書を読み取れませんでした"),
		badAddress:   t("could not be read as an address", "アドレスとして読めませんでした"),
		dnsFailed:    t("DNS lookup failed", "DNS を引けませんでした"),
		noSuchName:   t("this name is not in DNS", "この名前は DNS にありません"),
		notSSH:       t("the reply was not from an SSH server", "SSH のサーバーの返事ではありませんでした"),
		mailBlocked: t("could not connect; port 25 is sometimes blocked on the way out of home and office networks",
			"つながりませんでした。25番ポートは、家庭や会社の回線では出口でふさがれていることがあります"),
		noMailDomain: t("could not find the mail domain", "メールのドメインを見つけられませんでした"),
		noMX: func(domain string) string {
			return f("no server that receives mail is registered (%s has no MX)",
				"メールを受けるサーバーが登録されていません（%s に MX がない）", domain)
		},
		nullMX: func(domain string) string {
			return f(`set up not to receive mail (the MX of %s is ".")`,
				"メールを受けない設定になっています（%s の MX が「.」）", domain)
		},
		badServerName: t("could not read the server name", "サーバーの名前を読めませんでした"),
		ctNoReply:     t("no reply from crt.sh", "crt.sh から返事がありませんでした"),
		ctNoAnswer: func(status int) string {
			return f("crt.sh returned HTTP %d instead of an answer", "crt.sh が答えを返しませんでした（HTTP %d）", status)
		},
		tryLater: t("wait a while and try again", "時間をおいて、もう一度試してください"),

		unknown:        t("unknown", "わからない"),
		ecUnknown:      t("elliptic curve (curve unknown)", "楕円曲線（種類はわからない）"),
		rsaBits:        func(bits int) string { return f("RSA %d-bit", "RSA %d ビット", bits) },
		algorithm:      func(number int) string { return f("algorithm %d", "方式 %d", number) },
		keyNotLookedUp: keyNotLookedUp,
		notChecked:     t("could not be checked", "確かめられませんでした"),
		notFound:       t("none found", "見つかりませんでした"),
		noDeadline:     t("no deadline", "期限なし"),
		noDeadlineSet:  t("no deadline is set", "期限は決まっていない"),
		classical:      t("classical", "従来の方式"),
		inferred:       t("inferred from the signature", "署名から推定"),
		keyIs:          func(key string) string { return f("key: %s", "鍵は %s", key) },
		p256Above: func(names string) string {
			return f("the P-256 key belongs to a certificate authority above it: %s", "P-256 の鍵を使っているのは上位の認証局：%s", names)
		},
		p256AboveOther: func(names string) string {
			return f("a CA above it has a P-256 key: %s", "上位の認証局（%s）の鍵が P-256", names)
		},
		warningFromDate: t("if the certificate stays as it is, Chrome will show a warning page from "+date, "証明書がこのままなら、"+date+"から Chrome で警告画面が出る"),
		leafAdvice:      t("Chrome strongly recommends moving away from it", "Chrome は移すことを強く勧めている"),
		kexAdvice:       t("Chrome and Mozilla recommend X25519MLKEM768", "Chrome と Mozilla は X25519MLKEM768 を勧めている"),
		verdict: map[string]string{
			"hit":     t("affected", "当てはまる"),
			"clear":   t("not affected", "当てはまらない"),
			"unknown": t("unknown", "わからない"),
		},
		notWebCert: t("not a web certificate", "Web の証明書ではない"),

		labelWidth:  labelWidth,
		site:        t("Site", "サイト"),
		issuer:      t("Issuing CA", "証明書を出した認証局"),
		issuerKey:   t("That CA's key", "その認証局の鍵"),
		leafKey:     t("Server certificate key", "サーバー証明書の鍵"),
		kex:         t("Key exchange", "鍵交換"),
		expires:     t("Certificate expires", "証明書の有効期限"),
		change:      t(date+" change", date+"の変更"),
		dnssec:      t("DNSSEC signatures", "DNSSEC の署名"),
		caa:         t("CAA setting", "CAA の指定"),
		httpsRecord: t("HTTPS record", "HTTPS レコード"),
		http3Kex:    t("HTTP/3 key exchange", "HTTP/3 の鍵交換"),
		signingKeys: t("Published signing keys", "公開している署名用の鍵"),
		sshKex:      t("SSH key exchange", "SSH の鍵交換"),
		sshHostKeys: t("SSH host keys", "SSH のサーバーの鍵"),
		mailServers: t("Servers that receive mail", "メールを受けるサーバー"),
		mailSection: t("Mail", "メール"),
		checkedWith: func(tool string) string { return f("Checked with: %s", "使ったもの：%s", tool) },
		checkedAt: func(at, tool string) string {
			return f("Checked at: %s. Checked with: %s", "確かめた日時：%s　使ったもの：%s", at, tool)
		},
		nameError: func(name, reason string) string { return f("%s: %s", "%s：%s", name, reason) },

		dnssecUnused:   t("not used", "使っていない"),
		dnssecNoAlg:    t("used (algorithm unknown)", "使っている（方式はわからない）"),
		parentZone:     t("parent domain ", "上位の "),
		zoneAlg:        func(zone, algorithms string) string { return f("%s uses %s", "%s は %s", zone, algorithms) },
		p256Signatures: t("no deadline is set for P-256 signatures", "P-256 の署名に、期限は決まっていない"),
		caaNone:        t("not set", "指定なし"),
		caaNoIssue:     t("issuance not allowed", "発行を許していない"),
		caaWildcard: func(values string) string {
			return f("wildcard certificates: %s", "ワイルドカードの証明書は %s", values)
		},
		caaSetOn:  func(name string) string { return f("set on %s", "%s の指定", name) },
		httpsNone: t("none", "なし"),
		httpsH3:   t("advertises HTTP/3", "HTTP/3 を案内している"),
		httpsNoH3: t("present (does not advertise HTTP/3)", "あり（HTTP/3 の案内はない）"),
		http3: map[string]string{
			"pq": "X25519MLKEM768",
			"classical": t("classical only (X25519MLKEM768 is not negotiated; no deadline is set)",
				"従来の方式だけ（X25519MLKEM768 にはならない。期限は決まっていない）"),
			"none":   t("no reply over HTTP/3", "HTTP/3 では返事がない"),
			"failed": t("could not connect over HTTP/3", "HTTP/3 ではつながらなかった"),
		},
		keyCount: func(label string, n int) string {
			// Japanese puts a space after a name that ends in a Latin letter or a digit.
			space := ""
			if label == "" || label[len(label)-1] < 128 {
				space = " "
			}
			return t(count(n, label+" key"), fmt.Sprintf("%s%sが %d 本", label, space, n))
		},
		p256Keys:       t("no deadline is set for P-256 keys", "P-256 の鍵に、期限は決まっていない"),
		sshOffersPQ:    t("offers a post-quantum hybrid", "耐量子暗号との組み合わせを申し出ている"),
		sshOffersNoPQ:  t("offers classical only", "従来の方式だけを申し出ている"),
		mailFor:        func(domain string) string { return f("mail for %s", "%s あてのメール", domain) },
		mailShownUnder: func(host string) string { return f("shown under %s", "%s のところに出した", host) },
		mailServerCount: func(n int) string {
			return t(count(n, "server"), fmt.Sprintf("サーバーは %d つ", n))
		},
		mailCheckedTop: func(n int) string {
			return f("checked the %d with the highest priority", "優先度の高い %d つを確かめた", n)
		},

		onlyDated: t("A date is set only where the certificate authority that issued the web certificate has a P-256 key. "+
			"No deadline is set for P-256 in other places or for classical key exchange.",
			"日付が決まっているのは、Web の証明書を出した認証局の鍵が P-256 の場合だけです。"+
				"ほかの場所の P-256 と、従来の方式の鍵交換には、期限が決まっていません。"),
		sshNote: t("The SSH lists show the methods the server offers. Which one is actually used also depends on the client that connects.",
			"SSH の一覧は、サーバーが申し出ている方式です。実際にどれを使うかは、つなぐ側との組み合わせで決まります。"),
		dnsAsked: func(doh string) string {
			return f("DNS queries were sent to %s.", "DNS は %s に問い合わせました。", doh)
		},

		ctTitle: func(domain string) string {
			return f("Certificate issuance records for %s (certificates on crt.sh that have not expired)",
				"%s の証明書の発行記録（crt.sh にある、有効期限内の証明書）", domain)
		},
		ctNamesHead: t("Names and issuing CAs", "名前と、証明書を出した認証局"),
		ctKeysHead:  t("Certificate authority keys (inferred from the signatures on the certificates)", "認証局の鍵（証明書に付いた署名から推定）"),
		ctCertCount: func(n int) string { return t(count(n, "certificate"), fmt.Sprintf("%d 枚", n)) },
		ctRecordsNote: t("What is listed here is the record of issuance. To check the certificates that are on the servers now, pass the names one by one.",
			"ここに出るのは発行の記録です。いまサーバーに入っている証明書は、名前を 1 つずつ渡して確かめてください。"),
		ctMissingNote: t(`"`+keyNotLookedUp+`" marks a certificate authority for which crt.sh did not return a certificate. Wait a while and try again.`,
			"「"+keyNotLookedUp+"」は、crt.sh が証明書を返さなかった認証局です。時間をおいて、もう一度試してください。"),
		ctName:        t("Name", "名前"),
		ctCA:          t("Certificate authority", "認証局"),
		ctKeyInferred: t("Key (inferred from the signature)", "鍵（署名から推定）"),
		ctCerts:       t("Certificates", "枚数"),
	}
}
