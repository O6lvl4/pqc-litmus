package main

// Tests of the language choice and of the English output.
//
// TestMain makes Japanese the language of all the other tests. The Japanese output is what
// v0.1.1 printed and has to stay byte for byte, so the assertions that were there before
// English was added keep guarding it. A test that wants English switches with useLang or
// passes --lang en to run.

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"
	"unsafe"
)

func TestMain(m *testing.M) {
	// run reads the environment, so a test that calls run without --lang gets Japanese as well.
	os.Setenv("LC_ALL", "ja_JP.UTF-8")
	msg = newCatalog(langJA)
	os.Exit(m.Run())
}

// useLang switches the language for one test and puts the old one back when the test ends.
func useLang(t *testing.T, lang string) {
	t.Helper()
	old := msg
	msg = newCatalog(lang)
	t.Cleanup(func() { msg = old })
}

// runCLI calls run the way main does. run chooses the language itself, so the one the
// other tests rely on is put back afterwards.
func runCLI(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	old := msg
	t.Cleanup(func() { msg = old })
	var out, errOut bytes.Buffer
	code = run(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func closedPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func isASCII(text string) bool {
	return strings.IndexFunc(text, func(r rune) bool { return r > 127 }) < 0
}

const englishTool = "pqc-litmus v0.2.0 (Go 1.27.4)"

// The tool label of a test binary has no version, or the one of the module it was built from.
var (
	englishToolRE  = regexp.MustCompile(`^pqc-litmus( v\S+)? \(Go \S+\)$`)
	japaneseToolRE = regexp.MustCompile(`^pqc-litmus( v\S+)?（Go \S+）$`)
)

func TestLanguageIsChosenFromFlagThenEnvironmentThenSystem(t *testing.T) {
	type env map[string]string
	for _, c := range []struct {
		name   string
		flag   string
		env    env
		system string
		want   string
	}{
		{"nothing says anything", "", nil, "", langEN},
		{"--lang ja", "ja", nil, "", langJA},
		{"--lang in upper case", "EN", env{"LANG": "ja_JP.UTF-8"}, "ja-JP", langEN},
		{"--lang with a region", "en-US", env{"LC_ALL": "ja_JP.UTF-8"}, "ja-JP", langEN},
		{"--lang written as a locale", "ja_JP.UTF-8", env{"LC_ALL": "en_US.UTF-8", "LANG": "en_US.UTF-8"}, "en-US", langJA},
		{"LANG", "", env{"LANG": "ja_JP.UTF-8"}, "", langJA},
		{"LANG without a region", "", env{"LANG": "ja"}, "", langJA},
		{"LANG in another encoding", "", env{"LANG": "ja_JP.eucJP"}, "", langJA},
		{"LC_MESSAGES comes before LANG", "", env{"LC_MESSAGES": "ja_JP.UTF-8", "LANG": "en_US.UTF-8"}, "", langJA},
		{"LC_ALL comes before the others", "", env{"LC_ALL": "en_US.UTF-8", "LC_MESSAGES": "ja_JP.UTF-8", "LANG": "ja_JP.UTF-8"}, "", langEN},
		{"LC_ALL=C hides a Japanese LANG", "", env{"LC_ALL": "C", "LANG": "ja_JP.UTF-8"}, "ja-JP", langEN},
		{"POSIX", "", env{"LANG": "POSIX"}, "ja-JP", langEN},
		{"a language that is neither", "", env{"LANG": "fr_FR.UTF-8"}, "ja-JP", langEN},
		{"an empty LC_ALL is passed over", "", env{"LC_ALL": "", "LC_MESSAGES": "", "LANG": "ja_JP.UTF-8"}, "", langJA},
		{"the environment comes before the system", "", env{"LANG": "en_US.UTF-8"}, "ja-JP", langEN},
		{"Japanese Windows", "", nil, "ja-JP", langJA},
		{"English Windows", "", nil, "en-US", langEN},
		{"a --lang it does not know leaves it to the environment", "fr", env{"LANG": "ja_JP.UTF-8"}, "", langJA},
		{"a --lang it does not know, and nothing else", "fr", nil, "", langEN},
	} {
		asked := false
		got := chooseLang(c.flag, func(name string) string { return c.env[name] }, func() string {
			asked = true
			return c.system
		})
		if got != c.want {
			t.Errorf("%s: chooseLang = %q, want %q", c.name, got, c.want)
		}
		// The system is asked only when neither --lang nor the environment decides.
		if wantAsked := langOf(c.flag) == "" && len(c.env) == 0; asked != wantAsked {
			t.Errorf("%s: system locale asked = %v, want %v", c.name, asked, wantAsked)
		}
	}

	for name, want := range map[string]string{
		"ja": langJA, "JA": langJA, "Ja-JP": langJA, "ja_JP.UTF-8": langJA, "japanese": langJA,
		"en": langEN, "EN": langEN, "en-US": langEN, "en_GB.UTF-8": langEN, "English": langEN,
		"": "", "e": "", "j": "", "fr": "", "C": "", "POSIX": "", "zh-CN": "", "日本語": "",
	} {
		if got := langOf(name); got != want {
			t.Errorf("langOf(%q) = %q, want %q", name, got, want)
		}
	}

	for _, c := range []struct{ args, want string }{
		{"--lang ja x.example", "ja"},
		{"x.example --json --lang=en-US", "en-US"},
		{"-lang EN x.example", "EN"},
		{"--lang ja --lang en x.example", "en"}, // the last one counts, as in the flag package
		{"x.example -- --lang ja", ""},          // after "--" it is an address
		{"x.example", ""},
		{"x.example --lang", ""},
	} {
		if got := langArg(strings.Fields(c.args)); got != c.want {
			t.Errorf("langArg(%q) = %q, want %q", c.args, got, c.want)
		}
	}
}

// catalogTexts collects every text a catalog can give, by field name. The formatting funcs
// are called with sample values. The fields are unexported, so the funcs are reached
// through their address.
func catalogTexts(t *testing.T, c *catalog) map[string]string {
	t.Helper()
	texts := map[string]string{}
	v := reflect.ValueOf(c).Elem()
	for i := range v.NumField() {
		name, field := v.Type().Field(i).Name, v.Field(i)
		switch field.Kind() {
		case reflect.String:
			texts[name] = field.String()
		case reflect.Int:
			texts[name] = fmt.Sprint(field.Int())
			if field.Int() == 0 {
				texts[name] = ""
			}
		case reflect.Map:
			texts[name] = ""
			for it := field.MapRange(); it.Next(); {
				texts[name+"."+it.Key().String()] = it.Value().String()
				texts[name] = "set"
			}
		case reflect.Func:
			if field.IsNil() {
				texts[name] = ""
				continue
			}
			fn := reflect.NewAt(field.Type(), unsafe.Pointer(field.UnsafeAddr())).Elem()
			var in []reflect.Value
			for p := range fn.Type().NumIn() {
				switch kind := fn.Type().In(p).Kind(); {
				case kind == reflect.Int:
					in = append(in, reflect.ValueOf(2))
				case kind == reflect.String:
					in = append(in, reflect.ValueOf("x.example"))
				case fn.Type().IsVariadic():
					in = append(in, reflect.ValueOf("a"), reflect.ValueOf("b"))
				default:
					in = append(in, reflect.ValueOf([]string{"a", "b"}))
				}
			}
			texts[name] = fn.Call(in)[0].String()
		default:
			t.Fatalf("catalog.%s has a kind this test does not know: %s", name, field.Kind())
		}
	}
	return texts
}

func TestEveryMessageExistsInBothLanguages(t *testing.T) {
	english, japanese := catalogTexts(t, newCatalog(langEN)), catalogTexts(t, newCatalog(langJA))
	for name, text := range english {
		if text == "" || japanese[name] == "" {
			t.Errorf("%s is empty: English %q, Japanese %q", name, text, japanese[name])
		}
		if !isASCII(text) {
			t.Errorf("the English %s has a character outside ASCII: %q", name, text)
		}
	}
	if len(english) != len(japanese) {
		t.Errorf("%d English texts, %d Japanese texts", len(english), len(japanese))
	}
	// The codes are what the JSON carries. Their words must exist for each of them.
	for _, code := range []string{"hit", "clear", "unknown"} {
		if english["verdict."+code] == "" {
			t.Errorf("no words for the verdict %s", code)
		}
	}

	// Both usage texts list the same options in the same order.
	options := regexp.MustCompile(`(?m)^  (-f, --file|--[a-z0-9-]+)`)
	en, ja := options.FindAllString(english["usage"], -1), options.FindAllString(japanese["usage"], -1)
	if len(en) != 19 || !reflect.DeepEqual(en, ja) {
		t.Errorf("options in the usage texts:\nEnglish  %q\nJapanese %q", en, ja)
	}
	for _, want := range []string{"Usage: pqc-litmus [options] address...\n", "from\nMarch 15, 2027).\n", "  --lang en|ja        ", "(default " + dohDefault + ")"} {
		if !strings.Contains(english["usage"], want) {
			t.Errorf("the English usage does not have %q", want)
		}
	}
	for _, want := range []string{"Chrome が 2027年3月15日から、\n", "  --lang en|ja        "} {
		if !strings.Contains(japanese["usage"], want) {
			t.Errorf("the Japanese usage does not have %q", want)
		}
	}
}

func TestEnglishLabelsStartTheValuesInOneColumn(t *testing.T) {
	useLang(t, langEN)
	for _, text := range []string{msg.issuer, msg.change, msg.leafKey, msg.kex, msg.expires, msg.dnssec, msg.caa,
		msg.httpsRecord, msg.http3Kex, msg.signingKeys, msg.sshKex, msg.sshHostKeys, msg.mailServers} {
		got := label(text, 2)
		if len(got) != 2+msg.labelWidth || strings.TrimRight(got, " ") != "  "+text || !strings.HasSuffix(got, "  ") {
			t.Errorf("label(%q) = %q: the value would not start in column %d, after two spaces or more", text, got, 2+msg.labelWidth)
		}
	}
	equal(t, label("Key exchange", 2), "  Key exchange               ")
	equal(t, label("Servers that receive mail", 2), "  Servers that receive mail  ")
	equal(t, label("Key exchange", 6), "      Key exchange               ")
}

const englishBaseText = `example.com
  Issuing CA                 Cloudflare TLS Issuing ECC CA 3 (key: P-256)
  March 15, 2027 change      affected; if the certificate stays as it is, Chrome will show a warning page from March 15, 2027
  Server certificate key     P-256 (no deadline; Chrome strongly recommends moving away from it)
  Key exchange               X25519MLKEM768
  Certificate expires        2027-02-22
`

const englishNotes = "A date is set only where the certificate authority that issued the web certificate has a P-256 key. " +
	"No deadline is set for P-256 in other places or for classical key exchange.\n" +
	"The SSH lists show the methods the server offers. Which one is actually used also depends on the client that connects.\n" +
	"DNS queries were sent to https://cloudflare-dns.com/dns-query.\n"

// The English counterpart of TestOtherRoutesFollowTheSite, with every route in it.
func TestEnglishOutputOfEveryRoute(t *testing.T) {
	useLang(t, langEN)
	site := exampleSite(t)
	signed := true
	site.DNS = &DNSResult{
		DNSSEC: DNSSEC{Signed: &signed, Validated: true, Zones: []Zone{
			{Zone: "example.com", Algs: []int{13}, Label: dnssecAlgLabel(13), P256: true},
			{Zone: "com", Algs: []int{8, 99}, Label: dnssecAlgLabel(8) + msg.and + dnssecAlgLabel(99)}}},
		CAA:   CAA{Name: "example.com", Issue: []string{";"}, IssueWild: []string{"pki.goog", "letsencrypt.org"}},
		HTTPS: HTTPSRecord{Present: true, ALPN: []string{"h3", "h2"}, H3: true},
	}
	site.HTTP3 = &HTTP3Result{Status: "classical"}
	keys, _ := parseJWKS(jwks)
	site.Keys = &KeysResult{Found: true, P256: true, Sources: []KeySource{{URL: "https://example.com/.well-known/jwks.json", Keys: keys}}}
	site.SSH = &SSHResult{Port: 22, Banner: "SSH-2.0-x"}
	judgeSSH(site.SSH, githubKex, githubHostKey)
	priority := 10
	mx := exampleSite(t)
	mx.Host, mx.Port, mx.StartTLS, mx.Priority = "mx1.example.com", 25, "smtp", &priority
	site.Mail = &MailResult{Domain: "example.com", Total: 5, Servers: []*Site{mx, emptySite("mx2.example.com", 25, msg.mailBlocked)}}
	report := reportOf(site)
	report.Tool, report.Routes, report.DoH = englishTool, []string{"dns", "mail", "ssh", "http3", "keys"}, dohDefault

	equal(t, sprint(printText, report), englishBaseText+
		"  DNSSEC signatures          example.com uses P-256 (algorithm 13), parent domain com uses RSA (algorithm 8) and algorithm 99; no deadline is set for P-256 signatures\n"+
		"  CAA setting                issuance not allowed; wildcard certificates: pki.goog, letsencrypt.org (set on example.com)\n"+
		"  HTTPS record               advertises HTTP/3 (alpn=h3,h2)\n"+
		"  HTTP/3 key exchange        classical only (X25519MLKEM768 is not negotiated; no deadline is set)\n"+
		"  Published signing keys     2 P-256 keys, 1 RSA 2048-bit key, 1 Ed25519 key (https://example.com/.well-known/jwks.json); no deadline is set for P-256 keys\n"+
		"  SSH key exchange           offers a post-quantum hybrid (mlkem768x25519-sha256, sntrup761x25519-sha512)\n"+
		"  SSH host keys              ssh-ed25519, ecdsa-sha2-nistp256 (P-256; no deadline is set), rsa-sha2-512\n"+
		"  Servers that receive mail  mail for example.com (5 servers; checked the 2 with the highest priority)\n"+
		"    mx1.example.com\n"+
		"      Issuing CA                 Cloudflare TLS Issuing ECC CA 3 (key: P-256; no deadline is set)\n"+
		"      Server certificate key     P-256 (no deadline is set)\n"+
		"      Key exchange               X25519MLKEM768\n"+
		"      Certificate expires        2027-02-22\n"+
		"    mx2.example.com\n"+
		"      could not be checked (could not connect; port 25 is sometimes blocked on the way out of home and office networks)\n"+
		"\nChecked with: "+englishTool+"\n"+englishNotes)

	equal(t, sprint(printMarkdown, report), ""+
		"| Site | Issuing CA | That CA's key | Server certificate key | Key exchange | March 15, 2027 change |\n"+
		"| --- | --- | --- | --- | --- | --- |\n"+
		"| example.com | Cloudflare TLS Issuing ECC CA 3 | P-256 | P-256 | X25519MLKEM768 | affected |\n"+
		"\nDNS\n\n"+
		"| Site | DNSSEC signatures | CAA setting | HTTPS record |\n"+
		"| --- | --- | --- | --- |\n"+
		"| example.com | example.com uses P-256 (algorithm 13), parent domain com uses RSA (algorithm 8) and algorithm 99; no deadline is set for P-256 signatures |"+
		" issuance not allowed; wildcard certificates: pki.goog, letsencrypt.org (set on example.com) | advertises HTTP/3 (alpn=h3,h2) |\n"+
		"\nHTTP/3\n\n"+
		"| Site | HTTP/3 key exchange |\n"+
		"| --- | --- |\n"+
		"| example.com | classical only (X25519MLKEM768 is not negotiated; no deadline is set) |\n"+
		"\nPublished signing keys\n\n"+
		"| Site | Published signing keys |\n"+
		"| --- | --- |\n"+
		"| example.com | 2 P-256 keys, 1 RSA 2048-bit key, 1 Ed25519 key (https://example.com/.well-known/jwks.json); no deadline is set for P-256 keys |\n"+
		"\nSSH\n\n"+
		"| Site | SSH key exchange | SSH host keys |\n"+
		"| --- | --- | --- |\n"+
		"| example.com | offers a post-quantum hybrid (mlkem768x25519-sha256, sntrup761x25519-sha512) | ssh-ed25519, ecdsa-sha2-nistp256 (P-256; no deadline is set), rsa-sha2-512 |\n"+
		"\nMail\n\n"+
		"| Site | Servers that receive mail | Issuing CA | Server certificate key | Key exchange |\n"+
		"| --- | --- | --- | --- | --- |\n"+
		"| example.com | mx1.example.com | Cloudflare TLS Issuing ECC CA 3 (key: P-256; no deadline is set) | P-256 (no deadline is set) | X25519MLKEM768 |\n"+
		"| example.com | mx2.example.com | could not be checked (could not connect; port 25 is sometimes blocked on the way out of home and office networks) | | |\n"+
		"\nChecked at: 2026-12-06T00:00:00Z. Checked with: "+englishTool+"\n\n"+
		strings.TrimSuffix(strings.ReplaceAll(englishNotes, "\n", "\n\n"), "\n"))

	// The words that the report above does not reach.
	unsigned := false
	for _, c := range []struct{ got, want string }{
		{dnssecText(DNSSEC{Signed: &unsigned}), "not used"},
		{dnssecText(DNSSEC{Signed: &signed}), "used (algorithm unknown)"},
		{dnssecText(DNSSEC{Error: msg.dnsFailed}), "unknown (DNS lookup failed)"},
		{dnssecText(DNSSEC{Error: msg.noSuchName}), "unknown (this name is not in DNS)"},
		{caaText(CAA{}), "not set"},
		{caaText(CAA{Name: "example.com", Issue: []string{"a.example"}}), "a.example (set on example.com)"},
		{httpsRecordText(HTTPSRecord{}), "none"},
		{httpsRecordText(HTTPSRecord{Present: true}), "present (does not advertise HTTP/3)"},
		{keysText(&KeysResult{}), "none found"},
		{keysText(&KeysResult{Error: msg.noConnection}), "could not be checked (could not connect)"},
		{msg.http3["none"], "no reply over HTTP/3"},
		{msg.http3["failed"], "could not connect over HTTP/3"},
		{msg.http3["pq"], "X25519MLKEM768"},
		{mailHead(&MailResult{Domain: "example.com", Total: 1, Servers: []*Site{mx}}), "mail for example.com (1 server)"},
		{mailHead(&MailResult{Domain: "example.com", SameAs: "www.example.com"}), "mail for example.com (shown under www.example.com)"},
		{mailHead(&MailResult{Error: msg.noMX("example.com")}), "no server that receives mail is registered (example.com has no MX)"},
		{mailHead(&MailResult{Error: msg.nullMX("example.com")}), `set up not to receive mail (the MX of example.com is ".")`},
		{mailHead(&MailResult{Error: msg.noMailDomain}), "could not find the mail domain"},
		{msg.badServerName, "could not read the server name"},
		{msg.badCert, "could not read the certificate"},
		{keyLabel(nil), "unknown"},
		{keyLabel(&certKey{Type: "EC"}), "elliptic curve (curve unknown)"},
	} {
		if c.got != c.want {
			t.Errorf("got %q, want %q", c.got, c.want)
		}
	}
	classical := &SSHResult{}
	judgeSSH(classical, []string{"curve25519-sha256"}, nil)
	kex, hostKeys := sshTexts(classical)
	equal(t, [2]string{kex, hostKeys}, [2]string{"offers classical only (no deadline is set)", "unknown"})
	kex, hostKeys = sshTexts(&SSHResult{Error: msg.notSSH})
	equal(t, [2]string{kex, hostKeys}, [2]string{"could not be checked (the reply was not from an SSH server)", ""})
}

func TestEnglishOutputOfOtherTLSAndCT(t *testing.T) {
	useLang(t, langEN)
	// A mail server whose CA is fine but sits under a P-256 root, reached with a classical key exchange.
	root := newCert(t, "Old Root", "p256", nil, true)
	ca := newCert(t, "Mail CA", "p384", root, true)
	leaf := newCert(t, "mx.example.com", "p384", ca, false)
	mx := judgeSite("mx.example.com", 25, &tls.ConnectionState{Version: tls.VersionTLS12, CurveID: tls.X25519,
		PeerCertificates: []*x509.Certificate{leaf.cert, ca.cert}})
	mx.StartTLS = "smtp"
	report := reportOf(mx)
	report.Tool, report.Routes = englishTool, []string{"starttls"}
	equal(t, sprint(printText, report), ""+
		"mx.example.com:25\n"+
		"  Issuing CA                 Mail CA (key: P-384; a CA above it has a P-256 key: Old Root; no deadline is set)\n"+
		"  Server certificate key     P-384\n"+
		"  Key exchange               X25519 (classical; no deadline is set)\n"+
		"  Certificate expires        2027-02-22\n"+
		"\nChecked with: "+englishTool+"\n"+strings.SplitAfter(englishNotes, "\n")[0])
	if !strings.Contains(sprint(printMarkdown, report), "| X25519 | not a web certificate |\n") {
		t.Errorf("the table does not say that this is not a web certificate:\n%s", sprint(printMarkdown, report))
	}

	// The same chain on a web site: the date applies because of the CA above.
	mx.StartTLS, mx.Port = "", 443
	text := sprint(printText, reportOf(mx))
	for _, want := range []string{
		"  Issuing CA                 Mail CA (key: P-384)\n",
		"  March 15, 2027 change      affected; if the certificate stays as it is, Chrome will show a warning page from March 15, 2027" +
			" (the P-256 key belongs to a certificate authority above it: Old Root)\n",
		"  Key exchange               X25519 (no deadline; Chrome and Mozilla recommend X25519MLKEM768)\n",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("%q is missing:\n%s", want, text)
		}
	}
	// Only the server certificate was sent, so the CA's key is inferred. And a site that is not affected.
	alone := judgeSite("example.com", 443, &tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.X25519MLKEM768,
		PeerCertificates: []*x509.Certificate{leaf.cert}})
	text = sprint(printText, reportOf(alone, emptySite("x.example", 443, msg.noReply)))
	for _, want := range []string{
		"  Issuing CA                 Mail CA (key: P-384; inferred from the signature)\n",
		"  March 15, 2027 change      not affected\n",
		"x.example\n  could not be checked (no reply in time)\n",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("%q is missing:\n%s", want, text)
		}
	}

	report = reportOf()
	report.Tool = englishTool
	report.CT = &[]CTResult{
		{Domain: "example.co.jp",
			Names: []CTName{{Name: "example.co.jp", Issuers: []string{"E7", "R12"}}, {Name: "*.example.co.jp", Issuers: []string{"E7"}}},
			Issuers: []CTIssuer{{Name: "R12", Certs: 2, Key: "P-256", P256: true, Inferred: true},
				{Name: "E7", Certs: 1, Key: msg.keyNotLookedUp}}},
		{Domain: "example.org", Names: []CTName{}, Issuers: []CTIssuer{}},
		{Domain: "example.net", Names: []CTName{}, Issuers: []CTIssuer{}, Error: msg.ctNoAnswer(502) + msg.then + msg.tryLater},
	}
	equal(t, sprint(printCTText, report), ""+
		"Certificate issuance records for example.co.jp (certificates on crt.sh that have not expired)\n"+
		"  Names and issuing CAs\n"+
		"    example.co.jp  E7, R12\n"+
		"    *.example.co.jp  E7\n"+
		"  Certificate authority keys (inferred from the signatures on the certificates)\n"+
		"    R12  P-256 (no deadline is set)  2 certificates\n"+
		"    E7  could not be looked up  1 certificate\n"+
		"\n"+
		"Certificate issuance records for example.org (certificates on crt.sh that have not expired)\n"+
		"  none found\n"+
		"\n"+
		"Certificate issuance records for example.net (certificates on crt.sh that have not expired)\n"+
		"  could not be checked (crt.sh returned HTTP 502 instead of an answer; wait a while and try again)\n"+
		"\n"+
		"Checked with: "+englishTool+", crt.sh\n"+
		"What is listed here is the record of issuance. To check the certificates that are on the servers now, pass the names one by one.\n"+
		"\"could not be looked up\" marks a certificate authority for which crt.sh did not return a certificate. Wait a while and try again.\n")
	equal(t, sprint(printCTMarkdown, report), ""+
		"Certificate issuance records for example.co.jp (certificates on crt.sh that have not expired)\n\n"+
		"| Name | Issuing CA |\n"+
		"| --- | --- |\n"+
		"| example.co.jp | E7, R12 |\n"+
		"| \\*.example.co.jp | E7 |\n"+
		"\n"+
		"| Certificate authority | Key (inferred from the signature) | Certificates |\n"+
		"| --- | --- | --- |\n"+
		"| R12 | P-256 | 2 |\n"+
		"| E7 | could not be looked up | 1 |\n"+
		"\n"+
		"Certificate issuance records for example.org (certificates on crt.sh that have not expired)\n\n"+
		"none found\n\n"+
		"Certificate issuance records for example.net (certificates on crt.sh that have not expired)\n\n"+
		"could not be checked (crt.sh returned HTTP 502 instead of an answer; wait a while and try again)\n\n"+
		"Checked at: 2026-12-06T00:00:00Z. Checked with: "+englishTool+", crt.sh\n")
	silent := func(string, time.Duration, int64, string) (int, []byte, string) { return 0, nil, "could not connect" }
	equal(t, quietCT(silent).check("example.co.jp", time.Minute).Error, "no reply from crt.sh; wait a while and try again")
}

// The whole command in English against a server on this machine: text, Markdown and JSON.
func TestEnglishEndToEnd(t *testing.T) {
	root := newCert(t, "Test Root", "p384", nil, true)
	ca := newCert(t, "Test Issuing ECC CA", "p256", root, true)
	leaf := newCert(t, "example.com", "p256", ca, false)
	port := serveTLS(t, &tls.Config{Certificates: []tls.Certificate{chain(leaf, ca)}}, nil)
	site, down := fmt.Sprintf("127.0.0.1:%d", port), fmt.Sprintf("127.0.0.1:%d", closedPort(t))

	code, stdout, stderr := runCLI(t, "--lang", "en", "--timeout", "5", "--strict", site, down)
	lines := strings.SplitAfter(stdout, "\n")
	tool, found := strings.CutPrefix(strings.TrimSuffix(lines[max(0, len(lines)-2)], "\n"), "Checked with: ")
	if code != 2 || stderr != "" || !found || !englishToolRE.MatchString(tool) {
		t.Fatalf("exit code = %d, stderr = %q, last line = %q", code, stderr, lines[max(0, len(lines)-2)])
	}
	equal(t, stdout, site+"\n"+
		"  Issuing CA                 Test Issuing ECC CA (key: P-256)\n"+
		"  March 15, 2027 change      affected; if the certificate stays as it is, Chrome will show a warning page from March 15, 2027\n"+
		"  Server certificate key     P-256 (no deadline; Chrome strongly recommends moving away from it)\n"+
		"  Key exchange               X25519MLKEM768\n"+
		"  Certificate expires        2027-02-22\n"+
		"\n"+
		down+"\n"+
		"  could not be checked (could not connect)\n"+
		"\n"+
		"Checked with: "+tool+"\n")

	code, stdout, stderr = runCLI(t, "--markdown", "--lang=en", "--timeout", "5", site, down)
	if code != 0 || stderr != "" {
		t.Errorf("exit code = %d, stderr = %q", code, stderr)
	}
	want := regexp.QuoteMeta(""+
		"| Site | Issuing CA | That CA's key | Server certificate key | Key exchange | March 15, 2027 change |\n"+
		"| --- | --- | --- | --- | --- | --- |\n"+
		"| 127.0.0.1 | Test Issuing ECC CA | P-256 | P-256 | X25519MLKEM768 | affected |\n"+
		"| 127.0.0.1 | could not be checked (could not connect) | | | | |\n"+
		"\nChecked at: ") + `\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ` + regexp.QuoteMeta(". Checked with: "+tool+"\n")
	if !regexp.MustCompile("^" + want + "$").MatchString(stdout) {
		t.Errorf("Markdown:\n%s", stdout)
	}
}

func TestEnglishJSONChangesTheWordsAndNothingElse(t *testing.T) {
	ca := newCert(t, "RSA CA", "rsa", nil, true)
	leaf := newCert(t, "example.com", "rsa", ca, false)
	port := serveTLS(t, &tls.Config{Certificates: []tls.Certificate{chain(leaf, ca)}}, nil)
	args := []string{"--json", "--timeout", "5", fmt.Sprintf("127.0.0.1:%d", port), fmt.Sprintf("127.0.0.1:%d", closedPort(t)), "not_an_address"}

	code, english, stderr := runCLI(t, append([]string{"--lang", "en"}, args...)...)
	if code != 0 || stderr != "" || !isASCII(english) {
		t.Fatalf("exit code = %d, stderr = %q:\n%s", code, stderr, english)
	}
	var report Report
	if err := json.Unmarshal([]byte(english), &report); err != nil || len(report.Sites) != 3 {
		t.Fatalf("%v:\n%s", err, english)
	}
	if !englishToolRE.MatchString(report.Tool) {
		t.Errorf("tool = %q", report.Tool)
	}
	ok := report.Sites[0]
	if ok.Error != "" || ok.Issuer == nil || ok.Verdict != (Verdict{CA: "clear", Leaf: "clear", Kex: "ok"}) {
		t.Fatalf("site = %+v", ok)
	}
	equal(t, []string{ok.Issuer.Key, ok.Leaf.Key, ok.Chain[0].Key, ok.Chain[1].Key, ok.Kex.Name},
		[]string{"RSA 2048-bit", "RSA 2048-bit", "RSA 2048-bit", "RSA 2048-bit", "X25519MLKEM768"})
	equal(t, []string{report.Sites[1].Error, report.Sites[2].Error}, []string{"could not connect", "could not be read as an address"})

	// In Japanese the same run gives the same names in the same order. Only the words differ.
	_, japanese, _ := runCLI(t, append([]string{"--lang", "ja"}, args...)...)
	names := regexp.MustCompile(`"[a-z0-9_]+":`)
	equal(t, names.FindAllString(english, -1), names.FindAllString(japanese, -1))
	var reportJA Report
	if err := json.Unmarshal([]byte(japanese), &reportJA); err != nil || len(reportJA.Sites) != 3 {
		t.Fatalf("%v:\n%s", err, japanese)
	}
	if !japaneseToolRE.MatchString(reportJA.Tool) {
		t.Errorf("tool = %q", reportJA.Tool)
	}
	equal(t, []string{reportJA.Sites[0].Leaf.Key, reportJA.Sites[1].Error, reportJA.Sites[2].Error},
		[]string{"RSA 2048 ビット", "つながりませんでした", "アドレスとして読めませんでした"})
	equal(t, reportJA.Sites[0].Verdict, ok.Verdict)
}

func TestEnglishOptionErrors(t *testing.T) {
	useLang(t, langEN)
	for _, c := range []struct{ args, message string }{
		{"", "pass a site's address"},
		{"--names-only x.example", "--names-only is used together with --ct"},
		{"--ct --dns x.example", "--ct cannot be used together with the options for other routes"},
		{"--doh http://x x.example", "--doh takes a URL that starts with https://"},
		{"--ssh-port 0 x.example", "--ssh-port takes a number from 1 to 65535"},
		{"--starttls ftp x.example", "--starttls takes one of smtp, imap, pop3"},
		{"--openssl /usr/bin/openssl x.example", "unknown option (--openssl)"},
		{"-x x.example", "unknown option (-x)"},
		{"--timeout", "a value is required (--timeout)"},
		{"--timeout soon x.example", `could not read the options (invalid value "soon" for flag -timeout: parse error)`},
		{"--lang fr x.example", "--lang takes en or ja"},
		{"--lang= x.example", "--lang takes en or ja"},
		{"x.example --lang", "a value is required (--lang)"},
	} {
		_, err := parseArgs(strings.Fields(c.args))
		if err == nil || err.Error() != c.message {
			t.Errorf("%q: %v", c.args, err)
		}
	}
	for _, args := range []string{"--lang en x.example", "--lang=JA x.example", "x.example --lang ja_JP.UTF-8"} {
		if o, err := parseArgs(strings.Fields(args)); err != nil || !reflect.DeepEqual(o.hosts, []string{"x.example"}) {
			t.Errorf("%q: %v", args, err)
		}
	}

	// Through run: the exit code is 2, nothing goes to standard output, and --lang works wherever it stands.
	for _, c := range []struct {
		lcAll  string
		args   string
		stderr string
	}{
		{"ja_JP.UTF-8", "--lang en --bogus", "pqc-litmus: unknown option (--bogus)\nRun pqc-litmus --help to see the usage.\n"},
		{"ja_JP.UTF-8", "--bogus --lang en", "pqc-litmus: unknown option (--bogus)\nRun pqc-litmus --help to see the usage.\n"},
		{"C", "--bogus", "pqc-litmus: unknown option (--bogus)\nRun pqc-litmus --help to see the usage.\n"},
		{"C", "--bogus --lang ja", "pqc-litmus: 知らない指定です（--bogus）\n使い方は pqc-litmus --help で見られます。\n"},
		{"en_US.UTF-8", "--lang fr x.example", "pqc-litmus: --lang takes en or ja\nRun pqc-litmus --help to see the usage.\n"},
		{"ja_JP.UTF-8", "--lang fr x.example", "pqc-litmus: --lang には en か ja を渡してください\n使い方は pqc-litmus --help で見られます。\n"},
		{"C", "--names-only x.example", "pqc-litmus: --names-only is used together with --ct\nRun pqc-litmus --help to see the usage.\n"},
	} {
		t.Setenv("LC_ALL", c.lcAll)
		code, stdout, stderr := runCLI(t, strings.Fields(c.args)...)
		if code != 2 || stdout != "" || stderr != c.stderr {
			t.Errorf("LC_ALL=%s %q: exit code = %d, stdout = %q, stderr = %q", c.lcAll, c.args, code, stdout, stderr)
		}
	}

	t.Setenv("LC_ALL", "C")
	code, stdout, stderr := runCLI(t, "-f", "/nonexistent/list.txt")
	if code != 1 || stdout != "" || !strings.HasPrefix(stderr, "pqc-litmus: could not read the file (open /nonexistent/list.txt: ") {
		t.Errorf("a list file that does not exist: exit code = %d, stderr = %q", code, stderr)
	}
	if code, stdout, _ := runCLI(t, "--help"); code != 0 || stdout != newCatalog(langEN).usage {
		t.Errorf("--help: exit code = %d\n%s", code, stdout)
	}
	if code, stdout, _ := runCLI(t, "--help", "--lang", "ja"); code != 0 || stdout != newCatalog(langJA).usage {
		t.Errorf("--help --lang ja: exit code = %d\n%s", code, stdout)
	}
	if code, stdout, _ := runCLI(t, "--version"); code != 0 || !englishToolRE.MatchString(strings.TrimSuffix(stdout, "\n")) {
		t.Errorf("--version: exit code = %d, %q", code, stdout)
	}
	if code, stdout, _ := runCLI(t, "--version", "--lang", "ja"); code != 0 || !japaneseToolRE.MatchString(strings.TrimSuffix(stdout, "\n")) {
		t.Errorf("--version --lang ja: exit code = %d, %q", code, stdout)
	}
}
