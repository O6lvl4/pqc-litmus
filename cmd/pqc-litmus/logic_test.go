package main

// Tests of the reading, the judging and the output. Nothing connects to the outside.
// The DNS and HTTP answers are written here in the shape real servers returned them.
//
// These tests run in Japanese (see TestMain in lang_test.go). The Japanese texts they expect
// are what v0.1.1 printed, and that output must stay as it is. The English output has its
// own tests in lang_test.go.

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func rr(name string, rtype int, data string) map[string]any {
	return map[string]any{"name": name, "type": rtype, "TTL": 300, "data": data}
}

// answer builds the JSON a DoH server returns and reads it the way a real answer is read.
func answer(t *testing.T, fields map[string]any) *dohResponse {
	t.Helper()
	body, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	return parseDoH(body)
}

type dnsTable map[[2]string]map[string]any

// fakeDNS stands in for DoH and returns an answer for each (name, type).
// A query that is not in the table gets an empty answer.
func fakeDNS(t *testing.T, table dnsTable) (queryFunc, *[][2]string) {
	calls := &[][2]string{}
	return func(name, rtype string, do bool) *dohResponse {
		*calls = append(*calls, [2]string{name, rtype})
		if fields, ok := table[[2]string{name, rtype}]; ok {
			return answer(t, fields)
		}
		return answer(t, map[string]any{"Status": 0})
	}, calls
}

func noDNS(name, rtype string, do bool) *dohResponse { return nil }

func sprint(print func(io.Writer, *Report), report *Report) string {
	var out bytes.Buffer
	print(&out, report)
	return out.String()
}

const testTool = "pqc-litmus v0.1.0（Go 1.27）"

func reportOf(sites ...*Site) *Report {
	return &Report{CheckedAt: "2026-12-06T00:00:00Z", Tool: testTool, ToolCanPQ: true, ChromeDate: chromeDate, Sites: sites}
}

func equal(t *testing.T, got, want any) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Errorf("\ngot:  %#v\nwant: %#v", got, want)
	}
}

func TestDefaultPortFollowsTheProtocol(t *testing.T) {
	for _, c := range []struct {
		text        string
		defaultPort int
		host        string
		port        int
		ok          bool
	}{
		{"https://Example.com/path", 443, "example.com", 443, true},
		{"smtp.example.com", 25, "smtp.example.com", 25, true},
		{"smtp.example.com:587", 25, "smtp.example.com", 587, true},
		{"日本語.jp", 443, "xn--wgv71a119e.jp", 443, true},
		{"-oProxyCommand=x", 443, "", 0, false},
		{"example.com:70000", 443, "", 0, false},
		{"localhost", 443, "", 0, false},
	} {
		host, port, ok := parseHost(c.text, c.defaultPort)
		if host != c.host || port != c.port || ok != c.ok {
			t.Errorf("parseHost(%q) = %q, %d, %v", c.text, host, port, ok)
		}
	}
}

func TestLabelKeepsTheWidthOfTheExistingLines(t *testing.T) {
	equal(t, label("証明書を出した認証局", 2), "  証明書を出した認証局  ")
	equal(t, label("2027年3月15日の変更", 2), "  2027年3月15日の変更   ")
	equal(t, label("鍵交換", 2), "  鍵交換                ")
	equal(t, label("鍵交換", 6), "      鍵交換                ")
}

func TestSignedZoneAndItsParents(t *testing.T) {
	query, _ := fakeDNS(t, dnsTable{
		{"www.example.co.jp", "A"}: {"Status": 0, "AD": true, "Answer": []any{
			rr("www.example.co.jp", 1, "192.0.2.1"),
			rr("www.example.co.jp", 46, "A 13 4 300 1796621515 1796441515 34505 example.co.jp. 3+wz=="),
		}},
		{"example.co.jp", "DNSKEY"}: {"Status": 0, "Answer": []any{
			rr("example.co.jp", 48, "256 3 13 vBLL=="), rr("example.co.jp", 48, "257 3 13 tx8E=="),
		}},
		// co.jp is not a zone, so no DNSKEY comes back (the SOA of the zone above is in Authority)
		{"co.jp", "DNSKEY"}: {"Status": 0, "Authority": []any{rr("jp", 6, "z.dns.jp. root.dns.jp. 1 2 3 4 5")}},
		{"jp", "DNSKEY"}:    {"Status": 0, "Answer": []any{rr("jp", 48, "257 3 8 AwEA==")}},
	})
	d := checkDNSSEC(query, "www.example.co.jp")
	if d.Signed == nil || !*d.Signed || !d.Validated {
		t.Fatalf("signed = %v, validated = %v", d.Signed, d.Validated)
	}
	equal(t, d.Zones, []Zone{
		{Zone: "example.co.jp", Algs: []int{13}, Label: "P-256（方式 13）", P256: true},
		{Zone: "jp", Algs: []int{8}, Label: "RSA（方式 8）"},
	})
	equal(t, dnssecText(d), "example.co.jp は P-256（方式 13）、上位の jp は RSA（方式 8）。P-256 の署名に、期限は決まっていない")
}

func TestOtherResolverWritesNamesAndTypesDifferently(t *testing.T) {
	// dns.google returns the type in lower case and the name with a dot at the end
	query, _ := fakeDNS(t, dnsTable{{"example.com", "A"}: {"Status": 0, "AD": true, "Answer": []any{
		rr("example.com.", 1, "192.0.2.1"),
		rr("example.com.", 46, "a 8 2 300 1796621695 1796441695 34505 example.com. 0diZ"),
	}}})
	d := checkDNSSEC(query, "example.com")
	// For a zone whose DNSKEY could not be looked up, the algorithm of the signature on the answer is used
	equal(t, d.Zones, []Zone{{Zone: "example.com", Algs: []int{8}, Label: "RSA（方式 8）"}})
	equal(t, dnssecText(d), "example.com は RSA（方式 8）")
}

func TestUnsignedNames(t *testing.T) {
	query, _ := fakeDNS(t, dnsTable{
		{"www.github.com", "A"}: {"Status": 0, "AD": false, "Answer": []any{
			rr("www.github.com", 5, "github.com."), rr("github.com", 1, "192.0.2.1")}},
		// A name in an unsigned zone points to a name in a signed zone. That signature does not count.
		{"www.example.com", "A"}: {"Status": 0, "Answer": []any{
			rr("www.example.com", 5, "edge.example.net."),
			rr("edge.example.net", 1, "192.0.2.1"),
			rr("edge.example.net", 46, "A 13 3 300 1 2 3 example.net. sig"),
		}},
	})
	for _, host := range []string{"www.github.com", "www.example.com"} {
		d := checkDNSSEC(query, host)
		if d.Signed == nil || *d.Signed {
			t.Errorf("%s: signed = %v", host, d.Signed)
		}
		equal(t, dnssecText(d), "使っていない")
	}
}

func TestNameWithoutAddressUsesTheAuthoritySection(t *testing.T) {
	query, _ := fakeDNS(t, dnsTable{{"mail.example.com", "A"}: {"Status": 0, "Authority": []any{
		rr("example.com", 6, "ns. host. 1 2 3 4 5"),
		rr("example.com", 46, "SOA 14 2 300 1 2 3 example.com. sig"),
	}}})
	d := checkDNSSEC(query, "mail.example.com")
	if d.Signed == nil || !*d.Signed || d.Zones[0].Label != "P-384（方式 14）" {
		t.Errorf("signed = %v, zones = %+v", d.Signed, d.Zones)
	}
}

func TestMissingNameAndFailedLookup(t *testing.T) {
	gone, _ := fakeDNS(t, dnsTable{{"nope.example.invalid", "A"}: {"Status": 3, "Authority": []any{
		rr("", 46, "SOA 8 0 86400 1 2 3 . sig")}}})
	equal(t, checkDNSSEC(gone, "nope.example.invalid").Error, "この名前は DNS にありません")
	d := checkDNSSEC(noDNS, "example.com")
	if d.Signed != nil {
		t.Errorf("the lookup failed, yet signed = %v", *d.Signed)
	}
	equal(t, dnssecText(d), "わからない（DNS を引けませんでした）")
}

func TestUnknownAlgorithmIsShownByNumber(t *testing.T) {
	equal(t, dnssecAlgLabel(13), "P-256（方式 13）")
	equal(t, dnssecAlgLabel(99), "方式 99")
	if parseRRSIG("A x 2 300") != nil || parseDNSKEYAlg("257 3") != -1 {
		t.Error("read a record that should not be readable")
	}
}

func TestCAAClimbsToTheParentButNotToTheTLD(t *testing.T) {
	query, _ := fakeDNS(t, dnsTable{
		{"www.google.com", "CAA"}: {"Status": 0, "Authority": []any{rr("google.com", 6, "ns1. dns. 1 2 3 4 5")}},
		{"google.com", "CAA"}:     {"Status": 0, "Answer": []any{rr("google.com", 257, `0 issue "pki.goog"`)}},
	})
	c := checkCAA(query, "www.google.com")
	equal(t, c, CAA{Name: "google.com", Issue: []string{"pki.goog"}, IssueWild: []string{}})
	equal(t, caaText(c), "pki.goog（google.com の指定）")

	// The parameters after the CA's name are dropped. A wildcard setting that is the same is not said twice.
	same, _ := fakeDNS(t, dnsTable{{"example.com", "CAA"}: {"Status": 0, "Answer": []any{
		rr("example.com", 257, `0 issue "pki.goog; cansignhttpexchanges=yes"`),
		rr("example.com", 257, `0 issuewild "pki.goog"`)}}})
	c = checkCAA(same, "example.com")
	equal(t, [][]string{c.Issue, c.IssueWild}, [][]string{{"pki.goog"}, {"pki.goog"}})
	equal(t, caaText(c), "pki.goog（example.com の指定）")

	none, calls := fakeDNS(t, dnsTable{})
	equal(t, caaText(checkCAA(none, "www.example.co.jp")), "指定なし")
	equal(t, *calls, [][2]string{{"www.example.co.jp", "CAA"}, {"example.co.jp", "CAA"}, {"co.jp", "CAA"}})

	// A lookup that failed is not reported as "not set".
	equal(t, caaText(checkCAA(noDNS, "example.com")), "わからない（DNS を引けませんでした）")
}

func TestCAAValues(t *testing.T) {
	for _, c := range []struct {
		data, tag, value string
		ok               bool
	}{
		{`0 issuewild "letsencrypt.org; validationmethods=dns-01"`, "issuewild", "letsencrypt.org; validationmethods=dns-01", true},
		{`128 ISSUE ";"`, "issue", ";", true},
		// the hex form returned by a server that does not know the type
		{`\# 15 00 05 69 73 73 75 65 70 6b 69 2e 67 6f 6f 67`, "issue", "pki.goog", true},
		{"garbage", "", "", false},
	} {
		tag, value, ok := parseCAA(c.data)
		if tag != c.tag || value != c.value || ok != c.ok {
			t.Errorf("parseCAA(%q) = %q, %q, %v", c.data, tag, value, ok)
		}
	}
	c := CAA{Name: "example.com", Issue: []string{";"}, IssueWild: []string{"pki.goog"}}
	equal(t, caaText(c), "発行を許していない。ワイルドカードの証明書は pki.goog（example.com の指定）")
}

func TestHTTPSRecord(t *testing.T) {
	query, _ := fakeDNS(t, dnsTable{
		{"cloudflare.com", "HTTPS"}: {"Status": 0, "Answer": []any{
			rr("cloudflare.com", 65, "1 . alpn=h3,h2 ipv4hint=104.16.132.229 ipv6hint=2606:4700::6810:84e5")}},
		{"quoted.example", "HTTPS"}: {"Status": 0, "Answer": []any{rr("quoted.example", 65, `1 . alpn="h2"`)}},
	})
	h := checkHTTPSRecord(query, "cloudflare.com")
	equal(t, h, HTTPSRecord{Present: true, ALPN: []string{"h3", "h2"}, H3: true})
	equal(t, httpsRecordText(h), "HTTP/3 を案内している（alpn=h3,h2）")
	equal(t, httpsRecordText(checkHTTPSRecord(query, "quoted.example")), "あり（HTTP/3 の案内はない）")
	equal(t, httpsRecordText(checkHTTPSRecord(query, "example.org")), "なし")
}

func TestZoneApexIgnoresTheZoneACNAMEPointsTo(t *testing.T) {
	query, _ := fakeDNS(t, dnsTable{
		{"www.github.com", "SOA"}: {"Status": 0, "Answer": []any{
			rr("www.github.com", 5, "github.com."), rr("github.com", 6, "ns. host. 1 2 3 4 5")}},
		{"github.com", "SOA"}: {"Status": 0, "Answer": []any{rr("github.com", 6, "ns. host. 1 2 3 4 5")}},
		{"www.edge.example", "SOA"}: {"Status": 0, "Answer": []any{rr("www.edge.example", 5, "cdn.example.net.")},
			"Authority": []any{rr("example.net", 6, "ns. host. 1 2 3 4 5")}},
		{"edge.example", "SOA"}:      {"Status": 0, "Answer": []any{rr("edge.example", 6, "ns. host. 1 2 3 4 5")}},
		{"www.google.com", "SOA"}:    {"Status": 0, "Authority": []any{rr("google.com", 6, "ns1. dns. 1 2 3 4 5")}},
		{"www.example.co.jp", "SOA"}: {"Status": 3, "Authority": []any{rr("jp", 6, "z.dns.jp. root. 1 2 3 4 5")}},
	})
	equal(t, zoneApex(query, "www.github.com"), "github.com")
	equal(t, zoneApex(query, "www.edge.example"), "edge.example")
	equal(t, zoneApex(query, "www.google.com"), "google.com")
	equal(t, zoneApex(query, "www.example.co.jp"), "jp")
	equal(t, zoneApex(noDNS, "example.com"), "")
}

func TestMXIsSortedByPriority(t *testing.T) {
	query, _ := fakeDNS(t, dnsTable{{"gmail.com", "MX"}: {"Status": 0, "Answer": []any{
		rr("gmail.com", 15, "10 alt1.gmail-smtp-in.l.google.com."),
		rr("gmail.com", 15, "5 gmail-smtp-in.l.google.com."),
		rr("gmail.com", 15, "broken"),
	}}})
	mx, ok := lookupMX(query, "gmail.com")
	equal(t, mx, []mxRecord{{5, "gmail-smtp-in.l.google.com"}, {10, "alt1.gmail-smtp-in.l.google.com"}})
	if _, failed := lookupMX(noDNS, "gmail.com"); !ok || failed {
		t.Error("ok does not say whether the lookup worked")
	}
}

func mailTable(mx ...string) dnsTable {
	records := []any{}
	for _, data := range mx {
		records = append(records, rr("example.com", 15, data))
	}
	return dnsTable{
		{"www.example.com", "SOA"}: {"Status": 0, "Authority": []any{rr("example.com", 6, "ns. host. 1 2 3 4 5")}},
		{"example.com", "SOA"}:     {"Status": 0, "Answer": []any{rr("example.com", 6, "ns. host. 1 2 3 4 5")}},
		{"example.com", "MX"}:      {"Status": 0, "Answer": records},
	}
}

func TestBlockedPort25IsSaidPlainly(t *testing.T) {
	query, _ := fakeDNS(t, mailTable("10 mx1.example.com.", "20 mx2.example.com.", "30 mx3.example.com.",
		"40 mx4.example.com.", "5 -bad-.example.com."))
	blocked := mailChecker{
		connect: func(string, int, time.Duration) bool { return false },
		check:   func(string, int, time.Duration, string) *Site { t.Fatal("should not connect"); return nil },
	}
	seen := mailSeen{}
	m := blocked.checkMail(query, "www.example.com", 20*time.Second, seen)
	equal(t, []any{m.Domain, m.Total, m.Error}, []any{"example.com", 5, ""})
	// A name from DNS that does not look like a host name is not connected to
	var got [][3]any
	for _, s := range m.Servers {
		got = append(got, [3]any{s.Host, *s.Priority, s.Error})
	}
	equal(t, got, [][3]any{
		{"-bad-.example.com", 5, "サーバーの名前を読めませんでした"},
		{"mx1.example.com", 10, msg.mailBlocked},
		{"mx2.example.com", 20, msg.mailBlocked},
	})
	equal(t, mailHead(m), "example.com あてのメール（サーバーは 5 つ。優先度の高い 3 つを確かめた）")
	lines := strings.Join(extraLines(&Site{Mail: m}), "\n")
	if !strings.Contains(lines, "      確かめられませんでした（つながりませんでした。25番ポートは、家庭や会社の回線では出口でふさがれていることがあります）") {
		t.Errorf("the blocked port is not mentioned:\n%s", lines)
	}

	// A later site of the same domain does not make it connect again
	never := mailChecker{connect: func(string, int, time.Duration) bool { t.Fatal("connected again"); return false }}
	again := never.checkMail(query, "example.com", 20*time.Second, seen)
	equal(t, mailHead(again), "example.com あてのメール（www.example.com のところに出した）")
}

func TestDomainsWithoutMail(t *testing.T) {
	check := func(table dnsTable, host string) string {
		query, _ := fakeDNS(t, table)
		return defaultMailChecker.checkMail(query, host, 20*time.Second, mailSeen{}).Error
	}
	equal(t, check(mailTable("0 ."), "example.com"), "メールを受けない設定になっています（example.com の MX が「.」）")
	equal(t, check(mailTable(), "example.com"), "メールを受けるサーバーが登録されていません（example.com に MX がない）")
	tld := dnsTable{{"nope.example.jp", "SOA"}: {"Status": 3, "Authority": []any{rr("jp", 6, "z. root. 1 2 3 4 5")}}}
	equal(t, check(tld, "nope.example.jp"), "メールのドメインを見つけられませんでした")
}

func TestKexinitLists(t *testing.T) {
	kex, hostkey, ok := parseKexinit(kexinit(githubKex, githubHostKey, make([]byte, 30)))
	if !ok {
		t.Fatal("could not read it")
	}
	s := &SSHResult{}
	judgeSSH(s, kex, hostkey)
	equal(t, s.PQKex, []string{"mlkem768x25519-sha256", "sntrup761x25519-sha512"})
	if strings.Contains(strings.Join(s.Kex, ","), "kex-strict") || !s.P256HostKey { // markers that are not methods are left out
		t.Errorf("kex = %v, P-256 host key = %v", s.Kex, s.P256HostKey)
	}
	kexText, keys := sshTexts(s)
	equal(t, kexText, "耐量子暗号との組み合わせを申し出ている（mlkem768x25519-sha256、sntrup761x25519-sha512）")
	equal(t, keys, "ssh-ed25519、ecdsa-sha2-nistp256（P-256。期限は決まっていない）、rsa-sha2-512")

	classical := &SSHResult{}
	judgeSSH(classical, []string{"curve25519-sha256", "ecdh-sha2-nistp256"}, []string{"ssh-ed25519"})
	kexText, keys = sshTexts(classical)
	equal(t, [2]string{kexText, keys}, [2]string{"従来の方式だけを申し出ている（期限は決まっていない）", "ssh-ed25519"})
}

func TestBrokenSSHPacketsAreRefused(t *testing.T) {
	whole := kexinit(githubKex, githubHostKey, nil)
	wrongType := append([]byte{21}, whole[1:]...)
	tooLong := append(append([]byte{20}, make([]byte, 16)...), 0, 0, 0x27, 0x0f, 'a', 'b', 'c')
	for i, payload := range [][]byte{whole[:30], wrongType, tooLong} {
		if _, _, ok := parseKexinit(payload); ok {
			t.Errorf("read broken packet %d", i)
		}
	}
}

func b64(data []byte) string { return base64.RawURLEncoding.EncodeToString(data) }

var jwks = map[string]any{"keys": []any{
	map[string]any{"kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig", "kid": "a", "x": "x", "y": "y"},
	map[string]any{"kty": "EC", "crv": "P-256", "use": "sig", "kid": "b", "x": "x", "y": "y"},
	map[string]any{"kty": "RSA", "alg": "RS256", "use": "sig", "kid": "c", "n": b64(append([]byte{0xc3}, make([]byte, 255)...)), "e": "AQAB"},
	map[string]any{"kty": "OKP", "crv": "Ed25519", "kid": "d", "x": "x"},
	"not a key",
}}

type page struct {
	status int
	body   any
}

// fakeWeb stands in for httpGet and returns an HTTP status and a body for each URL.
func fakeWeb(t *testing.T, pages map[string]page) (getFunc, *[]string) {
	calls := &[]string{}
	return func(rawURL string, timeout time.Duration, limit int64, accept string) (int, []byte, string) {
		*calls = append(*calls, rawURL)
		p, ok := pages[rawURL]
		if !ok {
			return 404, nil, "HTTP 404"
		}
		body, isBytes := p.body.([]byte)
		if !isBytes {
			var err error
			if body, err = json.Marshal(p.body); err != nil {
				t.Fatal(err)
			}
		}
		if p.status != 200 {
			return p.status, body, fmt.Sprintf("HTTP %d", p.status)
		}
		return 200, body, ""
	}, calls
}

func TestKeyKinds(t *testing.T) {
	keys, ok := parseJWKS(jwks)
	if !ok {
		t.Fatal("could not read it")
	}
	var labels []string
	var p256 []bool
	for _, k := range keys {
		labels, p256 = append(labels, k.Label), append(p256, k.P256)
	}
	equal(t, labels, []string{"P-256", "P-256", "RSA 2048 ビット", "Ed25519"})
	equal(t, p256, []bool{true, true, false, false})
	if _, ok := parseJWKS(map[string]any{"issuer": "x"}); ok {
		t.Error("read something that is not a JWKS")
	}
	if _, ok := parseJWKS([]any{"keys"}); ok {
		t.Error("read something that is not a JWKS")
	}
}

func TestFollowsJWKSURIOfTheOpenIDConfiguration(t *testing.T) {
	get, calls := fakeWeb(t, map[string]page{
		"https://login.example.com/.well-known/openid-configuration": {200, map[string]any{
			"jwks_uri": "https://keys.example.net/certs", "id_token_signing_alg_values_supported": []any{"ES256"}}},
		"https://keys.example.net/certs": {200, jwks},
	})
	k := checkKeys("login.example.com", 443, 8*time.Second, get)
	equal(t, []any{k.Found, k.P256, k.SigningAlgs, k.Error}, []any{true, true, []string{"ES256"}, ""})
	equal(t, *calls, []string{"https://login.example.com/.well-known/openid-configuration",
		"https://keys.example.net/certs", "https://login.example.com/.well-known/jwks.json"})
	equal(t, keysText(k), "P-256 が 2 本、RSA 2048 ビットが 1 本、Ed25519 が 1 本（https://keys.example.net/certs）"+
		"。P-256 の鍵に、期限は決まっていない")

	// A location that is not https is not fetched
	get, calls = fakeWeb(t, map[string]page{"https://login.example.com/.well-known/openid-configuration": {
		200, map[string]any{"jwks_uri": "http://keys.example.net/certs"}}})
	checkKeys("login.example.com", 443, 8*time.Second, get)
	if strings.Contains(strings.Join(*calls, " "), "http://") {
		t.Errorf("fetched a location that is not https: %v", *calls)
	}
	if _, _, reason := httpGet("http://example.com/", time.Second, 10, "*/*"); reason != "not https" {
		t.Errorf("a URL that is not https: %q", reason)
	}
}

func TestSitesWithoutPublishedKeys(t *testing.T) {
	// A site that returns HTML at every location is not an error
	get, _ := fakeWeb(t, map[string]page{
		"https://example.com/.well-known/openid-configuration": {200, []byte("<!doctype html>")},
		"https://example.com/.well-known/jwks.json":            {200, []byte("<!doctype html>")}})
	k := checkKeys("example.com", 443, 8*time.Second, get)
	equal(t, []any{k.Found, k.Error, keysText(k)}, []any{false, "", "見つかりませんでした"})
	empty, _ := fakeWeb(t, nil)
	equal(t, keysText(checkKeys("example.com", 443, 8*time.Second, empty)), "見つかりませんでした")

	// A site that cannot be reached. A port other than 443 goes into the URL.
	var calls []string
	down := func(rawURL string, timeout time.Duration, limit int64, accept string) (int, []byte, string) {
		calls = append(calls, rawURL)
		return 0, nil, "could not connect"
	}
	equal(t, keysText(checkKeys("example.com", 8443, 8*time.Second, down)), "確かめられませんでした（つながりませんでした）")
	equal(t, calls[0], "https://example.com:8443/.well-known/openid-configuration")
}

var ctEntries = []any{
	map[string]any{"issuer_ca_id": 1, "issuer_name": "C=US, O=Let's Encrypt, CN=E7", "common_name": "example.co.jp",
		"name_value": "example.co.jp\n*.example.co.jp", "id": 100, "serial_number": "0a"},
	// the record of the same certificate from before it was issued
	map[string]any{"issuer_ca_id": 1, "issuer_name": "C=US, O=Let's Encrypt, CN=E7", "common_name": "example.co.jp",
		"name_value": "example.co.jp\n*.example.co.jp", "id": 99, "serial_number": "0a"},
	map[string]any{"issuer_ca_id": 2, "issuer_name": "C=US, O=Let's Encrypt, CN=R12", "common_name": "www.example.co.jp",
		"name_value": "WWW.example.co.jp\nadmin@example.co.jp\nother.example.net", "id": 50, "serial_number": "0b"},
	map[string]any{"issuer_ca_id": 2, "issuer_name": "C=US, O=Let's Encrypt, CN=R12", "common_name": "example.co.jp",
		"name_value": "example.co.jp", "id": 51, "serial_number": "0c"},
	"junk",
}

// ctJSON turns the entries into what crt.sh returns (JSON text) and reads them back.
// Numbers then arrive as floats, as they do from the real one.
func ctJSON(t *testing.T) []any {
	t.Helper()
	body, err := json.Marshal(ctEntries)
	if err != nil {
		t.Fatal(err)
	}
	return loadJSON(body).([]any)
}

func TestCTNamesAndIssuers(t *testing.T) {
	names, issuers := summarizeCT("example.co.jp", ctJSON(t))
	equal(t, names, []CTName{
		{Name: "example.co.jp", Issuers: []string{"E7", "R12"}},
		{Name: "www.example.co.jp", Issuers: []string{"R12"}},
		{Name: "*.example.co.jp", Issuers: []string{"E7"}},
	})
	equal(t, issuers, []*ctIssuerInfo{{Name: "R12", Certs: 2, SampleIDs: []int{51, 50}}, {Name: "E7", Certs: 1, SampleIDs: []int{100, 99}}})
}

func quietCT(get getFunc) ctChecker {
	return ctChecker{get: get, budget: time.Minute, sleep: func(time.Duration) {}}
}

func TestCTNoAnswerIsSaidPlainly(t *testing.T) {
	var calls []string
	down := func(rawURL string, timeout time.Duration, limit int64, accept string) (int, []byte, string) {
		calls = append(calls, rawURL)
		return 502, nil, "HTTP 502"
	}
	c := quietCT(down).check("example.co.jp", time.Minute)
	equal(t, calls, []string{"https://crt.sh/?q=example.co.jp&output=json&exclude=expired", // one more try and no more
		"https://crt.sh/?q=example.co.jp&output=json&exclude=expired"})
	equal(t, c.Error, "crt.sh が答えを返しませんでした（HTTP 502）。時間をおいて、もう一度試してください")
	silent := func(string, time.Duration, int64, string) (int, []byte, string) {
		return 0, nil, "could not connect"
	}
	equal(t, quietCT(silent).check("example.co.jp", time.Minute).Error, "crt.sh から返事がありませんでした。時間をおいて、もう一度試してください")
}

func TestCAKeyIsInferredFromOneCertificatePerIssuer(t *testing.T) {
	ca := newCert(t, "R12", "p256", nil, true)
	leaf := newCert(t, "www.example.co.jp", "p256", ca, false) // a certificate signed with ecdsa-with-SHA256
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.der})
	listing, err := json.Marshal(ctEntries)
	if err != nil {
		t.Fatal(err)
	}
	var calls []string
	get := func(rawURL string, timeout time.Duration, limit int64, accept string) (int, []byte, string) {
		calls = append(calls, rawURL)
		switch {
		case strings.Contains(rawURL, "output=json"):
			return 200, listing, ""
		case rawURL == "https://crt.sh/?d=50": // the first one (51) is not returned; the next candidate is
			return 200, leafPEM, ""
		}
		return 502, nil, "HTTP 502"
	}
	c := quietCT(get).check("example.co.jp", time.Minute)
	equal(t, c.Issuers, []CTIssuer{
		{Name: "R12", Certs: 2, Key: "P-256", P256: true, Inferred: true},
		{Name: "E7", Certs: 1, Key: "調べられなかった"},
	})
	equal(t, calls[1:], []string{"https://crt.sh/?d=51", "https://crt.sh/?d=50",
		"https://crt.sh/?d=100", "https://crt.sh/?d=99", "https://crt.sh/?d=100"})

	report := reportOf()
	report.CT = &[]CTResult{c}
	text := sprint(printCTText, report)
	for _, want := range []string{"    www.example.co.jp  R12\n", "    R12  P-256（期限は決まっていない）  2 枚\n", "    E7  調べられなかった  1 枚\n"} {
		if !strings.Contains(text, want) {
			t.Errorf("%q is missing:\n%s", want, text)
		}
	}
	if !strings.HasSuffix(text, "crt.sh が証明書を返さなかった認証局です。時間をおいて、もう一度試してください。\n") {
		t.Errorf("the last note is missing:\n%s", text)
	}
	// The names-only output can be saved as it is and used as a site list file
	equal(t, sprint(printCTNames, report), "example.co.jp\nwww.example.co.jp\n# *.example.co.jp\n")
	if !strings.Contains(sprint(printCTMarkdown, report), `| \*.example.co.jp | E7 |`) {
		t.Error("the wildcard name in the table would be read as an emphasis mark")
	}

	// Once the time budget is used up, no certificate is fetched
	calls = nil
	late := quietCT(get)
	late.budget = -time.Second
	equal(t, late.check("example.co.jp", time.Minute).Issuers, []CTIssuer{
		{Name: "R12", Certs: 2, Key: "調べられなかった"}, {Name: "E7", Certs: 1, Key: "調べられなかった"}})
	equal(t, len(calls), 1)
}

// exampleSite builds the result of a site whose certificate comes from a CA with a P-256 key.
func exampleSite(t *testing.T) *Site {
	t.Helper()
	ca := newCert(t, "Cloudflare TLS Issuing ECC CA 3", "p256", nil, true)
	leaf := newCert(t, "example.com", "p256", ca, false)
	return judgeSite("example.com", 443, &tls.ConnectionState{
		Version: tls.VersionTLS13, CurveID: tls.X25519MLKEM768,
		PeerCertificates: []*x509.Certificate{leaf.cert, ca.cert},
	})
}

const baseText = `example.com
  証明書を出した認証局  Cloudflare TLS Issuing ECC CA 3（鍵は P-256）
  2027年3月15日の変更   当てはまる。証明書がこのままなら、2027年3月15日から Chrome で警告画面が出る
  サーバー証明書の鍵    P-256（期限なし。Chrome は移すことを強く勧めている）
  鍵交換                X25519MLKEM768
  証明書の有効期限      2027-02-22
`

func TestOutputOfTheWebCheck(t *testing.T) {
	report := reportOf(exampleSite(t))
	equal(t, sprint(printText, report), baseText+"\n使ったもの："+testTool+"\n")
	equal(t, sprint(printMarkdown, report), ""+
		"| サイト | 証明書を出した認証局 | その認証局の鍵 | サーバー証明書の鍵 | 鍵交換 | 2027年3月15日の変更 |\n"+
		"| --- | --- | --- | --- | --- | --- |\n"+
		"| example.com | Cloudflare TLS Issuing ECC CA 3 | P-256 | P-256 | X25519MLKEM768 | 当てはまる |\n"+
		"\n確かめた日時：2026-12-06T00:00:00Z　使ったもの："+testTool+"\n")
	failed := reportOf(emptySite("example.invalid", 443, "つながりませんでした"))
	equal(t, sprint(printText, failed), "example.invalid\n  確かめられませんでした（つながりませんでした）\n\n使ったもの："+testTool+"\n")
	equal(t, md("a|b\nc"), `a\|b c`) // what is in a cell does not break the table
}

func TestOtherRoutesFollowTheSite(t *testing.T) {
	site := exampleSite(t)
	signed := true
	site.DNS = &DNSResult{
		DNSSEC: DNSSEC{Signed: &signed, Validated: true, Zones: []Zone{{Zone: "example.com", Algs: []int{13}, Label: "P-256（方式 13）", P256: true}}},
		CAA:    CAA{Issue: []string{}, IssueWild: []string{}},
		HTTPS:  HTTPSRecord{Present: true, ALPN: []string{"h3", "h2"}, H3: true},
	}
	site.HTTP3 = &HTTP3Result{Status: "pq"}
	site.Keys = &KeysResult{SigningAlgs: []string{}, Sources: []KeySource{}}
	site.SSH = &SSHResult{Port: 22, Banner: "SSH-2.0-x"}
	judgeSSH(site.SSH, githubKex, githubHostKey)
	report := reportOf(site)
	report.Routes, report.DoH = []string{"dns", "ssh", "http3", "keys"}, dohDefault
	equal(t, sprint(printText, report), baseText+
		"  DNSSEC の署名         example.com は P-256（方式 13）。P-256 の署名に、期限は決まっていない\n"+
		"  CAA の指定            指定なし\n"+
		"  HTTPS レコード        HTTP/3 を案内している（alpn=h3,h2）\n"+
		"  HTTP/3 の鍵交換       X25519MLKEM768\n"+
		"  公開している署名用の鍵  見つかりませんでした\n"+
		"  SSH の鍵交換          耐量子暗号との組み合わせを申し出ている（mlkem768x25519-sha256、sntrup761x25519-sha512）\n"+
		"  SSH のサーバーの鍵    ssh-ed25519、ecdsa-sha2-nistp256（P-256。期限は決まっていない）、rsa-sha2-512\n"+
		"\n使ったもの："+testTool+"\n"+
		"日付が決まっているのは、Web の証明書を出した認証局の鍵が P-256 の場合だけです。"+
		"ほかの場所の P-256 と、従来の方式の鍵交換には、期限が決まっていません。\n"+
		"SSH の一覧は、サーバーが申し出ている方式です。実際にどれを使うかは、つなぐ側との組み合わせで決まります。\n"+
		"DNS は https://cloudflare-dns.com/dns-query に問い合わせました。\n")
	markdown := sprint(printMarkdown, report)
	for _, want := range []string{"\nDNS\n\n| サイト | DNSSEC の署名 | CAA の指定 | HTTPS レコード |\n", "| example.com | X25519MLKEM768 |\n"} {
		if !strings.Contains(markdown, want) {
			t.Errorf("%q is missing:\n%s", want, markdown)
		}
	}
	if strings.Index(markdown, "\nSSH\n") > strings.Index(markdown, "確かめた日時") {
		t.Error("the SSH table comes after the last line")
	}
}

// The skill reads the names and the order of --json, so they do not change.
func TestJSONKeepsItsNamesAndOrder(t *testing.T) {
	site := exampleSite(t)
	priority := 10
	site.StartTLS, site.Priority = "smtp", &priority
	var out bytes.Buffer
	if err := writeJSON(&out, reportOf(site)); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	last := -1
	for _, key := range []string{`"checked_at"`, `"tool"`, `"tool_can_pq"`, `"chrome_date"`, `"sites"`, `"host"`, `"port"`, `"error"`,
		`"tls"`, `"issuer"`, `"inferred"`, `"leaf"`, `"not_after"`, `"kex"`, `"pq"`, `"p256_cas"`, `"chain"`, `"role"`, `"sig_alg"`,
		`"verdict"`, `"ca"`, `"starttls"`, `"priority"`} {
		at := strings.Index(text, key+":") // look for where it appears as a name, not as a value
		if at < 0 || at < last {
			t.Fatalf("%s is not where it belongs:\n%s", key, text)
		}
		last = at
	}
	for _, absent := range []string{`"dns"`, `"http3"`, `"keys"`, `"ssh"`, `"mail"`, `"ct"`, `"routes"`, `"doh"`} {
		if strings.Contains(text, absent) {
			t.Errorf("%s is printed although that route was not checked", absent)
		}
	}
	if !strings.Contains(text, `"verdict": {`) || !strings.Contains(text, "Cloudflare TLS Issuing ECC CA 3") {
		t.Errorf("not written as before (indented by two, non-ASCII text left as it is):\n%s", text)
	}
	empty := emptySite("x.example", 443, "つながりませんでした")
	out.Reset()
	_ = writeJSON(&out, reportOf(empty))
	for _, want := range []string{`"issuer": null`, `"leaf": null`, `"kex": null`, `"p256_cas": []`, `"chain": []`} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("%s is missing:\n%s", want, out.String())
		}
	}
}

func TestArguments(t *testing.T) {
	o, err := parseArgs([]string{"example.com", "--dns", "-f", "list.txt", "www.example.com", "--timeout", "5", "--", "-odd"})
	if err != nil {
		t.Fatal(err)
	}
	equal(t, o.hosts, []string{"example.com", "www.example.com", "-odd"}) // an address may come before or after an option
	equal(t, []any{o.dns, o.file, o.timeout}, []any{true, "list.txt", 5})

	all, _ := parseArgs([]string{"--all", "--starttls", "smtp", "example.com"})
	equal(t, all.routes(), []string{"dns", "mail", "ssh", "http3", "keys", "starttls"})

	for _, c := range []struct{ args, message string }{
		{"", "サイトのアドレスを渡してください"},
		{"--names-only x.example", "--names-only は --ct と一緒に使います"},
		{"--ct --dns x.example", "--ct は、ほかの経路の指定と一緒には使えません"},
		{"--doh http://x x.example", "--doh には https:// で始まる URL を渡してください"},
		{"--ssh-port 0 x.example", "--ssh-port には 1 から 65535 の数を渡してください"},
		{"--starttls ftp x.example", "--starttls には smtp、imap、pop3 のどれかを渡してください"},
		{"--openssl /usr/bin/openssl x.example", "知らない指定です（--openssl）"},
		{"--timeout", "値が要ります（--timeout）"},
	} {
		_, err := parseArgs(strings.Fields(c.args))
		if err == nil || err.Error() != c.message {
			t.Errorf("%q: %v", c.args, err)
		}
	}

	// A file for -f can be read even when it was made on Windows.
	utf16le := []byte{0xFF, 0xFE}
	utf16be := []byte{0xFE, 0xFF}
	for _, r := range "b.example\r\n" {
		utf16le = append(utf16le, byte(r), 0)
		utf16be = append(utf16be, 0, byte(r))
	}
	for name, content := range map[string][]byte{
		"CRLF line ends":             []byte("b.example\r\n# コメント\r\n\r\n  c.example  # 行の途中から\r\n"),
		"UTF-8 with a BOM (Notepad)": append([]byte{0xEF, 0xBB, 0xBF}, "b.example\nc.example"...),
		"UTF-16 (PowerShell's >)":    append(utf16le, 'c', 0, '.', 0, 'e', 0, 'x', 0, 'a', 0, 'm', 0, 'p', 0, 'l', 0, 'e', 0),
		"UTF-16 (big endian)":        append(utf16be, 0, 'c', 0, '.', 0, 'e', 0, 'x', 0, 'a', 0, 'm', 0, 'p', 0, 'l', 0, 'e'),
	} {
		path := filepath.Join(t.TempDir(), "list.txt")
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
		hosts, err := readHosts(&options{hosts: []string{"a.example"}, file: path})
		if err != nil || !reflect.DeepEqual(hosts, []string{"a.example", "b.example", "c.example"}) {
			t.Errorf("%s: %q, %v", name, hosts, err)
		}
	}
	if _, err := readHosts(&options{file: filepath.Join(t.TempDir(), "missing.txt")}); err == nil {
		t.Error("a file that does not exist was read")
	}

	var stdout, stderr bytes.Buffer
	if code := run([]string{"--names-only", "x.example"}, &stdout, &stderr); code != 2 || stdout.Len() > 0 || !strings.Contains(stderr.String(), "--ct と一緒に") {
		t.Errorf("exit code = %d, stderr = %q", code, stderr.String())
	}
	if code := run([]string{"--help"}, &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), "--starttls 種類") {
		t.Errorf("--help: exit code = %d", code)
	}
}
