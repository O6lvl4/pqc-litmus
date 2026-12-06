package main

// 実際につなぐところのテスト。相手は、このテストが自分のマシンの中に立てるサーバーだけで、外へはつながない。

import (
	"bufio"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"fmt"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

type testCert struct {
	cert *x509.Certificate
	der  []byte
	key  crypto.Signer
}

func newKey(t *testing.T, kind string) crypto.Signer {
	t.Helper()
	var key crypto.Signer
	var err error
	switch kind {
	case "p256":
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "p384":
		key, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case "rsa":
		key, err = rsa.GenerateKey(rand.Reader, 2048)
	}
	if err != nil || key == nil {
		t.Fatalf("鍵を作れませんでした: %v", err)
	}
	return key
}

var serial = int64(1)

// newCert は、テスト用の証明書を作る。parent が nil なら、自分で自分に署名する。
func newCert(t *testing.T, name, kind string, parent *testCert, isCA bool) *testCert {
	t.Helper()
	key := newKey(t, kind)
	serial++
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Date(2026, 11, 24, 0, 0, 0, 0, time.UTC),
		NotAfter:              time.Date(2027, 2, 22, 12, 0, 0, 0, time.UTC),
		IsCA:                  isCA,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		DNSNames:              []string{name},
	}
	signerCert, signerKey := template, key
	if parent != nil {
		signerCert, signerKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, signerCert, key.Public(), signerKey)
	if err != nil {
		t.Fatalf("証明書を作れませんでした: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &testCert{cert: cert, der: der, key: key}
}

// chain は、サーバーが送る証明書の並び（先頭がサーバー証明書）を、TLS の設定の形にする。
func chain(certs ...*testCert) tls.Certificate {
	out := tls.Certificate{PrivateKey: certs[0].key}
	for _, c := range certs {
		out.Certificate = append(out.Certificate, c.der)
	}
	return out
}

// serveTLS は、TLS のサーバーを立てて、ポートを返す。before があれば、TLS に切り替える前に平文で話す。
func serveTLS(t *testing.T, config *tls.Config, before func(net.Conn) error) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				if before != nil && before(conn) != nil {
					return
				}
				_ = tls.Server(conn, config).Handshake()
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestWebCertificateFromAP256Authority(t *testing.T) {
	root := newCert(t, "Test Root", "p384", nil, true)
	ca := newCert(t, "Test Issuing ECC CA", "p256", root, true)
	leaf := newCert(t, "example.com", "p256", ca, false)
	port := serveTLS(t, &tls.Config{Certificates: []tls.Certificate{chain(leaf, ca)}}, nil)

	site := checkSite("127.0.0.1", port, 5*time.Second, "")
	if site.Error != "" {
		t.Fatalf("つながらなかった: %s", site.Error)
	}
	if site.Verdict != (Verdict{CA: "hit", Leaf: "advise", Kex: "ok"}) {
		t.Errorf("判定 = %+v", site.Verdict)
	}
	if *site.Issuer != (Issuer{Name: "Test Issuing ECC CA", Key: "P-256"}) {
		t.Errorf("認証局 = %+v", *site.Issuer)
	}
	if *site.Kex != (Kex{Name: "X25519MLKEM768", PQ: true}) || site.TLS != "TLSv1.3" {
		t.Errorf("鍵交換 = %+v、TLS = %s", *site.Kex, site.TLS)
	}
	if *site.Leaf != (Leaf{Name: "example.com", Key: "P-256", NotAfter: "2027-02-22T12:00:00Z"}) {
		t.Errorf("サーバー証明書 = %+v", *site.Leaf)
	}
	if got := fmt.Sprint(site.P256CAs); got != "[Test Issuing ECC CA]" {
		t.Errorf("P-256 の認証局 = %s", got)
	}
	// 送られてこなかったルート認証局は、中間認証局の証明書に付いた署名から推し量る（P-384 の鍵は SHA-384 で署名する）。
	want := []ChainCert{
		{Role: "leaf", Name: "example.com", Key: "P-256", SigAlg: "ecdsa-with-SHA256", NotAfter: "2027-02-22T12:00:00Z"},
		{Role: "ca", Name: "Test Issuing ECC CA", Key: "P-256", SigAlg: "ecdsa-with-SHA384", NotAfter: "2027-02-22T12:00:00Z"},
	}
	if fmt.Sprint(site.Chain) != fmt.Sprint(want) {
		t.Errorf("チェーン = %+v", site.Chain)
	}
}

func TestUpperAuthorityWithP256(t *testing.T) {
	root := newCert(t, "Old Root", "p256", nil, true)
	ca := newCert(t, "Issuing CA", "p384", root, true)
	leaf := newCert(t, "example.com", "p384", ca, false)
	port := serveTLS(t, &tls.Config{Certificates: []tls.Certificate{chain(leaf, ca, root)}}, nil)

	site := checkSite("127.0.0.1", port, 5*time.Second, "")
	if site.Verdict.CA != "hit" || site.Verdict.Leaf != "clear" || fmt.Sprint(site.P256CAs) != "[Old Root]" {
		t.Errorf("判定 = %+v、P-256 の認証局 = %v", site.Verdict, site.P256CAs)
	}
	text := sprint(printText, reportOf(site))
	if !strings.Contains(text, "当てはまる。証明書がこのままなら、2027年3月15日から Chrome で警告画面が出る（P-256 の鍵を使っているのは上位の認証局：Old Root）") {
		t.Errorf("上位の認証局の名前が出ていない:\n%s", text)
	}
}

func TestOnlyTheServerCertificateIsSent(t *testing.T) {
	for _, c := range []struct{ kind, key, verdict string }{
		{"p256", "P-256", "hit"}, {"p384", "P-384", "clear"}, {"rsa", "RSA", "clear"},
	} {
		ca := newCert(t, "Lonely CA", c.kind, nil, true)
		leaf := newCert(t, "example.com", "p256", ca, false)
		port := serveTLS(t, &tls.Config{Certificates: []tls.Certificate{chain(leaf)}}, nil)
		site := checkSite("127.0.0.1", port, 5*time.Second, "")
		if site.Issuer == nil || *site.Issuer != (Issuer{Name: "Lonely CA", Key: c.key, Inferred: true}) || site.Verdict.CA != c.verdict {
			t.Errorf("%s: 認証局 = %+v、判定 = %s", c.kind, site.Issuer, site.Verdict.CA)
		}
	}
}

func TestRSAChainAndSelfSigned(t *testing.T) {
	ca := newCert(t, "RSA CA", "rsa", nil, true)
	leaf := newCert(t, "example.com", "rsa", ca, false)
	port := serveTLS(t, &tls.Config{Certificates: []tls.Certificate{chain(leaf, ca)}}, nil)
	site := checkSite("127.0.0.1", port, 5*time.Second, "")
	if site.Verdict.CA != "clear" || site.Verdict.Leaf != "clear" || site.Leaf.Key != "RSA 2048 ビット" ||
		site.Chain[0].SigAlg != "sha256WithRSAEncryption" {
		t.Errorf("判定 = %+v、鍵 = %s、署名 = %s", site.Verdict, site.Leaf.Key, site.Chain[0].SigAlg)
	}

	// 自分で自分に署名した証明書だけのサーバーは、認証局がわからない。
	alone := newCert(t, "alone.example", "p256", nil, false)
	port = serveTLS(t, &tls.Config{Certificates: []tls.Certificate{chain(alone)}}, nil)
	site = checkSite("127.0.0.1", port, 5*time.Second, "")
	if site.Issuer != nil || site.Verdict.CA != "unknown" {
		t.Errorf("認証局 = %+v、判定 = %s", site.Issuer, site.Verdict.CA)
	}
}

func TestClassicalKeyExchangeAndOldTLS(t *testing.T) {
	ca := newCert(t, "CA", "p384", nil, true)
	leaf := newCert(t, "example.com", "p384", ca, false)
	certs := []tls.Certificate{chain(leaf, ca)}

	port := serveTLS(t, &tls.Config{Certificates: certs, CurvePreferences: []tls.CurveID{tls.X25519}}, nil)
	site := checkSite("127.0.0.1", port, 5*time.Second, "")
	if *site.Kex != (Kex{Name: "X25519"}) || site.Verdict.Kex != "advise" {
		t.Errorf("鍵交換 = %+v、判定 = %s", *site.Kex, site.Verdict.Kex)
	}

	port = serveTLS(t, &tls.Config{Certificates: certs, MaxVersion: tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.CurveP256}}, nil)
	site = checkSite("127.0.0.1", port, 5*time.Second, "")
	if site.TLS != "TLSv1.2" || site.Kex == nil || site.Kex.Name != "P-256" {
		t.Errorf("TLS = %s、鍵交換 = %+v", site.TLS, site.Kex)
	}
}

func TestServersThatDoNotAnswer(t *testing.T) {
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := closed.Addr().(*net.TCPAddr).Port
	closed.Close()
	if site := checkSite("127.0.0.1", port, 2*time.Second, ""); site.Error != "つながりませんでした" {
		t.Errorf("閉じたポート: %q", site.Error)
	}

	silent, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { silent.Close() })
	site := checkSite("127.0.0.1", silent.Addr().(*net.TCPAddr).Port, 500*time.Millisecond, "")
	if site.Error != "時間内に返事がありませんでした" {
		t.Errorf("返事のないサーバー: %q", site.Error)
	}
	if site.Issuer != nil || site.Leaf != nil || site.Kex != nil || site.Verdict != (Verdict{"unknown", "unknown", "unknown"}) {
		t.Errorf("確かめられなかったのに中身がある: %+v", site)
	}
}

func TestStartTLS(t *testing.T) {
	ca := newCert(t, "Mail CA", "p256", nil, true)
	leaf := newCert(t, "mx.example.com", "p256", ca, false)
	config := &tls.Config{Certificates: []tls.Certificate{chain(leaf, ca)}}
	// 平文のやり取りを、（サーバーが送る行、次にクライアントから来るはずの行の先頭）の組で書く。
	script := func(steps ...string) func(net.Conn) error {
		return func(conn net.Conn) error {
			r := bufio.NewReader(conn)
			for i := 0; i < len(steps); i += 2 {
				if _, err := conn.Write([]byte(steps[i])); err != nil {
					return err
				}
				if i+1 >= len(steps) {
					break
				}
				line, err := r.ReadString('\n')
				if err != nil || !strings.HasPrefix(line, steps[i+1]) {
					return fmt.Errorf("来るはずの行ではない: %q", line)
				}
			}
			return nil
		}
	}
	servers := map[string]func(net.Conn) error{
		"smtp": script("220-mx.example.com ESMTP\r\n220 ready\r\n", "EHLO ",
			"250-mx.example.com\r\n250-SIZE 1000\r\n250 STARTTLS\r\n", "STARTTLS", "220 2.0.0 Ready to start TLS\r\n"),
		"imap": script("* OK [CAPABILITY IMAP4rev1 STARTTLS] ready\r\n", "a1 STARTTLS", "a1 OK Begin TLS negotiation now\r\n"),
		"pop3": script("+OK POP3 ready\r\n", "STLS", "+OK Begin TLS negotiation\r\n"),
	}
	for protocol, before := range servers {
		site := checkSite("127.0.0.1", serveTLS(t, config, before), 5*time.Second, protocol)
		if site.Error != "" || site.StartTLS != protocol || site.Leaf.Name != "mx.example.com" || site.Verdict.CA != "hit" {
			t.Errorf("%s: エラー = %q、結果 = %+v", protocol, site.Error, site)
		}
	}

	// STARTTLS を受け付けないサーバー
	refuse := script("220 mx.example.com ESMTP\r\n", "EHLO ", "250 mx.example.com\r\n", "STARTTLS", "502 not implemented\r\n")
	if site := checkSite("127.0.0.1", serveTLS(t, config, refuse), 5*time.Second, "smtp"); site.Error != "つながりませんでした" {
		t.Errorf("受け付けないサーバー: %q", site.Error)
	}

	// メールのサーバーには、日付の決まった変更がない。Chrome の話は出さない。
	site := checkSite("127.0.0.1", serveTLS(t, config, servers["smtp"]), 5*time.Second, "smtp")
	site.Host, site.Port = "mx.example.com", 25
	report := reportOf(site)
	report.Routes = []string{"starttls"}
	lines := strings.Split(sprint(printText, report), "\n")
	want := []string{
		"mx.example.com:25",
		"  証明書を出した認証局  Mail CA（鍵は P-256。期限は決まっていない）",
		"  サーバー証明書の鍵    P-256（期限は決まっていない）",
		"  鍵交換                X25519MLKEM768",
		"  証明書の有効期限      2027-02-22",
	}
	if strings.Join(lines[:5], "\n") != strings.Join(want, "\n") {
		t.Errorf("メールのサーバーの出力:\n%s", strings.Join(lines[:5], "\n"))
	}
	if strings.Contains(strings.Split(sprint(printText, report), "使ったもの")[0], "Chrome") {
		t.Error("メールのサーバーに Chrome の話が出ている")
	}
	if !strings.Contains(sprint(printMarkdown, report), "| Web の証明書ではない |") {
		t.Error("表に「Web の証明書ではない」が出ていない")
	}
}

func kexinit(kex, hostkey []string, extra []byte) []byte {
	body := append([]byte{20}, make([]byte, 16)...)
	for _, names := range [][]string{kex, hostkey} {
		text := strings.Join(names, ",")
		body = binary.BigEndian.AppendUint32(body, uint32(len(text)))
		body = append(body, text...)
	}
	return append(body, extra...)
}

var (
	githubKex     = []string{"mlkem768x25519-sha256", "sntrup761x25519-sha512", "curve25519-sha256", "ecdh-sha2-nistp256", "kex-strict-s-v00@openssh.com"}
	githubHostKey = []string{"ssh-ed25519", "ecdsa-sha2-nistp256", "rsa-sha2-512"}
)

// serveOnce は、つながってきた相手に data を送るだけのサーバーを立てる。
func serveOnce(t *testing.T, data []byte) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = conn.Write(data)
		_, _ = conn.Read(make([]byte, 256))
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestSSHListIsReadWithoutLoggingIn(t *testing.T) {
	payload := kexinit(githubKex, githubHostKey, nil)
	const padding = 6
	packet := binary.BigEndian.AppendUint32(nil, uint32(len(payload)+padding+1))
	packet = append(append(append(packet, padding), payload...), make([]byte, padding)...)
	port := serveOnce(t, append([]byte("hello from a jump host\r\nSSH-2.0-test_server\r\n"), packet...))
	s := checkSSH("127.0.0.1", port, 5*time.Second)
	if s.Error != "" || s.Banner != "SSH-2.0-test_server" || s.Port != port {
		t.Fatalf("エラー = %q、バナー = %q", s.Error, s.Banner)
	}
	if fmt.Sprint(s.PQKex) != "[mlkem768x25519-sha256 sntrup761x25519-sha512]" || !s.P256HostKey {
		t.Errorf("鍵交換 = %v、P-256 の鍵 = %v", s.PQKex, s.P256HostKey)
	}
}

func TestSomethingElseOnTheSSHPort(t *testing.T) {
	port := serveOnce(t, []byte(strings.Repeat("220 mail.example.com ESMTP\r\n", 30)))
	if s := checkSSH("127.0.0.1", port, 5*time.Second); s.Error != "SSH のサーバーの返事ではありませんでした" {
		t.Errorf("メールのサーバー: %q", s.Error)
	}
	broken := append([]byte("SSH-2.0-test_server\r\n"), binary.BigEndian.AppendUint32(nil, 12)...)
	broken = append(append(broken, 4, 21), make([]byte, 10)...)
	if s := checkSSH("127.0.0.1", serveOnce(t, broken), 5*time.Second); s.Error != "SSH のサーバーの返事ではありませんでした" {
		t.Errorf("型の違うパケット: %q", s.Error)
	}
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port = closed.Addr().(*net.TCPAddr).Port
	closed.Close()
	if s := checkSSH("127.0.0.1", port, 2*time.Second); s.Error != "つながりませんでした" {
		t.Errorf("閉じたポート: %q", s.Error)
	}
}

// serveQUIC は、HTTP/3 の最初のやり取りにだけ答えるサーバーを立てる。
func serveQUIC(t *testing.T, groups []tls.CurveID) int {
	t.Helper()
	ca := newCert(t, "CA", "p384", nil, true)
	leaf := newCert(t, "example.com", "p384", ca, false)
	config := &tls.Config{Certificates: []tls.Certificate{chain(leaf, ca)}, NextProtos: []string{"h3"}, CurvePreferences: groups}
	ln, err := quic.ListenAddr("127.0.0.1:0", config, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			go func() {
				<-conn.Context().Done()
			}()
		}
	}()
	return ln.Addr().(*net.UDPAddr).Port
}

func TestHTTP3(t *testing.T) {
	if s := checkHTTP3("127.0.0.1", serveQUIC(t, nil), 5*time.Second); s.Status != "pq" {
		t.Errorf("新しい鍵交換に答えるサーバー: %s", s.Status)
	}
	if s := checkHTTP3("127.0.0.1", serveQUIC(t, []tls.CurveID{tls.X25519}), 5*time.Second); s.Status != "classical" {
		t.Errorf("従来の方式だけのサーバー: %s", s.Status)
	}
	// 何も待ち受けていないポートは、返事がない。
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { udp.Close() })
	if s := checkHTTP3("127.0.0.1", udp.LocalAddr().(*net.UDPAddr).Port, time.Second); s.Status != "none" {
		t.Errorf("返事のないポート: %s", s.Status)
	}
	for _, status := range []string{"pq", "classical", "none", "failed"} {
		if http3Text[status] == "" {
			t.Errorf("%s の文がない", status)
		}
	}
}
