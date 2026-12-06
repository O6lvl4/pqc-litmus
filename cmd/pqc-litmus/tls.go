package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/idna"
)

// The only change with a set date: from this day Chrome plans to stop trusting certificate
// authorities that use P-256 keys.
const chromeDate = "2027-03-15"

var (
	hostRE   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)
	schemeRE = regexp.MustCompile(`^[a-z][a-z0-9+.-]*://`)
	portRE   = regexp.MustCompile(`^(.*):(\d{1,5})$`)
	pqRE     = regexp.MustCompile(`(?i)MLKEM|ML-KEM|Kyber`)
)

// The key exchange groups to offer. X25519MLKEM768 comes first, as in current browsers.
// Go's own default changes from one Go version to the next, so the list is fixed here.
var offeredGroups = []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}

// parseHost takes the host name and the port out of what the user gave. ok is false when it cannot be read.
func parseHost(text string, defaultPort int) (host string, port int, ok bool) {
	s := strings.ToLower(strings.TrimSpace(text))
	s = schemeRE.ReplaceAllString(s, "")
	s, _, _ = strings.Cut(s, "/")
	s, _, _ = strings.Cut(s, "?")
	port = defaultPort
	if m := portRE.FindStringSubmatch(s); m != nil {
		s = m[1]
		port, _ = strconv.Atoi(m[2])
	}
	if strings.IndexFunc(s, func(r rune) bool { return r > 127 }) >= 0 {
		ascii, err := idna.ToASCII(s)
		if err != nil {
			return "", 0, false
		}
		s = ascii
	}
	if !hostRE.MatchString(s) || len(s) > 253 || port <= 0 || port >= 65536 {
		return "", 0, false
	}
	return s, port, true
}

// certKey is the kind of key in a certificate. Type is EC, RSA and so on.
type certKey struct {
	Type  string
	Curve string
	Bits  int
}

func keyLabel(key *certKey) string {
	switch {
	case key == nil:
		return msg.unknown
	case key.Type == "EC":
		if key.Curve == "" {
			return msg.ecUnknown
		}
		return key.Curve
	case key.Type == "RSA":
		if key.Bits == 0 {
			return "RSA"
		}
		return msg.rsaBits(key.Bits)
	case key.Type == "":
		return msg.unknown
	}
	return key.Type
}

func isP256(key *certKey) bool {
	return key != nil && key.Type == "EC" && key.Curve == "P-256"
}

func keyOf(cert *x509.Certificate) certKey {
	switch k := cert.PublicKey.(type) {
	case *ecdsa.PublicKey:
		p := k.Curve.Params()
		return certKey{Type: "EC", Curve: p.Name, Bits: p.BitSize}
	case *rsa.PublicKey:
		return certKey{Type: "RSA", Bits: k.N.BitLen()}
	case ed25519.PublicKey:
		return certKey{Type: "ED25519", Bits: 256}
	}
	if cert.PublicKeyAlgorithm == x509.UnknownPublicKeyAlgorithm {
		return certKey{}
	}
	return certKey{Type: cert.PublicKeyAlgorithm.String()}
}

// Names of the signature algorithms. They are the names openssl prints, which the output has used from the start.
var sigAlgNames = map[x509.SignatureAlgorithm]string{
	x509.MD5WithRSA:       "md5WithRSAEncryption",
	x509.SHA1WithRSA:      "sha1WithRSAEncryption",
	x509.SHA256WithRSA:    "sha256WithRSAEncryption",
	x509.SHA384WithRSA:    "sha384WithRSAEncryption",
	x509.SHA512WithRSA:    "sha512WithRSAEncryption",
	x509.SHA256WithRSAPSS: "rsassaPss",
	x509.SHA384WithRSAPSS: "rsassaPss",
	x509.SHA512WithRSAPSS: "rsassaPss",
	x509.ECDSAWithSHA1:    "ecdsa-with-SHA1",
	x509.ECDSAWithSHA256:  "ecdsa-with-SHA256",
	x509.ECDSAWithSHA384:  "ecdsa-with-SHA384",
	x509.ECDSAWithSHA512:  "ecdsa-with-SHA512",
	x509.PureEd25519:      "ED25519",
}

func sigAlgName(alg x509.SignatureAlgorithm) string {
	if name, ok := sigAlgNames[alg]; ok {
		return name
	}
	if alg == x509.UnknownSignatureAlgorithm {
		return ""
	}
	return alg.String()
}

// issuerKeyFromSignature infers the kind of a CA's key from the signature algorithm, for when
// the CA's own certificate is not at hand.
//
// A public CA has to sign with SHA-256 when its key is P-256 and with SHA-384 when it is P-384
// (CA/Browser Forum Baseline Requirements 7.1.3.2).
func issuerKeyFromSignature(alg x509.SignatureAlgorithm) *certKey {
	switch alg {
	case x509.ECDSAWithSHA256:
		return &certKey{Type: "EC", Curve: "P-256", Bits: 256}
	case x509.ECDSAWithSHA384:
		return &certKey{Type: "EC", Curve: "P-384", Bits: 384}
	case x509.ECDSAWithSHA512:
		return &certKey{Type: "EC", Curve: "P-521", Bits: 521}
	case x509.MD5WithRSA, x509.SHA1WithRSA, x509.SHA256WithRSA, x509.SHA384WithRSA, x509.SHA512WithRSA,
		x509.SHA256WithRSAPSS, x509.SHA384WithRSAPSS, x509.SHA512WithRSAPSS:
		return &certKey{Type: "RSA"}
	}
	return nil
}

var dnShortNames = map[string]string{
	"2.5.4.3": "CN", "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST", "2.5.4.10": "O", "2.5.4.11": "OU",
}

// displayName returns the name in a certificate (CN). A certificate without a CN gets its
// whole name, written as "C = US, O = ...".
func displayName(name pkix.Name) string {
	if name.CommonName != "" {
		return strings.TrimSpace(name.CommonName)
	}
	var parts []string
	for _, atv := range name.Names {
		key, ok := dnShortNames[atv.Type.String()]
		if !ok {
			key = atv.Type.String()
		}
		parts = append(parts, fmt.Sprintf("%s = %v", key, atv.Value))
	}
	return strings.Join(parts, ", ")
}

type certInfo struct {
	Name       string
	IssuerName string
	Key        certKey
	Alg        x509.SignatureAlgorithm
	SelfSigned bool
	NotAfter   string
}

func describeCert(cert *x509.Certificate) certInfo {
	return certInfo{
		Name:       displayName(cert.Subject),
		IssuerName: displayName(cert.Issuer),
		Key:        keyOf(cert),
		Alg:        cert.SignatureAlgorithm,
		SelfSigned: len(cert.RawSubject) > 0 && bytes.Equal(cert.RawSubject, cert.RawIssuer),
		NotAfter:   cert.NotAfter.UTC().Format("2006-01-02T15:04:05Z"),
	}
}

var tlsVersions = map[uint16]string{
	tls.VersionTLS10: "TLSv1", tls.VersionTLS11: "TLSv1.1", tls.VersionTLS12: "TLSv1.2", tls.VersionTLS13: "TLSv1.3",
}

func groupName(id tls.CurveID) string {
	switch id {
	case 0:
		return ""
	case tls.X25519MLKEM768:
		return "X25519MLKEM768"
	case tls.X25519:
		return "X25519"
	case tls.CurveP256:
		return "P-256"
	case tls.CurveP384:
		return "P-384"
	case tls.CurveP521:
		return "P-521"
	}
	return id.String()
}

// The connection only looks and sends no content, so old cipher suites are offered too.
// That way the certificate of an old server can still be read.
func allCipherSuites() []uint16 {
	var ids []uint16
	for _, s := range tls.CipherSuites() {
		ids = append(ids, s.ID)
	}
	for _, s := range tls.InsecureCipherSuites() {
		ids = append(ids, s.ID)
	}
	return ids
}

// clientConfig is the TLS setting for a check. Whether the chain can be trusted is not verified:
// what the server sent is read as it is, even when a certificate has expired.
func clientConfig(host string) *tls.Config {
	return &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS10,
		CurvePreferences:   offeredGroups,
		CipherSuites:       allCipherSuites(),
	}
}

// fetchSite connects, does the TLS handshake and nothing more, and returns what was agreed.
// With starttls set to smtp and the like, it starts in plain text and then switches to TLS (for mail servers).
func fetchSite(host string, port int, timeout time.Duration, starttls string) (*tls.ConnectionState, error) {
	deadline := time.Now().Add(timeout)
	dialer := net.Dialer{Deadline: deadline}
	conn, err := dialer.Dial("tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(deadline)
	if starttls != "" {
		if err := upgradeToTLS(conn, starttls); err != nil {
			return nil, err
		}
	}
	client := tls.Client(conn, clientConfig(host))
	if err := client.Handshake(); err != nil {
		return nil, err
	}
	state := client.ConnectionState()
	return &state, nil
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.Is(err, os.ErrDeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout())
}

func connectError(err error) string {
	switch {
	case isTimeout(err):
		return msg.noReply
	case strings.Contains(err.Error(), "x509:") || strings.Contains(err.Error(), "failed to parse certificate"):
		return msg.badCert
	}
	return msg.noConnection
}

func checkSite(host string, port int, timeout time.Duration, starttls string) *Site {
	state, err := fetchSite(host, port, timeout, starttls)
	var site *Site
	if err != nil {
		site = emptySite(host, port, connectError(err))
	} else {
		site = judgeSite(host, port, state)
	}
	site.StartTLS = starttls
	return site
}

type caInfo struct {
	Name     string
	Key      certKey
	Inferred bool
}

// judgeSite judges from the certificate chain the server sent and the key exchange that was agreed.
func judgeSite(host string, port int, state *tls.ConnectionState) *Site {
	site := emptySite(host, port, "")
	if len(state.PeerCertificates) == 0 {
		site.Error = msg.badCert
		return site
	}
	certs := make([]certInfo, len(state.PeerCertificates))
	for i, c := range state.PeerCertificates {
		certs[i] = describeCert(c)
	}
	site.TLS = tlsVersions[state.Version]

	leaf := certs[0]
	var cas []caInfo
	for _, c := range certs[1:] {
		cas = append(cas, caInfo{Name: c.Name, Key: c.Key})
	}
	// A server usually does not send the certificate of the topmost CA. Its key is inferred from the signature it made.
	if top := certs[len(certs)-1]; !top.SelfSigned {
		if k := issuerKeyFromSignature(top.Alg); k != nil {
			cas = append(cas, caInfo{Name: top.IssuerName, Key: *k, Inferred: true})
		}
	}

	for i, c := range certs {
		role := "ca"
		if i == 0 {
			role = "leaf"
		}
		site.Chain = append(site.Chain, ChainCert{Role: role, Name: c.Name, Key: keyLabel(&c.Key),
			SigAlg: sigAlgName(c.Alg), NotAfter: c.NotAfter})
	}
	site.Leaf = &Leaf{Name: leaf.Name, Key: keyLabel(&leaf.Key), NotAfter: leaf.NotAfter}
	if len(cas) > 0 {
		site.Issuer = &Issuer{Name: cas[0].Name, Key: keyLabel(&cas[0].Key), Inferred: cas[0].Inferred}
	}
	known := len(cas) > 0
	for _, ca := range cas {
		if isP256(&ca.Key) {
			site.P256CAs = append(site.P256CAs, ca.Name)
		}
		if ca.Key.Type == "EC" && ca.Key.Curve == "" {
			known = false
		}
	}
	switch {
	case len(site.P256CAs) > 0:
		site.Verdict.CA = "hit"
	case known:
		site.Verdict.CA = "clear"
	}
	site.Verdict.Leaf = "clear"
	if isP256(&leaf.Key) {
		site.Verdict.Leaf = "advise"
	}

	if name := groupName(state.CurveID); name != "" {
		site.Kex = &Kex{Name: name, PQ: pqRE.MatchString(name)}
		site.Verdict.Kex = "advise"
		if site.Kex.PQ {
			site.Verdict.Kex = "ok"
		}
	}
	return site
}
