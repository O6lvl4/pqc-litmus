package main

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
)

const ctIssuersMax = 20 // how many CAs get their key inferred, each from one fetched certificate

var cnRE = regexp.MustCompile(`CN\s*=\s*([^,/\n]+)`)

// cnOf takes the CN out of a name written as "C=US, O=..., CN=E7". Without a CN it returns the whole name.
func cnOf(dn string) string {
	if m := cnRE.FindStringSubmatch(dn); m != nil {
		return strings.TrimSpace(m[1])
	}
	return strings.TrimSpace(dn)
}

type ctIssuerInfo struct {
	Name      string
	Certs     int
	SampleIDs []int
}

// summarizeCT groups the answer of crt.sh by name and by CA.
func summarizeCT(domain string, entries []any) ([]CTName, []*ctIssuerInfo) {
	names := map[string][]string{}
	issuers := map[string]*ctIssuerInfo{}
	var issuerOrder []*ctIssuerInfo
	seen := map[string]bool{}
	text := func(v any) string {
		s, _ := v.(string)
		return s
	}
	for _, item := range entries {
		e, ok := item.(map[string]any)
		if !ok {
			continue
		}
		issuer := cnOf(text(e["issuer_name"]))
		if issuer == "" {
			issuer = msg.unknown
		}
		info := issuers[issuer]
		if info == nil {
			info = &ctIssuerInfo{Name: issuer}
			issuers[issuer] = info
			issuerOrder = append(issuerOrder, info)
		}
		// The same certificate is logged twice, before and after it is issued. By its serial number it counts as one.
		serial := e["serial_number"]
		if s, isString := serial.(string); serial == nil || (isString && s == "") {
			serial = e["id"]
		}
		key := fmt.Sprintf("%v|%v", e["issuer_ca_id"], serial)
		if !seen[key] {
			seen[key] = true
			info.Certs++
		}
		if n, ok := e["id"].(float64); ok && n == float64(int(n)) && !slices.Contains(info.SampleIDs, int(n)) {
			// Candidates for the certificate to fetch when the key is inferred. The three newest are kept.
			info.SampleIDs = append(info.SampleIDs, int(n))
			sort.Sort(sort.Reverse(sort.IntSlice(info.SampleIDs)))
			if len(info.SampleIDs) > 3 {
				info.SampleIDs = info.SampleIDs[:3]
			}
		}
		for _, line := range strings.Split(text(e["name_value"]), "\n") {
			name := dnsName(line)
			bare := strings.TrimPrefix(name, "*.")
			if !hostRE.MatchString(bare) || !isUnder(bare, domain) { // mail addresses and the like are left out
				continue
			}
			if !slices.Contains(names[name], issuer) {
				names[name] = append(names[name], issuer)
			}
		}
	}
	ordered := make([]string, 0, len(names))
	for name := range names {
		ordered = append(ordered, name)
	}
	sort.Slice(ordered, func(i, j int) bool {
		a, b := ordered[i], ordered[j]
		wa, wb := strings.HasPrefix(a, "*."), strings.HasPrefix(b, "*.")
		if wa != wb {
			return !wa
		}
		return strings.TrimPrefix(a, "*.") < strings.TrimPrefix(b, "*.")
	})
	result := make([]CTName, len(ordered))
	for i, name := range ordered {
		result[i] = CTName{Name: name, Issuers: names[name]}
	}
	sort.SliceStable(issuerOrder, func(i, j int) bool {
		if issuerOrder[i].Certs != issuerOrder[j].Certs {
			return issuerOrder[i].Certs > issuerOrder[j].Certs
		}
		return issuerOrder[i].Name < issuerOrder[j].Name
	})
	return result, issuerOrder
}

// firstCertificate reads the first PEM certificate in the body. nil means there is none.
func firstCertificate(body []byte) *x509.Certificate {
	for {
		block, rest := pem.Decode(body)
		if block == nil {
			return nil
		}
		if block.Type == "CERTIFICATE" {
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil
			}
			return cert
		}
		body = rest
	}
}

type ctChecker struct {
	get    getFunc
	pause  time.Duration
	budget time.Duration // the most time to spend on fetching the certificates the CA keys are inferred from
	sleep  func(time.Duration)
}

func newCTChecker() ctChecker {
	return ctChecker{get: httpGet, pause: 3 * time.Second, budget: 120 * time.Second, sleep: time.Sleep}
}

// fetchCert fetches one certificate from crt.sh. crt.sh often does not answer, so it tries
// up to three times, with another candidate each time.
func (c ctChecker) fetchCert(ids []int, pause time.Duration, deadline time.Time) *x509.Certificate {
	for attempt := range 3 {
		if len(ids) == 0 || time.Now().After(deadline) {
			break
		}
		if attempt > 0 {
			c.sleep(pause)
		}
		u := fmt.Sprintf("%s?d=%d", crtSh, ids[attempt%len(ids)])
		status, body, errText := c.get(u, 20*time.Second, httpBodyLimit, "application/x-pem-file, */*")
		if errText == "" && status == http.StatusOK {
			if cert := firstCertificate(body); cert != nil {
				return cert
			}
		}
	}
	return nil
}

// check looks up the certificate issuance records (CT logs) on crt.sh and lists the names and the CAs.
func (c ctChecker) check(domain string, timeout time.Duration) CTResult {
	result := CTResult{Domain: domain, Names: []CTName{}, Issuers: []CTIssuer{}}
	u := fmt.Sprintf("%s?q=%s&output=json&exclude=expired", crtSh, url.QueryEscape(domain))
	var entries []any
	found, status := false, 0
	for attempt := range 2 { // crt.sh sometimes times out, so it gets one more try
		if attempt > 0 {
			c.sleep(c.pause)
		}
		var body []byte
		var errText string
		status, body, errText = c.get(u, timeout, 64*1024*1024, "application/json")
		if errText == "" && status == http.StatusOK {
			if list, ok := loadJSON(body).([]any); ok {
				entries, found = list, true
				break
			}
		}
	}
	if !found {
		reason := msg.ctNoReply
		if status != 0 {
			reason = msg.ctNoAnswer(status)
		}
		result.Error = reason + msg.then + msg.tryLater
		return result
	}
	names, issuers := summarizeCT(domain, entries)
	result.Names = names
	deadline := time.Now().Add(c.budget)
	for i, info := range issuers {
		// One certificate is fetched for each CA, and the CA's key is inferred from the signature on it.
		issuer := CTIssuer{Name: info.Name, Certs: info.Certs, Key: msg.keyNotLookedUp}
		if i < ctIssuersMax {
			if cert := c.fetchCert(info.SampleIDs, min(c.pause, time.Second), deadline); cert != nil {
				key := issuerKeyFromSignature(cert.SignatureAlgorithm)
				issuer.Key, issuer.P256, issuer.Inferred = keyLabel(key), isP256(key), key != nil
			}
		}
		result.Issuers = append(result.Issuers, issuer)
	}
	return result
}
