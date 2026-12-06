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

const ctIssuersMax = 20 // 証明書を 1 枚ずつ取ってきて鍵を推定する認証局の数

var cnRE = regexp.MustCompile(`CN\s*=\s*([^,/\n]+)`)

// cnOf は、「C=US, O=…, CN=E7」の形の名前から CN を取り出す。CN がなければ全体を返す。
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

// summarizeCT は、crt.sh の答えを、名前ごとと、認証局ごとにまとめる。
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
			issuer = "わからない"
		}
		info := issuers[issuer]
		if info == nil {
			info = &ctIssuerInfo{Name: issuer}
			issuers[issuer] = info
			issuerOrder = append(issuerOrder, info)
		}
		// 同じ証明書が、発行の前と後の 2 回記録されている。通し番号で 1 枚と数える。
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
			// 鍵を推定するために取ってくる証明書の候補。新しいものから 3 枚まで覚えておく。
			info.SampleIDs = append(info.SampleIDs, int(n))
			sort.Sort(sort.Reverse(sort.IntSlice(info.SampleIDs)))
			if len(info.SampleIDs) > 3 {
				info.SampleIDs = info.SampleIDs[:3]
			}
		}
		for _, line := range strings.Split(text(e["name_value"]), "\n") {
			name := dnsName(line)
			bare := strings.TrimPrefix(name, "*.")
			if !hostRE.MatchString(bare) || !isUnder(bare, domain) { // メールアドレスなどは外す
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

// firstCertificate は、本文の中の最初の PEM の証明書を読む。なければ nil。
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
	budget time.Duration // 認証局の鍵を推定するための証明書を取ってくるのに使う時間の上限
	sleep  func(time.Duration)
}

func newCTChecker() ctChecker {
	return ctChecker{get: httpGet, pause: 3 * time.Second, budget: 120 * time.Second, sleep: time.Sleep}
}

// fetchCert は、crt.sh から証明書を 1 枚取ってくる。答えないことが多いので、候補を替えながら 3 回まで試す。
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

// check は、証明書の発行記録（CT ログ）を crt.sh で引いて、名前と認証局を一覧にする。
func (c ctChecker) check(domain string, timeout time.Duration) CTResult {
	result := CTResult{Domain: domain, Names: []CTName{}, Issuers: []CTIssuer{}}
	u := fmt.Sprintf("%s?q=%s&output=json&exclude=expired", crtSh, url.QueryEscape(domain))
	var entries []any
	found, status := false, 0
	for attempt := range 2 { // crt.sh は時間切れになることがあるので、1 回だけやり直す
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
		reason := "crt.sh から返事がありませんでした"
		if status != 0 {
			reason = fmt.Sprintf("crt.sh が答えを返しませんでした（HTTP %d）", status)
		}
		result.Error = reason + "。時間をおいて、もう一度試してください"
		return result
	}
	names, issuers := summarizeCT(domain, entries)
	result.Names = names
	deadline := time.Now().Add(c.budget)
	for i, info := range issuers {
		// 認証局ごとに証明書を 1 枚取ってきて、付いている署名から認証局の鍵を推定する。
		issuer := CTIssuer{Name: info.Name, Certs: info.Certs, Key: "調べられなかった"}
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
