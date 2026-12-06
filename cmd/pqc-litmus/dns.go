package main

import (
	"encoding/hex"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// DNS のレコードの型の番号
const (
	typeCNAME  = 5
	typeSOA    = 6
	typeMX     = 15
	typeRRSIG  = 46
	typeDNSKEY = 48
	typeHTTPS  = 65
	typeCAA    = 257
)

// DNSSEC の署名の方式の番号（RFC 8624 の表にあるもの）
var dnssecAlgs = map[int]string{5: "RSA", 7: "RSA", 8: "RSA", 10: "RSA", 13: "P-256", 14: "P-384", 15: "Ed25519", 16: "Ed448"}

var (
	caaRE    = regexp.MustCompile(`^\d+\s+([A-Za-z0-9]+)\s+"?(.*?)"?$`)
	caaHexRE = regexp.MustCompile(`^\\#\s+\d+\s+([0-9A-Fa-f\s]+)$`)
	alpnRE   = regexp.MustCompile(`alpn="?([A-Za-z0-9,./_-]+)"?`)
	spaceRE  = regexp.MustCompile(`\s+`)
)

const dnsFailed = "DNS を引けませんでした"

// parents は、name と、その上位の名前を、下から順に並べる。
func parents(name string, minLabels int) []string {
	labels := strings.Split(name, ".")
	var out []string
	for i := 0; i <= len(labels)-minLabels; i++ {
		out = append(out, strings.Join(labels[i:], "."))
	}
	return out
}

func isUnder(name, zone string) bool {
	return name == zone || strings.HasSuffix(name, "."+zone)
}

func dnssecAlgLabel(alg int) string {
	if name, ok := dnssecAlgs[alg]; ok {
		return fmt.Sprintf("%s（方式 %d）", name, alg)
	}
	return fmt.Sprintf("方式 %d", alg)
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

type rrsig struct {
	Alg    int
	Signer string
}

// parseRRSIG は、RRSIG の中身（A 13 2 300 … example.com. …）から、方式の番号と、署名したゾーンを取り出す。
func parseRRSIG(data string) *rrsig {
	parts := strings.Fields(data)
	if len(parts) < 8 || !isDigits(parts[1]) {
		return nil
	}
	alg, _ := strconv.Atoi(parts[1])
	return &rrsig{Alg: alg, Signer: dnsName(parts[7])}
}

// findSignature は、host の答えに付いている署名を探す。見つからなければ nil（署名されていない）。
func findSignature(resp *dohResponse, host string) *rrsig {
	type named struct {
		name string
		sig  *rrsig
	}
	var sigs []named
	for _, rr := range resp.Answer {
		if rr.Type == typeRRSIG {
			if sig := parseRRSIG(rr.Data); sig != nil {
				sigs = append(sigs, named{rr.Name, sig})
			}
		}
	}
	for _, s := range sigs {
		if s.name == host {
			return s.sig
		}
	}
	if len(sigs) == 0 {
		// 答えが空のとき（A レコードがない名前など）は、Authority に付いた署名を見る。
		for _, rr := range resp.Authority {
			if rr.Type == typeRRSIG {
				if sig := parseRRSIG(rr.Data); sig != nil && sig.Signer != "" && isUnder(host, sig.Signer) {
					return sig
				}
			}
		}
	}
	return nil
}

// parseDNSKEYAlg は、DNSKEY の中身（257 3 13 …）から、方式の番号を取り出す。読めなければ -1。
func parseDNSKEYAlg(data string) int {
	parts := strings.Fields(data)
	if len(parts) < 3 || !isDigits(parts[2]) {
		return -1
	}
	alg, _ := strconv.Atoi(parts[2])
	return alg
}

// zoneAlgs は、ゾーンの DNSKEY から、署名の方式の番号を集める。その名前がゾーンでなければ空。
func zoneAlgs(query queryFunc, zone string) []int {
	var algs []int
	resp := query(zone, "DNSKEY", false)
	if resp == nil {
		return nil
	}
	for _, rr := range resp.Answer {
		if rr.Type == typeDNSKEY && rr.Name == zone {
			if alg := parseDNSKEYAlg(rr.Data); alg >= 0 && !slices.Contains(algs, alg) {
				algs = append(algs, alg)
			}
		}
	}
	sort.Ints(algs)
	return algs
}

// checkDNSSEC は、host の答えが DNSSEC で署名されているかと、上位のゾーンまでの署名の方式を調べる。
func checkDNSSEC(query queryFunc, host string) DNSSEC {
	result := DNSSEC{Zones: []Zone{}}
	resp := query(host, "A", true)
	if resp == nil {
		result.Error = dnsFailed
		return result
	}
	if resp.Status == 3 {
		result.Error = "この名前は DNS にありません"
		return result
	}
	signed := false
	sig := findSignature(resp, host)
	if sig == nil {
		result.Signed = &signed
		return result
	}
	signed = true
	result.Signed = &signed
	result.Validated = resp.AD
	for _, zone := range parents(sig.Signer, 1) {
		algs := zoneAlgs(query, zone)
		if len(algs) == 0 && zone == sig.Signer {
			algs = []int{sig.Alg}
		}
		if len(algs) > 0 {
			labels := make([]string, len(algs))
			for i, a := range algs {
				labels[i] = dnssecAlgLabel(a)
			}
			result.Zones = append(result.Zones, Zone{Zone: zone, Algs: algs, Label: strings.Join(labels, " と "),
				P256: slices.Contains(algs, 13)})
		}
	}
	return result
}

// parseCAA は、CAA の中身（0 issue "pki.goog"）から、タグと値を取り出す。
func parseCAA(data string) (tag, value string, ok bool) {
	if m := caaRE.FindStringSubmatch(data); m != nil {
		return strings.ToLower(m[1]), strings.TrimSpace(m[2]), true
	}
	if m := caaHexRE.FindStringSubmatch(data); m != nil { // 型を知らないサーバーは、16 進のまま返す
		raw, err := hex.DecodeString(spaceRE.ReplaceAllString(m[1], ""))
		if err != nil {
			return "", "", false
		}
		if len(raw) >= 2 && len(raw) >= 2+int(raw[1]) {
			n := 2 + int(raw[1])
			return strings.ToLower(string(raw[2:n])), strings.TrimSpace(string(raw[n:])), true
		}
	}
	return "", "", false
}

// checkCAA は、証明書を出してよい認証局の指定（CAA）を、host から上位の名前へ順に探す。
func checkCAA(query queryFunc, host string) CAA {
	result := CAA{Issue: []string{}, IssueWild: []string{}}
	for _, name := range parents(host, 2) {
		resp := query(name, "CAA", false)
		if resp == nil {
			result.Error = dnsFailed
			return result
		}
		found := false
		for _, rr := range resp.Answer {
			if rr.Type != typeCAA {
				continue
			}
			tag, value, ok := parseCAA(rr.Data)
			if !ok {
				continue
			}
			found = true
			value, _, _ = strings.Cut(value, ";") // 認証局の名前のあとの「; 条件」は落とす
			value = strings.TrimSpace(value)
			switch {
			case tag == "issue" && !slices.Contains(result.Issue, value):
				result.Issue = append(result.Issue, value)
			case tag == "issuewild" && !slices.Contains(result.IssueWild, value):
				result.IssueWild = append(result.IssueWild, value)
			}
		}
		if found {
			result.Name = name
			return result
		}
	}
	return result
}

// parseHTTPSALPN は、HTTPS レコードの中身（1 . alpn=h3,h2 …）から、alpn の一覧を取り出す。
func parseHTTPSALPN(data string) []string {
	m := alpnRE.FindStringSubmatch(data)
	if m == nil {
		return nil
	}
	var out []string
	for _, p := range strings.Split(m[1], ",") {
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// checkHTTPSRecord は、HTTPS レコードで、HTTP/3 を案内しているかを調べる。
func checkHTTPSRecord(query queryFunc, host string) HTTPSRecord {
	result := HTTPSRecord{ALPN: []string{}}
	resp := query(host, "HTTPS", false)
	if resp == nil {
		result.Error = dnsFailed
		return result
	}
	for _, rr := range resp.Answer {
		if rr.Type != typeHTTPS {
			continue
		}
		result.Present = true
		for _, p := range parseHTTPSALPN(rr.Data) {
			if !slices.Contains(result.ALPN, p) {
				result.ALPN = append(result.ALPN, p)
			}
			if p == "h3" || strings.HasPrefix(p, "h3-") {
				result.H3 = true
			}
		}
	}
	return result
}

func checkDNS(query queryFunc, host string) *DNSResult {
	return &DNSResult{DNSSEC: checkDNSSEC(query, host), CAA: checkCAA(query, host), HTTPS: checkHTTPSRecord(query, host)}
}

// zoneApex は、host が入っているゾーンのいちばん上の名前を、SOA をたどって探す。見つからなければ空。
func zoneApex(query queryFunc, host string) string {
	for _, name := range parents(host, 1) {
		resp := query(name, "SOA", false)
		if resp == nil {
			return ""
		}
		hasCNAME := false
		for _, rr := range resp.Answer {
			if rr.Type == typeSOA && rr.Name == name {
				return name
			}
			if rr.Type == typeCNAME {
				hasCNAME = true
			}
		}
		// CNAME の先のゾーンの SOA は、この名前のゾーンではないので使わない。
		if !hasCNAME {
			for _, rr := range resp.Authority {
				if rr.Type == typeSOA && rr.Name != "" && isUnder(name, rr.Name) {
					return rr.Name
				}
			}
		}
	}
	return ""
}

type mxRecord struct {
	Priority int
	Name     string
}

func parseMX(data string) (mxRecord, bool) {
	parts := strings.Fields(data)
	if len(parts) != 2 || !isDigits(parts[0]) {
		return mxRecord{}, false
	}
	priority, _ := strconv.Atoi(parts[0])
	return mxRecord{Priority: priority, Name: dnsName(parts[1])}, true
}

// lookupMX は、メールを受けるサーバー（MX）を、優先度の順に並べる。DNS を引けなければ ok が false。
func lookupMX(query queryFunc, domain string) (records []mxRecord, ok bool) {
	resp := query(domain, "MX", false)
	if resp == nil {
		return nil, false
	}
	for _, rr := range resp.Answer {
		if rr.Type == typeMX {
			if mx, good := parseMX(rr.Data); good && !slices.Contains(records, mx) {
				records = append(records, mx)
			}
		}
	}
	sort.Slice(records, func(i, j int) bool {
		if records[i].Priority != records[j].Priority {
			return records[i].Priority < records[j].Priority
		}
		return records[i].Name < records[j].Name
	})
	return records, true
}
