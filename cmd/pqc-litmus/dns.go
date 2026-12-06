package main

import (
	"encoding/hex"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// Numbers of the DNS record types.
const (
	typeCNAME  = 5
	typeSOA    = 6
	typeMX     = 15
	typeRRSIG  = 46
	typeDNSKEY = 48
	typeHTTPS  = 65
	typeCAA    = 257
)

// Numbers of the DNSSEC signing algorithms (the ones in the table of RFC 8624).
var dnssecAlgs = map[int]string{5: "RSA", 7: "RSA", 8: "RSA", 10: "RSA", 13: "P-256", 14: "P-384", 15: "Ed25519", 16: "Ed448"}

var (
	caaRE    = regexp.MustCompile(`^\d+\s+([A-Za-z0-9]+)\s+"?(.*?)"?$`)
	caaHexRE = regexp.MustCompile(`^\\#\s+\d+\s+([0-9A-Fa-f\s]+)$`)
	alpnRE   = regexp.MustCompile(`alpn="?([A-Za-z0-9,./_-]+)"?`)
	spaceRE  = regexp.MustCompile(`\s+`)
)

// parents lists name and the names above it, from the bottom up.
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
		return name + msg.paren(msg.algorithm(alg))
	}
	return msg.algorithm(alg)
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

// parseRRSIG takes the algorithm number and the signing zone out of an RRSIG (A 13 2 300 ... example.com. ...).
func parseRRSIG(data string) *rrsig {
	parts := strings.Fields(data)
	if len(parts) < 8 || !isDigits(parts[1]) {
		return nil
	}
	alg, _ := strconv.Atoi(parts[1])
	return &rrsig{Alg: alg, Signer: dnsName(parts[7])}
}

// findSignature looks for the signature on the answer for host. nil means there is none (the name is not signed).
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
		// When the answer is empty (a name without an A record, for one), the signature in the Authority section is used.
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

// parseDNSKEYAlg takes the algorithm number out of a DNSKEY (257 3 13 ...). It returns -1 when it cannot be read.
func parseDNSKEYAlg(data string) int {
	parts := strings.Fields(data)
	if len(parts) < 3 || !isDigits(parts[2]) {
		return -1
	}
	alg, _ := strconv.Atoi(parts[2])
	return alg
}

// zoneAlgs collects the signing algorithm numbers from the DNSKEYs of a zone. It is empty when the name is not a zone.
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

// checkDNSSEC checks whether the answer for host is signed with DNSSEC, and which signing
// algorithms the zone and the zones above it use.
func checkDNSSEC(query queryFunc, host string) DNSSEC {
	result := DNSSEC{Zones: []Zone{}}
	resp := query(host, "A", true)
	if resp == nil {
		result.Error = msg.dnsFailed
		return result
	}
	if resp.Status == 3 {
		result.Error = msg.noSuchName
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
			result.Zones = append(result.Zones, Zone{Zone: zone, Algs: algs, Label: strings.Join(labels, msg.and),
				P256: slices.Contains(algs, 13)})
		}
	}
	return result
}

// parseCAA takes the tag and the value out of a CAA record (0 issue "pki.goog").
func parseCAA(data string) (tag, value string, ok bool) {
	if m := caaRE.FindStringSubmatch(data); m != nil {
		return strings.ToLower(m[1]), strings.TrimSpace(m[2]), true
	}
	if m := caaHexRE.FindStringSubmatch(data); m != nil { // a server that does not know the type returns it in hex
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

// checkCAA looks for the setting that says which CAs may issue certificates (CAA), at host
// first and then at the names above it.
func checkCAA(query queryFunc, host string) CAA {
	result := CAA{Issue: []string{}, IssueWild: []string{}}
	for _, name := range parents(host, 2) {
		resp := query(name, "CAA", false)
		if resp == nil {
			result.Error = msg.dnsFailed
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
			value, _, _ = strings.Cut(value, ";") // the "; parameters" after the CA's name are dropped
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

// parseHTTPSALPN takes the alpn list out of an HTTPS record (1 . alpn=h3,h2 ...).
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

// checkHTTPSRecord checks whether the HTTPS record advertises HTTP/3.
func checkHTTPSRecord(query queryFunc, host string) HTTPSRecord {
	result := HTTPSRecord{ALPN: []string{}}
	resp := query(host, "HTTPS", false)
	if resp == nil {
		result.Error = msg.dnsFailed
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

// zoneApex finds the top name of the zone that host is in, by following SOA records. It is empty when none is found.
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
		// The SOA of the zone a CNAME points to is not the zone of this name, so it is not used.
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

// lookupMX lists the servers that receive mail (MX) in order of priority. ok is false when the DNS lookup fails.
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
