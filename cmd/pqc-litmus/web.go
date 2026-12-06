package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	userAgent     = "pqc-litmus"
	dohDefault    = "https://cloudflare-dns.com/dns-query"
	crtSh         = "https://crt.sh/"
	httpBodyLimit = 256 * 1024
)

// getFunc fetches one https URL. It returns the HTTP status, the body, and the reason when it
// did not work. The reason is only tested for being empty and is never shown to the user,
// so it is not in the message catalog.
type getFunc func(rawURL string, timeout time.Duration, limit int64, accept string) (int, []byte, string)

// httpGet talks to https only. It follows up to three redirects, and only to https destinations.
func httpGet(rawURL string, timeout time.Duration, limit int64, accept string) (int, []byte, string) {
	if !strings.HasPrefix(strings.ToLower(rawURL), "https://") {
		return 0, nil, "not https"
	}
	client := &http.Client{
		Timeout: timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > 3 || req.URL.Scheme != "https" {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return 0, nil, "could not connect"
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("User-Agent", userAgent)
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, "could not connect"
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, nil, fmt.Sprintf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return 0, nil, "could not connect"
	}
	if int64(len(body)) > limit {
		return resp.StatusCode, nil, "too large"
	}
	return resp.StatusCode, body, ""
}

// loadJSON reads the body as JSON. nil means it could not be read.
func loadJSON(body []byte) any {
	var v any
	if json.Unmarshal(body, &v) != nil {
		return nil
	}
	return v
}

// dohResponse is an answer from DNS over HTTPS (in its JSON form).
type dohResponse struct {
	Status    int
	AD        bool
	Answer    []dnsRecord
	Authority []dnsRecord
}

type dnsRecord struct {
	Name string
	Type int
	Data string
}

// queryFunc does one DNS lookup. nil means it failed. With do set, the DNSSEC signatures come with the answer.
type queryFunc func(name, rtype string, do bool) *dohResponse

func dohQuery(get getFunc, doh, name, rtype string, do bool, timeout time.Duration) *dohResponse {
	sep := "?"
	if strings.Contains(doh, "?") {
		sep = "&"
	}
	u := fmt.Sprintf("%s%sname=%s&type=%s", doh, sep, url.QueryEscape(name), rtype)
	if do {
		u += "&do=1"
	}
	status, body, errText := get(u, timeout, httpBodyLimit, "application/dns-json")
	if errText != "" || status != http.StatusOK {
		return nil
	}
	return parseDoH(body)
}

// parseDoH reads a DoH answer. Resolvers differ a little in the dot at the end of a name and in how they write values.
func parseDoH(body []byte) *dohResponse {
	obj, ok := loadJSON(body).(map[string]any)
	if !ok {
		return nil
	}
	resp := &dohResponse{}
	if n, ok := obj["Status"].(float64); ok {
		resp.Status = int(n)
	}
	resp.AD, _ = obj["AD"].(bool)
	read := func(section string) []dnsRecord {
		var out []dnsRecord
		items, _ := obj[section].([]any)
		for _, item := range items {
			rr, ok := item.(map[string]any)
			if !ok {
				continue
			}
			rec := dnsRecord{Name: dnsName(rr["name"])}
			if n, ok := rr["type"].(float64); ok {
				rec.Type = int(n)
			}
			if s, ok := rr["data"].(string); ok {
				rec.Data = strings.TrimSpace(s)
			} else if rr["data"] != nil {
				rec.Data = strings.TrimSpace(fmt.Sprint(rr["data"]))
			}
			out = append(out, rec)
		}
		return out
	}
	resp.Answer, resp.Authority = read("Answer"), read("Authority")
	return resp
}

// dnsName brings a DNS name to one form: without the dot at the end, in lower case.
func dnsName(v any) string {
	s, _ := v.(string)
	return strings.ToLower(strings.TrimRight(strings.TrimSpace(s), "."))
}
