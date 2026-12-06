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

// getFunc は https の URL を 1 つ取ってくる。返すのは（HTTP の状態、本文、うまくいかなかった理由）。
type getFunc func(rawURL string, timeout time.Duration, limit int64, accept string) (int, []byte, string)

// httpGet は https だけを相手にする。転送には 3 回まで、https の行き先にだけ付いていく。
func httpGet(rawURL string, timeout time.Duration, limit int64, accept string) (int, []byte, string) {
	if !strings.HasPrefix(strings.ToLower(rawURL), "https://") {
		return 0, nil, "https ではない"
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
		return 0, nil, "つながりませんでした"
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("User-Agent", userAgent)
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, "つながりませんでした"
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, nil, fmt.Sprintf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return 0, nil, "つながりませんでした"
	}
	if int64(len(body)) > limit {
		return resp.StatusCode, nil, "大きすぎる"
	}
	return resp.StatusCode, body, ""
}

// loadJSON は本文を JSON として読む。読めなければ nil。
func loadJSON(body []byte) any {
	var v any
	if json.Unmarshal(body, &v) != nil {
		return nil
	}
	return v
}

// dohResponse は DNS over HTTPS（JSON の形）の答え。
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

// queryFunc は DNS を 1 回引く。うまくいかなければ nil。do を付けると、DNSSEC の署名も一緒に受け取る。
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

// parseDoH は DoH の答えを読む。リゾルバーによって、名前の末尾の点や、値の書き方が少しずつ違う。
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

// dnsName は、DNS の名前を、末尾の点を取って小文字にそろえる。
func dnsName(v any) string {
	s, _ := v.(string)
	return strings.ToLower(strings.TrimRight(strings.TrimSpace(s), "."))
}
