package main

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

const (
	mailHostsMax = 3 // 1 つのドメインで確かめるメールサーバーの数
	mailBlocked  = "つながりませんでした。25番ポートは、家庭や会社の回線では出口でふさがれていることがあります"
)

func canConnect(host string, port int, timeout time.Duration) bool {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), timeout)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

// mailSeen は、もう確かめたドメインと、その結果を出したサイトを覚えておく。
type mailSeen map[string]struct {
	Host  string
	Total int
}

// mailChecker は、メールのサーバーにつなぐところを差し替えられるようにしたもの（テストのため）。
type mailChecker struct {
	connect func(host string, port int, timeout time.Duration) bool
	check   func(host string, port int, timeout time.Duration, starttls string) *Site
}

var defaultMailChecker = mailChecker{connect: canConnect, check: checkSite}

// checkMail は、host のドメインあてのメールを受けるサーバーに、25番ポートの STARTTLS でつないで確かめる。
// 同じドメインのサイトが続いたときは、つなぎ直さない。
func (c mailChecker) checkMail(query queryFunc, host string, timeout time.Duration, seen mailSeen) *MailResult {
	result := &MailResult{Servers: []*Site{}}
	apex := zoneApex(query, host)
	if apex == "" || !strings.Contains(apex, ".") {
		result.Error = "メールのドメインを見つけられませんでした"
		return result
	}
	result.Domain = apex
	if prev, ok := seen[apex]; ok {
		result.SameAs, result.Total = prev.Host, prev.Total
		return result
	}
	mx, ok := lookupMX(query, apex)
	if !ok {
		result.Error = dnsFailed
		return result
	}
	if len(mx) == 0 {
		result.Error = fmt.Sprintf("メールを受けるサーバーが登録されていません（%s に MX がない）", apex)
		return result
	}
	for _, m := range mx {
		if m.Name != "" {
			result.Total++
		}
	}
	if result.Total == 0 {
		result.Error = fmt.Sprintf("メールを受けない設定になっています（%s の MX が「.」）", apex)
		return result
	}
	short := min(timeout, 8*time.Second)
	for _, m := range mx {
		if m.Name == "" || len(result.Servers) >= mailHostsMax {
			continue
		}
		var site *Site
		switch {
		case !hostRE.MatchString(m.Name): // DNS から来た名前のうち、ホスト名の形でないものにはつながない
			site = emptySite(m.Name, 25, "サーバーの名前を読めませんでした")
		case !c.connect(m.Name, 25, short):
			site = emptySite(m.Name, 25, mailBlocked)
		default:
			site = c.check(m.Name, 25, timeout, "smtp")
		}
		priority := m.Priority
		site.StartTLS, site.Priority = "smtp", &priority
		result.Servers = append(result.Servers, site)
	}
	if seen != nil {
		seen[apex] = struct {
			Host  string
			Total int
		}{host, result.Total}
	}
	return result
}
