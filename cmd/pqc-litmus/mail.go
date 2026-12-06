package main

import (
	"net"
	"strconv"
	"strings"
	"time"
)

const mailHostsMax = 3 // how many mail servers are checked for one domain

func canConnect(host string, port int, timeout time.Duration) bool {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), timeout)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

// mailSeen remembers the domains already checked, and the site their result was shown under.
type mailSeen map[string]struct {
	Host  string
	Total int
}

// mailChecker lets the part that connects to a mail server be swapped out (for the tests).
type mailChecker struct {
	connect func(host string, port int, timeout time.Duration) bool
	check   func(host string, port int, timeout time.Duration, starttls string) *Site
}

var defaultMailChecker = mailChecker{connect: canConnect, check: checkSite}

// checkMail connects to the servers that receive mail for host's domain, with STARTTLS on port 25,
// and checks them. A later site of the same domain does not make it connect again.
func (c mailChecker) checkMail(query queryFunc, host string, timeout time.Duration, seen mailSeen) *MailResult {
	result := &MailResult{Servers: []*Site{}}
	apex := zoneApex(query, host)
	if apex == "" || !strings.Contains(apex, ".") {
		result.Error = msg.noMailDomain
		return result
	}
	result.Domain = apex
	if prev, ok := seen[apex]; ok {
		result.SameAs, result.Total = prev.Host, prev.Total
		return result
	}
	mx, ok := lookupMX(query, apex)
	if !ok {
		result.Error = msg.dnsFailed
		return result
	}
	if len(mx) == 0 {
		result.Error = msg.noMX(apex)
		return result
	}
	for _, m := range mx {
		if m.Name != "" {
			result.Total++
		}
	}
	if result.Total == 0 {
		result.Error = msg.nullMX(apex)
		return result
	}
	short := min(timeout, 8*time.Second)
	for _, m := range mx {
		if m.Name == "" || len(result.Servers) >= mailHostsMax {
			continue
		}
		var site *Site
		switch {
		case !hostRE.MatchString(m.Name): // a name from DNS that does not look like a host name is not connected to
			site = emptySite(m.Name, 25, msg.badServerName)
		case !c.connect(m.Name, 25, short):
			site = emptySite(m.Name, 25, msg.mailBlocked)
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
