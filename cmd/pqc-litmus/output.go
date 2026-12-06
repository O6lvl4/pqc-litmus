package main

import (
	"fmt"
	"io"
	"slices"
	"strings"
)

// isWide reports whether a character takes the width of two columns, as Japanese characters do.
func isWide(r rune) bool {
	return (r >= 0x1100 && r <= 0x115F) || (r >= 0x2E80 && r <= 0xA4CF) || (r >= 0xAC00 && r <= 0xD7A3) ||
		(r >= 0xF900 && r <= 0xFAFF) || (r >= 0xFE30 && r <= 0xFE4F) || (r >= 0xFF00 && r <= 0xFF60) ||
		(r >= 0xFFE0 && r <= 0xFFE6)
}

// label pads the heading of a line so that the values of all lines start in the same column.
// The width is counted as it shows on screen, so a wide character counts as two.
func label(text string, indent int) string {
	width := 0
	for _, r := range text {
		if isWide(r) {
			width += 2
		} else {
			width++
		}
	}
	return strings.Repeat(" ", indent) + text + strings.Repeat(" ", max(2, msg.labelWidth-width))
}

func kexText(site *Site) string {
	if site.Kex == nil {
		return msg.unknown
	}
	return site.Kex.Name
}

func hostText(site *Site) string {
	if site.Port == 443 {
		return site.Host
	}
	return fmt.Sprintf("%s:%d", site.Host, site.Port)
}

func issuerOf(site *Site) Issuer {
	if site.Issuer == nil {
		return Issuer{Name: msg.unknown, Key: msg.unknown}
	}
	return *site.Issuer
}

func dateOf(notAfter string) string {
	if len(notAfter) >= 10 {
		return notAfter[:10]
	}
	if notAfter == "" {
		return msg.unknown
	}
	return notAfter
}

type tlsText struct{ CA, Leaf, Kex, NotAfter string }

// tlsParts words the result of a TLS peer that is not a web site (a mail server, for one), item by item.
//
// Only the web certificate has a date, so P-256 and classical key exchange are marked
// "no deadline is set" here.
func tlsParts(site *Site) tlsText {
	v, issuer := site.Verdict, issuerOf(site)
	notes := []string{msg.keyIs(issuer.Key)}
	if issuer.Inferred {
		notes = append(notes, msg.inferred)
	}
	if v.CA == "hit" {
		if !slices.Contains(site.P256CAs, issuer.Name) {
			notes = append(notes, msg.p256AboveOther(msg.list(site.P256CAs)))
		}
		notes = append(notes, msg.noDeadlineSet)
	}
	leaf := site.Leaf.Key
	if v.Leaf == "advise" {
		leaf += msg.paren(msg.noDeadlineSet)
	}
	kex := kexText(site)
	if v.Kex == "advise" {
		kex += msg.paren(msg.classical, msg.noDeadlineSet)
	}
	return tlsText{CA: issuer.Name + msg.paren(notes...), Leaf: leaf, Kex: kex, NotAfter: dateOf(site.Leaf.NotAfter)}
}

func tlsLines(site *Site, indent int) []string {
	if site.Error != "" {
		return []string{strings.Repeat(" ", indent) + msg.notChecked + msg.paren(site.Error)}
	}
	p := tlsParts(site)
	return []string{
		label(msg.issuer, indent) + p.CA,
		label(msg.leafKey, indent) + p.Leaf,
		label(msg.kex, indent) + p.Kex,
		label(msg.expires, indent) + p.NotAfter,
	}
}

func dnssecText(d DNSSEC) string {
	if d.Error != "" {
		return msg.unknown + msg.paren(d.Error)
	}
	if d.Signed == nil || !*d.Signed {
		return msg.dnssecUnused
	}
	var parts []string
	p256 := false
	for i, z := range d.Zones {
		prefix := ""
		if i > 0 {
			prefix = msg.parentZone
		}
		parts = append(parts, prefix+msg.zoneAlg(z.Zone, z.Label))
		p256 = p256 || z.P256
	}
	text := msg.list(parts)
	if text == "" {
		text = msg.dnssecNoAlg
	}
	if p256 {
		text += msg.then + msg.p256Signatures
	}
	return text
}

func caaText(c CAA) string {
	if c.Error != "" {
		return msg.unknown + msg.paren(c.Error)
	}
	values := func(items []string) string {
		out := make([]string, len(items))
		for i, v := range items {
			out[i] = v
			if v == "" || v == ";" {
				out[i] = msg.caaNoIssue
			}
		}
		return msg.list(out)
	}
	var parts []string
	if len(c.Issue) > 0 {
		parts = append(parts, values(c.Issue))
	}
	if len(c.IssueWild) > 0 && !slices.Equal(c.IssueWild, c.Issue) { // the same setting is not said twice
		parts = append(parts, msg.caaWildcard(values(c.IssueWild)))
	}
	if len(parts) == 0 {
		return msg.caaNone
	}
	return strings.Join(parts, msg.then) + msg.paren(msg.caaSetOn(c.Name))
}

func httpsRecordText(h HTTPSRecord) string {
	switch {
	case h.Error != "":
		return msg.unknown + msg.paren(h.Error)
	case !h.Present:
		return msg.httpsNone
	case h.H3:
		return msg.httpsH3 + msg.paren("alpn="+strings.Join(h.ALPN, ","))
	}
	return msg.httpsNoH3
}

func keysText(k *KeysResult) string {
	if k.Error != "" {
		return msg.notChecked + msg.paren(k.Error)
	}
	if !k.Found {
		return msg.notFound
	}
	var parts []string
	for _, src := range k.Sources {
		var order []string
		counts := map[string]int{}
		for _, key := range src.Keys {
			if counts[key.Label] == 0 {
				order = append(order, key.Label)
			}
			counts[key.Label]++
		}
		kinds := make([]string, len(order))
		for i, name := range order {
			kinds[i] = msg.keyCount(name, counts[name])
		}
		parts = append(parts, msg.list(kinds)+msg.paren(src.URL))
	}
	text := strings.Join(parts, msg.then)
	if k.P256 {
		text += msg.then + msg.p256Keys
	}
	return text
}

// sshTexts words the SSH result as one text for the key exchange and one for the host keys.
func sshTexts(s *SSHResult) (kex, keys string) {
	if s.Error != "" {
		return msg.notChecked + msg.paren(s.Error), ""
	}
	if len(s.PQKex) > 0 {
		kex = msg.sshOffersPQ + msg.paren(msg.list(s.PQKex))
	} else {
		kex = msg.sshOffersNoPQ + msg.paren(msg.noDeadlineSet)
	}
	names := make([]string, len(s.HostKey))
	for i, k := range s.HostKey {
		names[i] = k
		if strings.Contains(k, "nistp256") {
			names[i] += msg.paren("P-256", msg.noDeadlineSet)
		}
	}
	if len(names) == 0 {
		return kex, msg.unknown
	}
	return kex, msg.list(names)
}

func mailHead(m *MailResult) string {
	switch done := len(m.Servers); {
	case m.Error != "":
		return m.Error
	case m.SameAs != "":
		return msg.mailFor(m.Domain) + msg.paren(msg.mailShownUnder(m.SameAs))
	case m.Total > done:
		return msg.mailFor(m.Domain) + msg.paren(msg.mailServerCount(m.Total), msg.mailCheckedTop(done))
	}
	return msg.mailFor(m.Domain) + msg.paren(msg.mailServerCount(m.Total))
}

// extraLines words the results of the other routes as lines that follow the site.
func extraLines(s *Site) []string {
	var lines []string
	if s.DNS != nil {
		lines = append(lines,
			label(msg.dnssec, 2)+dnssecText(s.DNS.DNSSEC),
			label(msg.caa, 2)+caaText(s.DNS.CAA),
			label(msg.httpsRecord, 2)+httpsRecordText(s.DNS.HTTPS))
	}
	if s.HTTP3 != nil {
		lines = append(lines, label(msg.http3Kex, 2)+msg.http3[s.HTTP3.Status])
	}
	if s.Keys != nil {
		lines = append(lines, label(msg.signingKeys, 2)+keysText(s.Keys))
	}
	if s.SSH != nil {
		kex, keys := sshTexts(s.SSH)
		lines = append(lines, label(msg.sshKex, 2)+kex)
		if keys != "" {
			lines = append(lines, label(msg.sshHostKeys, 2)+keys)
		}
	}
	if s.Mail != nil {
		lines = append(lines, label(msg.mailServers, 2)+mailHead(s.Mail))
		for _, server := range s.Mail.Servers {
			lines = append(lines, "    "+server.Host)
			lines = append(lines, tlsLines(server, 6)...)
		}
	}
	return lines
}

// footnotes are the explanations put under the results when other routes were checked.
func footnotes(report *Report) []string {
	if len(report.Routes) == 0 {
		return nil
	}
	notes := []string{msg.onlyDated}
	if slices.Contains(report.Routes, "ssh") {
		notes = append(notes, msg.sshNote)
	}
	if slices.Contains(report.Routes, "dns") || slices.Contains(report.Routes, "mail") {
		notes = append(notes, msg.dnsAsked(report.DoH))
	}
	return notes
}

func printText(w io.Writer, report *Report) {
	for _, s := range report.Sites {
		fmt.Fprintln(w, hostText(s))
		if s.Error != "" || s.StartTLS != "" {
			for _, line := range append(tlsLines(s, 2), extraLines(s)...) {
				fmt.Fprintln(w, line)
			}
			fmt.Fprintln(w)
			continue
		}
		v, issuer := s.Verdict, issuerOf(s)
		caNote := msg.verdict[v.CA]
		if v.CA == "hit" {
			caNote += msg.then + msg.warningFromDate
			if !slices.Contains(s.P256CAs, issuer.Name) {
				caNote += msg.paren(msg.p256Above(msg.list(s.P256CAs)))
			}
		}
		keyNotes := []string{msg.keyIs(issuer.Key)}
		if issuer.Inferred {
			keyNotes = append(keyNotes, msg.inferred)
		}
		leafNote, kexNote := "", ""
		if v.Leaf == "advise" {
			leafNote = msg.paren(msg.noDeadline, msg.leafAdvice)
		}
		if v.Kex == "advise" {
			kexNote = msg.paren(msg.noDeadline, msg.kexAdvice)
		}
		fmt.Fprintf(w, "%s%s%s\n", label(msg.issuer, 2), issuer.Name, msg.paren(keyNotes...))
		fmt.Fprintf(w, "%s%s\n", label(msg.change, 2), caNote)
		fmt.Fprintf(w, "%s%s%s\n", label(msg.leafKey, 2), s.Leaf.Key, leafNote)
		fmt.Fprintf(w, "%s%s%s\n", label(msg.kex, 2), kexText(s), kexNote)
		fmt.Fprintf(w, "%s%s\n", label(msg.expires, 2), dateOf(s.Leaf.NotAfter))
		for _, line := range extraLines(s) {
			fmt.Fprintln(w, line)
		}
		fmt.Fprintln(w)
	}
	fmt.Fprintln(w, msg.checkedWith(report.Tool))
	for _, note := range footnotes(report) {
		fmt.Fprintln(w, note)
	}
}

// md takes the column separator and the line breaks out of a text that goes into a table cell.
func md(text string) string {
	return strings.ReplaceAll(strings.ReplaceAll(text, "|", `\|`), "\n", " ")
}

// mdHead writes the first row of a Markdown table and the line under it.
func mdHead(w io.Writer, columns ...string) {
	fmt.Fprintf(w, "| %s |\n|%s\n", strings.Join(columns, " | "), strings.Repeat(" --- |", len(columns)))
}

// printExtraMarkdown writes the results of the other routes as one small table per route.
func printExtraMarkdown(w io.Writer, report *Report) {
	sites := report.Sites
	has := func(pick func(*Site) bool) bool { return slices.ContainsFunc(sites, pick) }
	section := func(title string, columns ...string) {
		fmt.Fprintf(w, "\n%s\n\n", title)
		mdHead(w, columns...)
	}
	if has(func(s *Site) bool { return s.DNS != nil }) {
		section("DNS", msg.site, msg.dnssec, msg.caa, msg.httpsRecord)
		for _, s := range sites {
			if d := s.DNS; d != nil {
				fmt.Fprintf(w, "| %s | %s | %s | %s |\n", s.Host, md(dnssecText(d.DNSSEC)), md(caaText(d.CAA)),
					md(httpsRecordText(d.HTTPS)))
			}
		}
	}
	if has(func(s *Site) bool { return s.HTTP3 != nil }) {
		section("HTTP/3", msg.site, msg.http3Kex)
		for _, s := range sites {
			if s.HTTP3 != nil {
				fmt.Fprintf(w, "| %s | %s |\n", s.Host, msg.http3[s.HTTP3.Status])
			}
		}
	}
	if has(func(s *Site) bool { return s.Keys != nil }) {
		section(msg.signingKeys, msg.site, msg.signingKeys)
		for _, s := range sites {
			if s.Keys != nil {
				fmt.Fprintf(w, "| %s | %s |\n", s.Host, md(keysText(s.Keys)))
			}
		}
	}
	if has(func(s *Site) bool { return s.SSH != nil }) {
		section("SSH", msg.site, msg.sshKex, msg.sshHostKeys)
		for _, s := range sites {
			if s.SSH != nil {
				kex, keys := sshTexts(s.SSH)
				fmt.Fprintf(w, "| %s | %s | %s |\n", s.Host, md(kex), md(keys))
			}
		}
	}
	if has(func(s *Site) bool { return s.Mail != nil }) {
		section(msg.mailSection, msg.site, msg.mailServers, msg.issuer, msg.leafKey, msg.kex)
		for _, s := range sites {
			m := s.Mail
			if m == nil {
				continue
			}
			if len(m.Servers) == 0 {
				fmt.Fprintf(w, "| %s | %s | | | |\n", s.Host, md(mailHead(m)))
			}
			for _, server := range m.Servers {
				if server.Error != "" {
					fmt.Fprintf(w, "| %s | %s | %s | | |\n", s.Host, server.Host, msg.notChecked+msg.paren(server.Error))
				} else {
					p := tlsParts(server)
					fmt.Fprintf(w, "| %s | %s | %s | %s | %s |\n", s.Host, server.Host, md(p.CA), md(p.Leaf), md(p.Kex))
				}
			}
		}
	}
}

func printMarkdown(w io.Writer, report *Report) {
	mdHead(w, msg.site, msg.issuer, msg.issuerKey, msg.leafKey, msg.kex, msg.change)
	for _, s := range report.Sites {
		if s.Error != "" {
			fmt.Fprintf(w, "| %s | %s | | | | |\n", s.Host, msg.notChecked+msg.paren(s.Error))
			continue
		}
		issuer, verdict := issuerOf(s), msg.verdict[s.Verdict.CA]
		if s.StartTLS != "" {
			verdict = msg.notWebCert
		}
		fmt.Fprintf(w, "| %s | %s | %s | %s | %s | %s |\n", s.Host, issuer.Name, issuer.Key, s.Leaf.Key, kexText(s), verdict)
	}
	printExtraMarkdown(w, report)
	fmt.Fprintf(w, "\n%s\n", msg.checkedAt(report.CheckedAt, report.Tool))
	for _, note := range footnotes(report) {
		fmt.Fprintf(w, "\n%s\n", note)
	}
}

// ctTool names what a --ct result was checked with: this command and crt.sh.
func ctTool(report *Report) string {
	return msg.list([]string{report.Tool, "crt.sh"})
}

func printCTText(w io.Writer, report *Report) {
	missing := false
	for _, c := range *report.CT {
		fmt.Fprintln(w, msg.ctTitle(c.Domain))
		if c.Error != "" {
			fmt.Fprintf(w, "  %s\n\n", msg.notChecked+msg.paren(c.Error))
			continue
		}
		if len(c.Names) == 0 {
			fmt.Fprintf(w, "  %s\n\n", msg.notFound)
			continue
		}
		fmt.Fprintf(w, "  %s\n", msg.ctNamesHead)
		for _, n := range c.Names {
			fmt.Fprintf(w, "    %s  %s\n", n.Name, msg.list(n.Issuers))
		}
		fmt.Fprintf(w, "  %s\n", msg.ctKeysHead)
		for _, i := range c.Issuers {
			note := ""
			if i.P256 {
				note = msg.paren(msg.noDeadlineSet)
			}
			fmt.Fprintf(w, "    %s  %s%s  %s\n", i.Name, i.Key, note, msg.ctCertCount(i.Certs))
			missing = missing || i.Key == msg.keyNotLookedUp
		}
		fmt.Fprintln(w)
	}
	fmt.Fprintln(w, msg.checkedWith(ctTool(report)))
	fmt.Fprintln(w, msg.ctRecordsNote)
	if missing {
		fmt.Fprintln(w, msg.ctMissingNote)
	}
}

func printCTMarkdown(w io.Writer, report *Report) {
	for _, c := range *report.CT {
		fmt.Fprintf(w, "%s\n\n", msg.ctTitle(c.Domain))
		if c.Error != "" || len(c.Names) == 0 {
			text := msg.notFound
			if c.Error != "" {
				text = msg.notChecked + msg.paren(c.Error)
			}
			fmt.Fprintf(w, "%s\n\n", text)
			continue
		}
		mdHead(w, msg.ctName, msg.issuer)
		for _, n := range c.Names {
			fmt.Fprintf(w, "| %s | %s |\n", strings.ReplaceAll(md(n.Name), "*", `\*`), md(msg.list(n.Issuers)))
		}
		fmt.Fprintln(w)
		mdHead(w, msg.ctCA, msg.ctKeyInferred, msg.ctCerts)
		for _, i := range c.Issuers {
			fmt.Fprintf(w, "| %s | %s | %d |\n", md(i.Name), i.Key, i.Certs)
		}
		fmt.Fprintln(w)
	}
	fmt.Fprintln(w, msg.checkedAt(report.CheckedAt, ctTool(report)))
}

// printCTNames writes only the names, one per line. A wildcard name is not something to
// connect to, so it gets a # in front and a list file skips it.
func printCTNames(w io.Writer, report *Report) {
	for _, c := range *report.CT {
		for _, n := range c.Names {
			if strings.HasPrefix(n.Name, "*.") {
				fmt.Fprintf(w, "# %s\n", n.Name)
			} else {
				fmt.Fprintln(w, n.Name)
			}
		}
	}
}
