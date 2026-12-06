package main

import (
	"fmt"
	"io"
	"slices"
	"strings"
)

var caText = map[string]string{"hit": "当てはまる", "clear": "当てはまらない", "unknown": "わからない"}

var http3Text = map[string]string{
	"pq":        "X25519MLKEM768",
	"classical": "従来の方式だけ（X25519MLKEM768 にはならない。期限は決まっていない）",
	"none":      "HTTP/3 では返事がない",
	"failed":    "HTTP/3 ではつながらなかった",
}

// isWide は、全角として 2 文字ぶんの幅を取る文字かどうか。
func isWide(r rune) bool {
	return (r >= 0x1100 && r <= 0x115F) || (r >= 0x2E80 && r <= 0xA4CF) || (r >= 0xAC00 && r <= 0xD7A3) ||
		(r >= 0xF900 && r <= 0xFAFF) || (r >= 0xFE30 && r <= 0xFE4F) || (r >= 0xFF00 && r <= 0xFF60) ||
		(r >= 0xFFE0 && r <= 0xFFE6)
}

// label は、行の見出しを、全角を 2 文字ぶんと数えて、ほかの行と同じ幅にそろえる。
func label(text string, indent int) string {
	width := 0
	for _, r := range text {
		if isWide(r) {
			width += 2
		} else {
			width++
		}
	}
	return strings.Repeat(" ", indent) + text + strings.Repeat(" ", max(2, 22-width))
}

func kexText(site *Site) string {
	if site.Kex == nil {
		return "わからない"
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
		return Issuer{Name: "わからない", Key: "わからない"}
	}
	return *site.Issuer
}

func dateOf(notAfter string) string {
	if len(notAfter) >= 10 {
		return notAfter[:10]
	}
	if notAfter == "" {
		return "わからない"
	}
	return notAfter
}

type tlsText struct{ CA, Leaf, Kex, NotAfter string }

// tlsParts は、Web ではない TLS の相手（メールのサーバーなど）の結果を、項目ごとの文にする。
//
// 日付が決まっているのは Web の証明書だけなので、P-256 や従来の鍵交換には「期限は決まっていない」と添える。
func tlsParts(site *Site) tlsText {
	v, issuer := site.Verdict, issuerOf(site)
	ca := fmt.Sprintf("%s（鍵は %s", issuer.Name, issuer.Key)
	if issuer.Inferred {
		ca += "。署名から推定"
	}
	if v.CA == "hit" {
		if !slices.Contains(site.P256CAs, issuer.Name) {
			ca += fmt.Sprintf("。上位の認証局（%s）の鍵が P-256", strings.Join(site.P256CAs, "、"))
		}
		ca += "。期限は決まっていない"
	}
	leaf := site.Leaf.Key
	if v.Leaf == "advise" {
		leaf += "（期限は決まっていない）"
	}
	kex := kexText(site)
	if v.Kex == "advise" {
		kex += "（従来の方式。期限は決まっていない）"
	}
	return tlsText{CA: ca + "）", Leaf: leaf, Kex: kex, NotAfter: dateOf(site.Leaf.NotAfter)}
}

func tlsLines(site *Site, indent int) []string {
	if site.Error != "" {
		return []string{strings.Repeat(" ", indent) + fmt.Sprintf("確かめられませんでした（%s）", site.Error)}
	}
	p := tlsParts(site)
	return []string{
		label("証明書を出した認証局", indent) + p.CA,
		label("サーバー証明書の鍵", indent) + p.Leaf,
		label("鍵交換", indent) + p.Kex,
		label("証明書の有効期限", indent) + p.NotAfter,
	}
}

func dnssecText(d DNSSEC) string {
	if d.Error != "" {
		return fmt.Sprintf("わからない（%s）", d.Error)
	}
	if d.Signed == nil || !*d.Signed {
		return "使っていない"
	}
	var parts []string
	p256 := false
	for i, z := range d.Zones {
		prefix := ""
		if i > 0 {
			prefix = "上位の "
		}
		parts = append(parts, fmt.Sprintf("%s%s は %s", prefix, z.Zone, z.Label))
		p256 = p256 || z.P256
	}
	text := strings.Join(parts, "、")
	if text == "" {
		text = "使っている（方式はわからない）"
	}
	if p256 {
		text += "。P-256 の署名に、期限は決まっていない"
	}
	return text
}

func caaText(c CAA) string {
	if c.Error != "" {
		return fmt.Sprintf("わからない（%s）", c.Error)
	}
	values := func(items []string) string {
		out := make([]string, len(items))
		for i, v := range items {
			out[i] = v
			if v == "" || v == ";" {
				out[i] = "発行を許していない"
			}
		}
		return strings.Join(out, "、")
	}
	var parts []string
	if len(c.Issue) > 0 {
		parts = append(parts, values(c.Issue))
	}
	if len(c.IssueWild) > 0 && !slices.Equal(c.IssueWild, c.Issue) { // 同じ指定なら、くり返さない
		parts = append(parts, "ワイルドカードの証明書は "+values(c.IssueWild))
	}
	if len(parts) == 0 {
		return "指定なし"
	}
	return fmt.Sprintf("%s（%s の指定）", strings.Join(parts, "。"), c.Name)
}

func httpsRecordText(h HTTPSRecord) string {
	switch {
	case h.Error != "":
		return fmt.Sprintf("わからない（%s）", h.Error)
	case !h.Present:
		return "なし"
	case h.H3:
		return fmt.Sprintf("HTTP/3 を案内している（alpn=%s）", strings.Join(h.ALPN, ","))
	}
	return "あり（HTTP/3 の案内はない）"
}

func keysText(k *KeysResult) string {
	if k.Error != "" {
		return fmt.Sprintf("確かめられませんでした（%s）", k.Error)
	}
	if !k.Found {
		return "見つかりませんでした"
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
			space := ""
			if name == "" || name[len(name)-1] < 128 { // 英数字で終わる名前のあとは、1 文字あける
				space = " "
			}
			kinds[i] = fmt.Sprintf("%s%sが %d 本", name, space, counts[name])
		}
		parts = append(parts, fmt.Sprintf("%s（%s）", strings.Join(kinds, "、"), src.URL))
	}
	text := strings.Join(parts, "。")
	if k.P256 {
		text += "。P-256 の鍵に、期限は決まっていない"
	}
	return text
}

// sshTexts は、SSH の結果を、鍵交換の文と、サーバーの鍵の文にする。
func sshTexts(s *SSHResult) (kex, keys string) {
	if s.Error != "" {
		return fmt.Sprintf("確かめられませんでした（%s）", s.Error), ""
	}
	if len(s.PQKex) > 0 {
		kex = fmt.Sprintf("耐量子暗号との組み合わせを申し出ている（%s）", strings.Join(s.PQKex, "、"))
	} else {
		kex = "従来の方式だけを申し出ている（期限は決まっていない）"
	}
	names := make([]string, len(s.HostKey))
	for i, k := range s.HostKey {
		names[i] = k
		if strings.Contains(k, "nistp256") {
			names[i] += "（P-256。期限は決まっていない）"
		}
	}
	if len(names) == 0 {
		return kex, "わからない"
	}
	return kex, strings.Join(names, "、")
}

func mailHead(m *MailResult) string {
	switch done := len(m.Servers); {
	case m.Error != "":
		return m.Error
	case m.SameAs != "":
		return fmt.Sprintf("%s あてのメール（%s のところに出した）", m.Domain, m.SameAs)
	case m.Total > done:
		return fmt.Sprintf("%s あてのメール（サーバーは %d つ。優先度の高い %d つを確かめた）", m.Domain, m.Total, done)
	}
	return fmt.Sprintf("%s あてのメール（サーバーは %d つ）", m.Domain, m.Total)
}

// extraLines は、ほかの経路の結果を、サイトの下に続ける行にする。
func extraLines(s *Site) []string {
	var lines []string
	if s.DNS != nil {
		lines = append(lines,
			label("DNSSEC の署名", 2)+dnssecText(s.DNS.DNSSEC),
			label("CAA の指定", 2)+caaText(s.DNS.CAA),
			label("HTTPS レコード", 2)+httpsRecordText(s.DNS.HTTPS))
	}
	if s.HTTP3 != nil {
		lines = append(lines, label("HTTP/3 の鍵交換", 2)+http3Text[s.HTTP3.Status])
	}
	if s.Keys != nil {
		lines = append(lines, label("公開している署名用の鍵", 2)+keysText(s.Keys))
	}
	if s.SSH != nil {
		kex, keys := sshTexts(s.SSH)
		lines = append(lines, label("SSH の鍵交換", 2)+kex)
		if keys != "" {
			lines = append(lines, label("SSH のサーバーの鍵", 2)+keys)
		}
	}
	if s.Mail != nil {
		lines = append(lines, label("メールを受けるサーバー", 2)+mailHead(s.Mail))
		for _, server := range s.Mail.Servers {
			lines = append(lines, "    "+server.Host)
			lines = append(lines, tlsLines(server, 6)...)
		}
	}
	return lines
}

// footnotes は、ほかの経路を調べたときに、結果の最後に添える説明。
func footnotes(report *Report) []string {
	if len(report.Routes) == 0 {
		return nil
	}
	notes := []string{"日付が決まっているのは、Web の証明書を出した認証局の鍵が P-256 の場合だけです。" +
		"ほかの場所の P-256 と、従来の方式の鍵交換には、期限が決まっていません。"}
	if slices.Contains(report.Routes, "ssh") {
		notes = append(notes, "SSH の一覧は、サーバーが申し出ている方式です。実際にどれを使うかは、つなぐ側との組み合わせで決まります。")
	}
	if slices.Contains(report.Routes, "dns") || slices.Contains(report.Routes, "mail") {
		notes = append(notes, fmt.Sprintf("DNS は %s に問い合わせました。", report.DoH))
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
		caNote := map[string]string{
			"hit":     "当てはまる。証明書がこのままなら、2027年3月15日から Chrome で警告画面が出る",
			"clear":   "当てはまらない",
			"unknown": "わからない",
		}[v.CA]
		if v.CA == "hit" && !slices.Contains(s.P256CAs, issuer.Name) {
			caNote += fmt.Sprintf("（P-256 の鍵を使っているのは上位の認証局：%s）", strings.Join(s.P256CAs, "、"))
		}
		inferred, leafNote, kexNote := "", "", ""
		if issuer.Inferred {
			inferred = "。署名から推定"
		}
		if v.Leaf == "advise" {
			leafNote = "（期限なし。Chrome は移すことを強く勧めている）"
		}
		if v.Kex == "advise" {
			kexNote = "（期限なし。Chrome と Mozilla は X25519MLKEM768 を勧めている）"
		}
		fmt.Fprintf(w, "%s%s（鍵は %s%s）\n", label("証明書を出した認証局", 2), issuer.Name, issuer.Key, inferred)
		fmt.Fprintf(w, "%s%s\n", label("2027年3月15日の変更", 2), caNote)
		fmt.Fprintf(w, "%s%s%s\n", label("サーバー証明書の鍵", 2), s.Leaf.Key, leafNote)
		fmt.Fprintf(w, "%s%s%s\n", label("鍵交換", 2), kexText(s), kexNote)
		fmt.Fprintf(w, "%s%s\n", label("証明書の有効期限", 2), dateOf(s.Leaf.NotAfter))
		for _, line := range extraLines(s) {
			fmt.Fprintln(w, line)
		}
		fmt.Fprintln(w)
	}
	fmt.Fprintf(w, "使ったもの：%s\n", report.Tool)
	for _, note := range footnotes(report) {
		fmt.Fprintln(w, note)
	}
}

// md は、表のセルに入れる文字から、列の区切りと改行を外す。
func md(text string) string {
	return strings.ReplaceAll(strings.ReplaceAll(text, "|", `\|`), "\n", " ")
}

// printExtraMarkdown は、ほかの経路の結果を、経路ごとの小さな表で出す。
func printExtraMarkdown(w io.Writer, report *Report) {
	sites := report.Sites
	has := func(pick func(*Site) bool) bool { return slices.ContainsFunc(sites, pick) }
	if has(func(s *Site) bool { return s.DNS != nil }) {
		fmt.Fprint(w, "\nDNS\n\n| サイト | DNSSEC の署名 | CAA の指定 | HTTPS レコード |\n| --- | --- | --- | --- |\n")
		for _, s := range sites {
			if d := s.DNS; d != nil {
				fmt.Fprintf(w, "| %s | %s | %s | %s |\n", s.Host, md(dnssecText(d.DNSSEC)), md(caaText(d.CAA)),
					md(httpsRecordText(d.HTTPS)))
			}
		}
	}
	if has(func(s *Site) bool { return s.HTTP3 != nil }) {
		fmt.Fprint(w, "\nHTTP/3\n\n| サイト | HTTP/3 の鍵交換 |\n| --- | --- |\n")
		for _, s := range sites {
			if s.HTTP3 != nil {
				fmt.Fprintf(w, "| %s | %s |\n", s.Host, http3Text[s.HTTP3.Status])
			}
		}
	}
	if has(func(s *Site) bool { return s.Keys != nil }) {
		fmt.Fprint(w, "\n公開している署名用の鍵\n\n| サイト | 公開している署名用の鍵 |\n| --- | --- |\n")
		for _, s := range sites {
			if s.Keys != nil {
				fmt.Fprintf(w, "| %s | %s |\n", s.Host, md(keysText(s.Keys)))
			}
		}
	}
	if has(func(s *Site) bool { return s.SSH != nil }) {
		fmt.Fprint(w, "\nSSH\n\n| サイト | SSH の鍵交換 | SSH のサーバーの鍵 |\n| --- | --- | --- |\n")
		for _, s := range sites {
			if s.SSH != nil {
				kex, keys := sshTexts(s.SSH)
				fmt.Fprintf(w, "| %s | %s | %s |\n", s.Host, md(kex), md(keys))
			}
		}
	}
	if has(func(s *Site) bool { return s.Mail != nil }) {
		fmt.Fprint(w, "\nメール\n\n| サイト | メールを受けるサーバー | 証明書を出した認証局 | サーバー証明書の鍵 | 鍵交換 |\n| --- | --- | --- | --- | --- |\n")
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
					fmt.Fprintf(w, "| %s | %s | 確かめられませんでした（%s） | | |\n", s.Host, server.Host, server.Error)
				} else {
					p := tlsParts(server)
					fmt.Fprintf(w, "| %s | %s | %s | %s | %s |\n", s.Host, server.Host, md(p.CA), md(p.Leaf), md(p.Kex))
				}
			}
		}
	}
}

func printMarkdown(w io.Writer, report *Report) {
	fmt.Fprintln(w, "| サイト | 証明書を出した認証局 | その認証局の鍵 | サーバー証明書の鍵 | 鍵交換 | 2027年3月15日の変更 |")
	fmt.Fprintln(w, "| --- | --- | --- | --- | --- | --- |")
	for _, s := range report.Sites {
		if s.Error != "" {
			fmt.Fprintf(w, "| %s | 確かめられませんでした（%s） | | | | |\n", s.Host, s.Error)
			continue
		}
		issuer, verdict := issuerOf(s), caText[s.Verdict.CA]
		if s.StartTLS != "" {
			verdict = "Web の証明書ではない"
		}
		fmt.Fprintf(w, "| %s | %s | %s | %s | %s | %s |\n", s.Host, issuer.Name, issuer.Key, s.Leaf.Key, kexText(s), verdict)
	}
	printExtraMarkdown(w, report)
	fmt.Fprintf(w, "\n確かめた日時：%s　使ったもの：%s\n", report.CheckedAt, report.Tool)
	for _, note := range footnotes(report) {
		fmt.Fprintf(w, "\n%s\n", note)
	}
}

func printCTText(w io.Writer, report *Report) {
	missing := false
	for _, c := range *report.CT {
		fmt.Fprintf(w, "%s の証明書の発行記録（crt.sh にある、有効期限内の証明書）\n", c.Domain)
		if c.Error != "" {
			fmt.Fprintf(w, "  確かめられませんでした（%s）\n\n", c.Error)
			continue
		}
		if len(c.Names) == 0 {
			fmt.Fprint(w, "  見つかりませんでした\n\n")
			continue
		}
		fmt.Fprintln(w, "  名前と、証明書を出した認証局")
		for _, n := range c.Names {
			fmt.Fprintf(w, "    %s  %s\n", n.Name, strings.Join(n.Issuers, "、"))
		}
		fmt.Fprintln(w, "  認証局の鍵（証明書に付いた署名から推定）")
		for _, i := range c.Issuers {
			note := ""
			if i.P256 {
				note = "（期限は決まっていない）"
			}
			fmt.Fprintf(w, "    %s  %s%s  %d 枚\n", i.Name, i.Key, note, i.Certs)
			missing = missing || i.Key == "調べられなかった"
		}
		fmt.Fprintln(w)
	}
	fmt.Fprintf(w, "使ったもの：%s、crt.sh\n", report.Tool)
	fmt.Fprintln(w, "ここに出るのは発行の記録です。いまサーバーに入っている証明書は、名前を 1 つずつ渡して確かめてください。")
	if missing {
		fmt.Fprintln(w, "「調べられなかった」は、crt.sh が証明書を返さなかった認証局です。時間をおいて、もう一度試してください。")
	}
}

func printCTMarkdown(w io.Writer, report *Report) {
	for _, c := range *report.CT {
		fmt.Fprintf(w, "%s の証明書の発行記録（crt.sh にある、有効期限内の証明書）\n\n", c.Domain)
		if c.Error != "" || len(c.Names) == 0 {
			text := "見つかりませんでした"
			if c.Error != "" {
				text = fmt.Sprintf("確かめられませんでした（%s）", c.Error)
			}
			fmt.Fprintf(w, "%s\n\n", text)
			continue
		}
		fmt.Fprint(w, "| 名前 | 証明書を出した認証局 |\n| --- | --- |\n")
		for _, n := range c.Names {
			fmt.Fprintf(w, "| %s | %s |\n", strings.ReplaceAll(md(n.Name), "*", `\*`), md(strings.Join(n.Issuers, "、")))
		}
		fmt.Fprint(w, "\n| 認証局 | 鍵（署名から推定） | 枚数 |\n| --- | --- | --- |\n")
		for _, i := range c.Issuers {
			fmt.Fprintf(w, "| %s | %s | %d |\n", md(i.Name), i.Key, i.Certs)
		}
		fmt.Fprintln(w)
	}
	fmt.Fprintf(w, "確かめた日時：%s　使ったもの：%s、crt.sh\n", report.CheckedAt, report.Tool)
}

// printCTNames は、名前だけを 1 行に 1 つ出す。ワイルドカードの名前は、つなぐ相手にならないので # を付ける。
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
