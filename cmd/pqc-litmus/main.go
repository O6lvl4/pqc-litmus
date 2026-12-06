// pqc-litmus は、サイトの証明書と鍵交換を調べて、日付の決まった変更に当てはまるかを出す。
//
// 日付が決まっているのは、Chrome が 2027年3月15日から、P-256 の鍵を使う認証局を信頼しない予定だという
// 変更だけ。きっかけは、米政府の 3 つの機関が 2026年12月2日に出した共同声明。
//
// openssl などの外のコマンドは使わない。TLS は Go の標準ライブラリ（crypto/tls）でつなぐ。
// --dns と --mail は DNS over HTTPS のサーバーに、--ct は crt.sh に、調べる名前を送る。
package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"time"
	"unicode/utf16"
)

// version は、配るときに -ldflags "-X main.version=v0.1.0" で入れる。
var version = ""

const usageText = `使い方: pqc-litmus [指定] サイトのアドレス...

サイトの証明書と鍵交換を調べて、日付の決まった変更（Chrome が 2027年3月15日から、
P-256 の鍵を使う認証局を信頼しない予定）に当てはまるかを出す。

  pqc-litmus example.com www.example.co.jp
  pqc-litmus -f domains.txt --markdown
  pqc-litmus -f domains.txt --markdown --save-json report.json

アドレスは example.com や https://example.com/ の形で渡す。

指定:
  -f, --file PATH     サイトのアドレスを 1 行に 1 つ書いたファイル（# より後ろは読まない）
  --json              JSON で出す
  --markdown          Markdown の表で出す
  --save-json PATH    画面に出すのとは別に、JSON をファイルに保存する
  --timeout 秒        1 サイトあたりの待ち時間（既定は 20）
  --strict            当てはまるサイトが 1 つでもあれば、終了コードを 2 にする
  --version           バージョンを出す

Web の証明書のほかの経路（どれにも、日付の決まった期限はない）:
  --dns               DNSSEC の署名の方式、CAA の指定、HTTPS レコードを調べる
  --mail              メールを受けるサーバー（MX）の証明書と鍵交換を、25番ポートで調べる
  --ssh               SSH のサーバーが申し出ている鍵交換と、サーバーの鍵を調べる
  --http3             HTTP/3 の鍵交換を調べる
  --keys              サイトが公開している署名用の鍵（JWKS）を調べる
  --all               --dns --mail --ssh --http3 --keys をまとめて指定する
  --starttls 種類     渡したアドレスを、メールのサーバーとして STARTTLS でつないで調べる（smtp、imap、pop3）
  --ssh-port PORT     SSH のポート（既定は 22）
  --doh URL           DNS を引くのに使う DNS over HTTPS のサーバー（既定は ` + dohDefault + `）
  --ct                渡したドメインの証明書の発行記録（CT ログ）を crt.sh で引いて、名前と認証局を一覧にする
  --names-only        --ct のときに、見つかった名前だけを 1 行に 1 つ出す
`

type options struct {
	hosts     []string
	file      string
	json      bool
	markdown  bool
	saveJSON  string
	timeout   int
	strict    bool
	dns       bool
	mail      bool
	ssh       bool
	http3     bool
	keys      bool
	all       bool
	starttls  string
	sshPort   int
	doh       string
	ct        bool
	namesOnly bool
	version   bool
}

// usageError は、指定のしかたが違うときのもの。終了コードは 2。
type usageError string

func (e usageError) Error() string { return string(e) }

// flagError は、指定を読めなかった理由を、日本語の文にする。
func flagError(err error) usageError {
	dashed := func(name string) string {
		if len(name) == 1 {
			return "-" + name
		}
		return "--" + name
	}
	msg := err.Error()
	if name, ok := strings.CutPrefix(msg, "flag provided but not defined: -"); ok {
		return usageError(fmt.Sprintf("知らない指定です（%s）", dashed(name)))
	}
	if name, ok := strings.CutPrefix(msg, "flag needs an argument: -"); ok {
		return usageError(fmt.Sprintf("値が要ります（%s）", dashed(name)))
	}
	return usageError(fmt.Sprintf("指定を読めませんでした（%s）", msg))
}

// parseArgs は、指定とアドレスを読む。アドレスは、指定の前にも後ろにも置ける。
func parseArgs(args []string) (*options, error) {
	o := &options{}
	fs := flag.NewFlagSet("pqc-litmus", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&o.file, "f", "", "")
	fs.StringVar(&o.file, "file", "", "")
	fs.BoolVar(&o.json, "json", false, "")
	fs.BoolVar(&o.markdown, "markdown", false, "")
	fs.StringVar(&o.saveJSON, "save-json", "", "")
	fs.IntVar(&o.timeout, "timeout", 20, "")
	fs.BoolVar(&o.strict, "strict", false, "")
	fs.BoolVar(&o.dns, "dns", false, "")
	fs.BoolVar(&o.mail, "mail", false, "")
	fs.BoolVar(&o.ssh, "ssh", false, "")
	fs.BoolVar(&o.http3, "http3", false, "")
	fs.BoolVar(&o.keys, "keys", false, "")
	fs.BoolVar(&o.all, "all", false, "")
	fs.StringVar(&o.starttls, "starttls", "", "")
	fs.IntVar(&o.sshPort, "ssh-port", 22, "")
	fs.StringVar(&o.doh, "doh", dohDefault, "")
	fs.BoolVar(&o.ct, "ct", false, "")
	fs.BoolVar(&o.namesOnly, "names-only", false, "")
	fs.BoolVar(&o.version, "version", false, "")
	// 「--」より後ろは、ハイフンで始まっていてもアドレスとして読む。
	var rest []string
	if i := slices.Index(args, "--"); i >= 0 {
		args, rest = args[:i], args[i+1:]
	}
	for len(args) > 0 {
		if err := fs.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil, err
			}
			return nil, flagError(err)
		}
		args = fs.Args()
		if len(args) > 0 {
			o.hosts = append(o.hosts, args[0])
			args = args[1:]
		}
	}
	o.hosts = append(o.hosts, rest...)
	if o.version {
		return o, nil
	}

	if o.all {
		o.dns, o.mail, o.ssh, o.http3, o.keys = true, true, true, true, true
	}
	if o.starttls != "" {
		if _, ok := starttlsPorts[o.starttls]; !ok {
			return nil, usageError("--starttls には smtp、imap、pop3 のどれかを渡してください")
		}
	}
	switch {
	case o.namesOnly && !o.ct:
		return nil, usageError("--names-only は --ct と一緒に使います")
	case o.ct && len(o.routes()) > 0:
		return nil, usageError("--ct は、ほかの経路の指定と一緒には使えません")
	case !strings.HasPrefix(strings.ToLower(o.doh), "https://"):
		return nil, usageError("--doh には https:// で始まる URL を渡してください")
	case o.sshPort <= 0 || o.sshPort >= 65536:
		return nil, usageError("--ssh-port には 1 から 65535 の数を渡してください")
	case len(o.hosts) == 0 && o.file == "":
		return nil, usageError("サイトのアドレスを渡してください")
	}
	return o, nil
}

// routes は、Web の証明書のほかに調べる経路の名前を返す。
func (o *options) routes() []string {
	var routes []string
	for _, r := range []struct {
		name string
		on   bool
	}{{"dns", o.dns}, {"mail", o.mail}, {"ssh", o.ssh}, {"http3", o.http3}, {"keys", o.keys}, {"starttls", o.starttls != ""}} {
		if r.on {
			routes = append(routes, r.name)
		}
	}
	return routes
}

// readHosts は、渡されたアドレスと、ファイルに書かれたアドレスを合わせる。
func readHosts(o *options) ([]string, error) {
	items := slices.Clone(o.hosts)
	if o.file == "" {
		return items, nil
	}
	raw, err := os.ReadFile(o.file)
	if err != nil {
		return nil, err
	}
	for line := range strings.Lines(decodeText(raw)) {
		line, _, _ = strings.Cut(line, "#")
		if line = strings.TrimSpace(line); line != "" {
			items = append(items, line)
		}
	}
	return items, nil
}

// decodeText は、ファイルの中身を文字列にする。Windows で作ったファイルは、先頭に BOM が付いていたり
// （メモ帳）、UTF-16 だったり（PowerShell の > や Out-File）する。BOM がなければ UTF-8 として読む。
func decodeText(raw []byte) string {
	switch {
	case bytes.HasPrefix(raw, []byte{0xEF, 0xBB, 0xBF}):
		return string(raw[3:])
	case bytes.HasPrefix(raw, []byte{0xFF, 0xFE}):
		return decodeUTF16(raw[2:], binary.LittleEndian)
	case bytes.HasPrefix(raw, []byte{0xFE, 0xFF}):
		return decodeUTF16(raw[2:], binary.BigEndian)
	}
	return string(raw)
}

func decodeUTF16(raw []byte, order binary.ByteOrder) string {
	units := make([]uint16, len(raw)/2)
	for i := range units {
		units[i] = order.Uint16(raw[2*i:])
	}
	return string(utf16.Decode(units))
}

func writeJSON(w io.Writer, report *Report) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(report)
}

func saveReport(report *Report, path string) error {
	if path == "" {
		return nil
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return writeJSON(f, report)
}

// toolLabel は、結果の「使ったもの」に出す名前。
func toolLabel() string {
	v := version
	if v == "" {
		// go install …@v0.1.0 で入れたときは、ここにバージョンが入っている。手元でビルドしたものには付けない。
		if info, ok := debug.ReadBuildInfo(); ok && strings.HasPrefix(info.Main.Version, "v") &&
			!strings.HasPrefix(info.Main.Version, "v0.0.0-") && !strings.Contains(info.Main.Version, "+dirty") {
			v = info.Main.Version
		}
	}
	goVersion := "Go " + strings.TrimPrefix(runtime.Version(), "go")
	if v == "" {
		return fmt.Sprintf("pqc-litmus（%s）", goVersion)
	}
	return fmt.Sprintf("pqc-litmus %s（%s）", v, goVersion)
}

func run(args []string, stdout, stderr io.Writer) int {
	o, err := parseArgs(args)
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprint(stdout, usageText)
		return 0
	}
	if err != nil {
		fmt.Fprintf(stderr, "pqc-litmus: %v\n使い方は pqc-litmus --help で見られます。\n", err)
		return 2
	}
	if o.version {
		fmt.Fprintln(stdout, toolLabel())
		return 0
	}
	items, err := readHosts(o)
	if err != nil {
		fmt.Fprintf(stderr, "pqc-litmus: ファイルを読めませんでした（%v）\n", err)
		return 1
	}

	out := bufio.NewWriter(stdout)
	defer out.Flush()
	report := &Report{
		CheckedAt:  time.Now().UTC().Format("2006-01-02T15:04:05Z"),
		Tool:       toolLabel(),
		ToolCanPQ:  true, // どのマシンでも X25519MLKEM768 を申し出る
		ChromeDate: chromeDate,
		Sites:      []*Site{},
	}
	save := func() bool {
		if err := saveReport(report, o.saveJSON); err != nil {
			fmt.Fprintf(stderr, "pqc-litmus: JSON を保存できませんでした（%v）\n", err)
			return false
		}
		return true
	}
	timeout := time.Duration(max(1, o.timeout)) * time.Second

	if o.ct {
		results := []CTResult{}
		failed := false
		checker := newCTChecker()
		for _, item := range items {
			if domain, _, ok := parseHost(item, 443); ok {
				results = append(results, checker.check(domain, max(timeout, 60*time.Second)))
			} else {
				results = append(results, CTResult{Domain: item, Names: []CTName{}, Issuers: []CTIssuer{}, Error: "アドレスとして読めませんでした"})
			}
			failed = failed || results[len(results)-1].Error != ""
		}
		report.CT = &results
		if !save() {
			return 1
		}
		switch {
		case o.json:
			_ = writeJSON(out, report)
		case o.namesOnly:
			printCTNames(out, report)
			for _, c := range results {
				if c.Error != "" {
					fmt.Fprintf(stderr, "%s：%s\n", c.Domain, c.Error)
				}
			}
		case o.markdown:
			printCTMarkdown(out, report)
		default:
			printCTText(out, report)
		}
		if failed {
			return 1
		}
		return 0
	}

	short := min(timeout, 8*time.Second) // DNS、SSH、HTTP/3、署名用の鍵は、短い待ち時間で切る
	query := func(name, rtype string, do bool) *dohResponse {
		return dohQuery(httpGet, o.doh, name, rtype, do, short)
	}
	seen := mailSeen{}
	for _, item := range items {
		defaultPort := 443
		if o.starttls != "" {
			defaultPort = starttlsPorts[o.starttls]
		}
		host, port, ok := parseHost(item, defaultPort)
		if !ok {
			report.Sites = append(report.Sites, emptySite(item, 443, "アドレスとして読めませんでした"))
			continue
		}
		site := checkSite(host, port, timeout, o.starttls)
		webPort := port
		if o.starttls != "" {
			webPort = 443
		}
		if o.dns {
			site.DNS = checkDNS(query, host)
		}
		if o.http3 {
			site.HTTP3 = checkHTTP3(host, webPort, short)
		}
		if o.keys {
			site.Keys = checkKeys(host, webPort, short, httpGet)
		}
		if o.ssh {
			site.SSH = checkSSH(host, o.sshPort, short)
		}
		if o.mail {
			site.Mail = defaultMailChecker.checkMail(query, host, timeout, seen)
		}
		report.Sites = append(report.Sites, site)
	}

	if routes := o.routes(); len(routes) > 0 {
		report.Routes = routes
		if o.dns || o.mail {
			report.DoH = o.doh
		}
	}
	if !save() {
		return 1
	}
	switch {
	case o.json:
		_ = writeJSON(out, report)
	case o.markdown:
		printMarkdown(out, report)
	default:
		printText(out, report)
	}

	// 終了コードを 2 にするのは、日付の決まった変更（Web の証明書）に当てはまるときだけ。
	if o.strict {
		for _, s := range report.Sites {
			if s.Verdict.CA == "hit" && s.StartTLS == "" {
				return 2
			}
		}
	}
	return 0
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}
