// pqc-litmus checks a site's certificate and key exchange, and says whether the change with
// a set date applies to it.
//
// Only one change has a date: Chrome plans to stop trusting certificate authorities that use
// P-256 keys from March 15, 2027. It followed a joint statement that three U.S. government
// agencies issued on December 2, 2026.
//
// No outside command such as openssl is used. TLS goes through Go's standard library
// (crypto/tls). --dns and --mail send the names being checked to a DNS over HTTPS server,
// and --ct sends them to crt.sh.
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

// version is set when a release is built, with -ldflags "-X main.version=v0.2.0".
var version = ""

type options struct {
	hosts     []string
	file      string
	json      bool
	markdown  bool
	saveJSON  string
	timeout   int
	strict    bool
	lang      string
	langGiven bool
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

// usageError is for options given the wrong way. The exit code is 2.
type usageError string

func (e usageError) Error() string { return string(e) }

// flagError says why the options could not be read, in the user's language.
// The flag package only has English sentences, so its error is recognized by how it starts.
func flagError(err error) usageError {
	dashed := func(name string) string {
		if len(name) == 1 {
			return "-" + name
		}
		return "--" + name
	}
	text := err.Error()
	if name, ok := strings.CutPrefix(text, "flag provided but not defined: -"); ok {
		return usageError(msg.unknownOption + msg.paren(dashed(name)))
	}
	if name, ok := strings.CutPrefix(text, "flag needs an argument: -"); ok {
		return usageError(msg.needsValue + msg.paren(dashed(name)))
	}
	return usageError(msg.badOptions + msg.paren(text))
}

// parseArgs reads the options and the addresses. An address may come before or after an option.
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
	// run has already chosen the language (see langArg). Here the value is only kept, to be checked below.
	fs.Func("lang", "", func(value string) error {
		o.lang, o.langGiven = value, true
		return nil
	})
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
	// Whatever follows "--" is read as an address, even if it starts with a hyphen.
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
			return nil, usageError(msg.starttlsValue)
		}
	}
	switch {
	case o.langGiven && langOf(o.lang) == "":
		return nil, usageError(msg.langValue)
	case o.namesOnly && !o.ct:
		return nil, usageError(msg.namesOnlyNeedsCT)
	case o.ct && len(o.routes()) > 0:
		return nil, usageError(msg.ctAlone)
	case !strings.HasPrefix(strings.ToLower(o.doh), "https://"):
		return nil, usageError(msg.dohValue)
	case o.sshPort <= 0 || o.sshPort >= 65536:
		return nil, usageError(msg.sshPortValue)
	case len(o.hosts) == 0 && o.file == "":
		return nil, usageError(msg.noAddress)
	}
	return o, nil
}

// routes returns the names of the routes that are checked besides the web certificate.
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

// readHosts puts the addresses given as arguments and the ones written in the file together.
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

// decodeText turns the contents of a file into a string. A file made on Windows may start
// with a BOM (Notepad) or be UTF-16 (PowerShell's > and Out-File). Without a BOM it is read as UTF-8.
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

// toolLabel is the name the results show as what they were checked with.
func toolLabel() string {
	name := "pqc-litmus"
	v := version
	if v == "" {
		// "go install ...@v0.2.0" leaves the version here. A build made by hand gets no version.
		if info, ok := debug.ReadBuildInfo(); ok && strings.HasPrefix(info.Main.Version, "v") &&
			!strings.HasPrefix(info.Main.Version, "v0.0.0-") && !strings.Contains(info.Main.Version, "+dirty") {
			v = info.Main.Version
		}
	}
	if v != "" {
		name += " " + v
	}
	return name + msg.paren("Go "+strings.TrimPrefix(runtime.Version(), "go"))
}

func run(args []string, stdout, stderr io.Writer) int {
	// The language comes first: the usage text and every error below are written in it.
	msg = newCatalog(chooseLang(langArg(args), os.Getenv, systemLocale))
	o, err := parseArgs(args)
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprint(stdout, msg.usage)
		return 0
	}
	if err != nil {
		fmt.Fprintf(stderr, "pqc-litmus: %v\n%s\n", err, msg.seeHelp)
		return 2
	}
	if o.version {
		fmt.Fprintln(stdout, toolLabel())
		return 0
	}
	items, err := readHosts(o)
	if err != nil {
		fmt.Fprintf(stderr, "pqc-litmus: %s\n", msg.cannotReadFile+msg.paren(err.Error()))
		return 1
	}

	out := bufio.NewWriter(stdout)
	defer out.Flush()
	report := &Report{
		CheckedAt:  time.Now().UTC().Format("2006-01-02T15:04:05Z"),
		Tool:       toolLabel(),
		ToolCanPQ:  true, // X25519MLKEM768 is offered on every machine
		ChromeDate: chromeDate,
		Sites:      []*Site{},
	}
	save := func() bool {
		if err := saveReport(report, o.saveJSON); err != nil {
			fmt.Fprintf(stderr, "pqc-litmus: %s\n", msg.cannotSaveJSON+msg.paren(err.Error()))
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
				results = append(results, CTResult{Domain: item, Names: []CTName{}, Issuers: []CTIssuer{}, Error: msg.badAddress})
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
					fmt.Fprintln(stderr, msg.nameError(c.Domain, c.Error))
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

	short := min(timeout, 8*time.Second) // DNS, SSH, HTTP/3 and the signing keys get a shorter wait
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
			report.Sites = append(report.Sites, emptySite(item, 443, msg.badAddress))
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

	// Only the change with a set date (the web certificate) makes the exit code 2.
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
