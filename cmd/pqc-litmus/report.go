package main

// The shape of the results. The skill (skills/pqc-litmus/SKILL.md) reads the names and the
// order that --json prints, so they stay as they are. Only the texts meant for people
// (errors, key names, the tool label) follow the language.

// Verdict is the judgment. ca is hit / clear / unknown, leaf is advise / clear / unknown, kex is ok / advise / unknown.
type Verdict struct {
	CA   string `json:"ca"`
	Leaf string `json:"leaf"`
	Kex  string `json:"kex"`
}

type Issuer struct {
	Name     string `json:"name"`
	Key      string `json:"key"`
	Inferred bool   `json:"inferred"`
}

type Leaf struct {
	Name     string `json:"name"`
	Key      string `json:"key"`
	NotAfter string `json:"not_after"`
}

type Kex struct {
	Name string `json:"name"`
	PQ   bool   `json:"pq"`
}

type ChainCert struct {
	Role     string `json:"role"`
	Name     string `json:"name"`
	Key      string `json:"key"`
	SigAlg   string `json:"sig_alg"`
	NotAfter string `json:"not_after"`
}

// Site is the result for one peer reached over TLS. It serves for a web site and for a mail server alike.
type Site struct {
	Host     string       `json:"host"`
	Port     int          `json:"port"`
	Error    string       `json:"error"`
	TLS      string       `json:"tls"`
	Issuer   *Issuer      `json:"issuer"`
	Leaf     *Leaf        `json:"leaf"`
	Kex      *Kex         `json:"kex"`
	P256CAs  []string     `json:"p256_cas"`
	Chain    []ChainCert  `json:"chain"`
	Verdict  Verdict      `json:"verdict"`
	StartTLS string       `json:"starttls,omitempty"`
	Priority *int         `json:"priority,omitempty"`
	DNS      *DNSResult   `json:"dns,omitempty"`
	HTTP3    *HTTP3Result `json:"http3,omitempty"`
	Keys     *KeysResult  `json:"keys,omitempty"`
	SSH      *SSHResult   `json:"ssh,omitempty"`
	Mail     *MailResult  `json:"mail,omitempty"`
}

type Zone struct {
	Zone  string `json:"zone"`
	Algs  []int  `json:"algs"`
	Label string `json:"label"`
	P256  bool   `json:"p256"`
}

// Signed is true when the name is signed, false when it is not, and null when that could not be told.
type DNSSEC struct {
	Signed    *bool  `json:"signed"`
	Validated bool   `json:"validated"`
	Zones     []Zone `json:"zones"`
	Error     string `json:"error"`
}

type CAA struct {
	Name      string   `json:"name"`
	Issue     []string `json:"issue"`
	IssueWild []string `json:"issuewild"`
	Error     string   `json:"error"`
}

type HTTPSRecord struct {
	Present bool     `json:"present"`
	ALPN    []string `json:"alpn"`
	H3      bool     `json:"h3"`
	Error   string   `json:"error"`
}

type DNSResult struct {
	DNSSEC DNSSEC      `json:"dnssec"`
	CAA    CAA         `json:"caa"`
	HTTPS  HTTPSRecord `json:"https"`
}

type MailResult struct {
	Domain  string  `json:"domain"`
	Total   int     `json:"total"`
	Servers []*Site `json:"servers"`
	Error   string  `json:"error"`
	SameAs  string  `json:"same_as,omitempty"`
}

type SSHResult struct {
	Port        int      `json:"port"`
	Banner      string   `json:"banner"`
	Kex         []string `json:"kex"`
	HostKey     []string `json:"hostkey"`
	PQKex       []string `json:"pq_kex"`
	P256HostKey bool     `json:"p256_hostkey"`
	Error       string   `json:"error"`
}

// Status is pq / classical / none / failed.
type HTTP3Result struct {
	Status string `json:"status"`
	Error  string `json:"error"`
}

type JWK struct {
	Kty   string `json:"kty"`
	Crv   string `json:"crv"`
	Alg   string `json:"alg"`
	Use   string `json:"use"`
	Bits  int    `json:"bits"`
	Label string `json:"label"`
	P256  bool   `json:"p256"`
}

type KeySource struct {
	URL  string `json:"url"`
	Keys []JWK  `json:"keys"`
}

type KeysResult struct {
	Found       bool        `json:"found"`
	P256        bool        `json:"p256"`
	SigningAlgs []string    `json:"signing_algs"`
	Sources     []KeySource `json:"sources"`
	Error       string      `json:"error"`
}

type CTName struct {
	Name    string   `json:"name"`
	Issuers []string `json:"issuers"`
}

type CTIssuer struct {
	Name     string `json:"name"`
	Certs    int    `json:"certs"`
	Key      string `json:"key"`
	P256     bool   `json:"p256"`
	Inferred bool   `json:"inferred"`
}

type CTResult struct {
	Domain  string     `json:"domain"`
	Names   []CTName   `json:"names"`
	Issuers []CTIssuer `json:"issuers"`
	Error   string     `json:"error"`
}

type Report struct {
	CheckedAt  string      `json:"checked_at"`
	Tool       string      `json:"tool"`
	ToolCanPQ  bool        `json:"tool_can_pq"`
	ChromeDate string      `json:"chrome_date"`
	Sites      []*Site     `json:"sites"`
	CT         *[]CTResult `json:"ct,omitempty"`
	Routes     []string    `json:"routes,omitempty"`
	DoH        string      `json:"doh,omitempty"`
}

// emptySite is the result for a peer that could not be checked.
func emptySite(host string, port int, message string) *Site {
	return &Site{Host: host, Port: port, Error: message, P256CAs: []string{}, Chain: []ChainCert{},
		Verdict: Verdict{CA: "unknown", Leaf: "unknown", Kex: "unknown"}}
}
