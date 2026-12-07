# pqc-litmus

English · [日本語](README.ja.md) · [中文](README.zh.md)

This repository is for checking your own site's certificate and key exchange.

On December 2, 2026, three agencies of the U.S. government (ONCD, NSA and CISA) announced that a U.S. AI company had disclosed to them a discovery that affects some of the cryptography in use today. What was found has not been made public.

The next day, Chrome announced that it plans to stop trusting certificate authorities (CAs) that use a type of key called P-256, starting March 15, 2027. If a site's certificate stays as it is, opening the site in Chrome from that day on shows a warning screen instead of the page. For web certificates, this is the only change with a set date so far.

This repository checks whether your site is affected by that date, and whether its key exchange is a post-quantum hybrid. It can also check whether P-256 is used on routes other than web certificates (DNS, mail, SSH, HTTP/3 and published signing keys).

Source: Joint Statement on Recent Advances in Cryptographic and Cybersecurity Capabilities (ONCD, NSA and CISA, December 2, 2026)
<https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities>

Source: Keeping HTTPS Connections Safe in Chrome (Chrome Security Team, December 3, 2026)
<https://blog.google/security/keeping-https-connections-safe-in-chrome/>

## What is included

| Who uses it | What is included | Where |
| --- | --- | --- |
| People who do not use commands | The check page | <https://o6lvl4.github.io/pqc-litmus/> (the source is in `web/`) |
| People who use commands | A command that checks several sites at once | `cmd/pqc-litmus/` (Go). Every option is in [docs/command.md](docs/command.md) |
| People who use Claude Code | A skill that runs the check and writes the report and the text of an inquiry | `skills/pqc-litmus/` |
| People who want to run the API themselves | An API that checks a site from its address alone | `api/`, `worker/`, `infra/`. How it works and how to deploy it are in [docs/api.md](docs/api.md) |

## Check page

<https://o6lvl4.github.io/pqc-litmus/>

Enter a site's URL and the page shows the following.

- The certificate authority (CA) that issued the certificate, and the type of that CA's key. Whether it is covered by the change with a set date
- The type of the server certificate's key, and the certificate's expiry date
- The key exchange method
- The certificate chain the server sent

Besides the certificate, it also shows the following. These have no change with a set date, so the page gives no verdict and only lists what it saw.

- Whether DNSSEC (a mechanism that adds signatures to DNS answers) is used, and the type of key used for the signatures
- Which CAs are allowed to issue certificates (a DNS setting called CAA)
- The types of the signing keys the site publishes (keys for verifying the signatures attached to login and API tokens)
- The names of the servers that receive mail
- Whether the site advertises HTTP/3

The page does not check the key exchange of mail servers, SSH or HTTP/3. The command below checks those.

The page is available in English, Japanese and Chinese. The language is part of the address (`/en/`, `/ja/`, `/zh/`). If you open the address without a language, the page sends you to one of them, based on the language you chose before or on your browser's language setting. At the top right, you can switch the language and switch between the light and dark color schemes. If you do not choose a color scheme, the page follows your device's setting.

A static page cannot read another site's certificate directly. What actually connects to the site is the [API that checks a site from its address alone](docs/api.md). Of the URL you enter, only the site's name is sent to the API.

## Command

`pqc-litmus` is written in Go. It does not use external commands such as `openssl`. The result does not change with the version of `openssl` that is installed, and it offers the same key exchange (with X25519MLKEM768 first) on every machine.

If you have Go (1.26 or later), you can run it in either of the following ways.

```
$ go install github.com/O6lvl4/pqc-litmus/cmd/pqc-litmus@latest          # install it
$ go run github.com/O6lvl4/pqc-litmus/cmd/pqc-litmus@latest example.com  # run it once without installing it
```

On a machine without Go, use the executable provided in [Releases](https://github.com/O6lvl4/pqc-litmus/releases/latest). It runs as a single file, and there is nothing else to install. The following is an example for macOS (Apple silicon).

```
$ curl -L https://github.com/O6lvl4/pqc-litmus/releases/latest/download/pqc-litmus_darwin_arm64.tar.gz | tar xz
$ ./pqc-litmus example.com
```

For Windows and the other machines, see [Install](docs/command.md#install).

Output is in English by default. With `--lang ja`, or when the `LANG` environment variable starts with `ja` (such as `ja_JP.UTF-8`), it is in Japanese.

```
$ pqc-litmus example.com
example.com
  Issuing CA                 Cloudflare TLS Issuing ECC CA 3 (key: P-256)
  March 15, 2027 change      affected; if the certificate stays as it is, Chrome will show a warning page from March 15, 2027
  Server certificate key     P-256 (no deadline; Chrome strongly recommends moving away from it)
  Key exchange               X25519MLKEM768
  Certificate expires        2027-02-22

Checked with: pqc-litmus (Go 1.27.4)
```

This result was taken on December 6, 2026.

The rest is in [docs/command.md](docs/command.md): checking a list of sites, output as Markdown or JSON, checking routes other than the web certificate (DNS, mail, SSH, HTTP/3, published signing keys and the certificate issuance records), and what to know before you use them.

## Claude Code skill

```
/plugin marketplace add O6lvl4/pqc-litmus
/plugin install pqc-litmus@pqc-litmus
```

After installing it, ask something like "Check whether example.co.jp is affected by the Chrome change on March 15". The skill runs the command above and produces the following.

- The conclusion, and a table listing each site
- What to do next for the affected sites
- The text of an inquiry to the provider
- What was found on other routes such as mail, SSH and DNS (when asked)
- A list of the places in the repository that use P-256 (when asked)

## Criteria for the verdict

| | Where | When it applies | Deadline | Who fixes it |
| --- | --- | --- | --- | --- |
| 1 | The key of the certificate authority (CA) that issued the certificate | It uses P-256 | March 15, 2027 (Chrome) | The CA. The site's side either chooses a different CA or waits for its provider to switch |
| 2 | The server certificate's key | It uses P-256 | None. Chrome strongly recommends moving away from it | The site's side |
| 3 | Key exchange | It does not use X25519MLKEM768 | None. Chrome and Mozilla recommend it | The site's side. The server or libraries may need updating |
| 4 | Signatures you create yourself | P-256 is used in JWT ES256, passkeys, code signing and so on | None. The browsers' announcements cover only web certificates | Your own company |
| 5 | DNSSEC signatures | They are signed with P-256 (algorithm 13) | None | Whoever the domain's DNS is entrusted to. For the parent domain, its administrator |
| 6 | The mail server's certificate and key exchange | Looked at in the same way as 1 and 3 | None. The Chrome change covers only sites opened in Chrome | The provider of the mail service |
| 7 | SSH | The server's key is P-256. Or, the key exchange has no post-quantum hybrid | None | The server's administrator |
| 8 | HTTP/3 key exchange | It does not use X25519MLKEM768 | None | The site's side |

Only item 1 has a set date. Items 2 to 8 are there to find out where P-256 is used and where the key exchange is classical only.

The page looks at items 1 to 3 and 5, and, within item 4, the keys the site publishes. With options, the command also looks at items 5 to 8. Within item 4, the places where P-256 is used inside a repository are searched for and listed by the skill.

CAs that use RSA keys are not covered by Chrome's announcement. What Chrome describes as preferable is a CA that uses a P-384 key, or an RSA key of 3072 bits or more.

## What is not known

- No one has officially said "P-256 has been broken". What was found has not been made public. This repository only checks whether a site is affected by the date Chrome announced.
- What the command sees is the certificate that was served when it connected from the place where the command was run. A CDN may serve a different certificate depending on who connects and from where.
- A server can hold more than one certificate and choose one by what the connecting side says it accepts. On December 7, 2026, www.google.com served a certificate issued by WE2 (a P-256 key) to the command, and one issued by WR2 (an RSA key) to a client that said it accepts only RSA signatures. The command and the page say they accept both kinds, as browsers do. The verdict is about the certificate they were given.
- When the certificate of the certificate authority (CA) is not served, the page shows "Could not tell the CA's key". The command and the API infer the type of the CA's key from the signature on the certificate, and state in the result that it is an inference.
- The DNS results are what was visible from public DNS. DNS settings used only inside a company are not visible.
- What SSH shows is the list of methods the server offers. Which method is actually used is decided by the combination with the connecting side.
- For HTTP/3, the command offers the same key exchange as when it checks the web certificate, and judges by the method that was chosen.
- What appears in the certificate issuance records (CT logs) is the certificates that were issued. They are not necessarily the certificates installed on the server now.
- The page looks for signing keys only in the locations that are defined as the place to put a key list. Keys published somewhere else, and keys that are not published (such as keys used between a company's internal services), are not found.
- The verdicts follow what has been made public as of December 2026. If the content of the announcements changes, the criteria change too.

## Development

### The page's source

The page's design was made with Figma Make, and the exported project is placed in `web/` as it is (React and Vite). Only the part that calls the API is separated out, into `web/src/api.ts`. The code that reads the contents of the certificates and decides the verdict is `web/src/lib/pqc.js`, which runs in the browser.

```
$ cd web
$ pnpm install
$ echo 'VITE_PQC_LITMUS_API=http://127.0.0.1:8787' > .env.local   # when using an API on your own machine
$ pnpm dev
$ pnpm run build:pages   # build in the form that is published; dist/ gets a page for each language and an entry page
```

The page's text is in `web/src/i18n/`. There is one file per language, and the title and description are in `languages.json`.

### Running the tests

```
$ node tests/test.mjs                       # the part that reads certificates and decides the verdict
$ go test ./...                             # the pqc-litmus command
$ cd worker && node --test                  # the Worker's input check, and its reading of DNS and signing keys
$ cd api && almide test                     # the check program written in Almide
```

The tests do not connect to the outside. `tests/samples/` contains `openssl` and `curl` output that was actually captured against example.com.

## Sources

- Chrome: [Keeping HTTPS Connections Safe in Chrome](https://blog.google/security/keeping-https-connections-safe-in-chrome/)
- Mozilla: [Accelerating our post-quantum transition](https://blog.mozilla.org/en/mozilla/post-quantum-transition/)
- Joint statement by ONCD, NSA and CISA: [Joint Statement on Recent Advances in Cryptographic and Cybersecurity Capabilities](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities)

## License

MIT

The executables in Releases contain Go's standard library, [quic-go](https://github.com/quic-go/quic-go) and the `golang.org/x` modules. From v0.2.1 on, their license texts are in `pqc-litmus-licenses.txt` inside each downloaded file. `scripts/licenses.sh` writes that file.
