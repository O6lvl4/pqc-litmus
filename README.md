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
| People who use commands | A command that checks several sites at once | `cmd/pqc-litmus/` (Go) |
| People who use Claude Code | A skill that runs the check and writes the report and the text of an inquiry | `skills/pqc-litmus/` |
| People who want to run the API themselves | An API that checks a site from its address alone | `api/`, `worker/`, `infra/` |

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

The page's design was made with Figma Make, and the exported project is placed in `web/` as it is (React and Vite). Only the part that calls the API is separated out, into `web/src/api.ts`. The code that reads the contents of the certificates and decides the verdict is `web/src/lib/pqc.js`, which runs in the browser.

A static page cannot read another site's certificate directly. What actually connects to the site is the "API that checks a site from its address alone" below. Of the URL you enter, only the site's name is sent to the API.

```
$ cd web
$ pnpm install
$ echo 'VITE_PQC_LITMUS_API=http://127.0.0.1:8787' > .env.local   # when using an API on your own machine
$ pnpm dev
$ pnpm run build:pages   # build in the form that is published; dist/ gets a page for each language and an entry page
```

The page's text is in `web/src/i18n/`. There is one file per language, and the title and description are in `languages.json`.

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

On Windows, do the following in PowerShell.

```
> curl.exe -LO https://github.com/O6lvl4/pqc-litmus/releases/latest/download/pqc-litmus_windows_amd64.zip
> tar -xf pqc-litmus_windows_amd64.zip
> .\pqc-litmus.exe example.com
```

On other machines, replace the file name with one of the following. At every release, each file is fetched onto a real machine running that OS with the steps above and confirmed to work.

| Machine | File |
| --- | --- |
| macOS (Apple silicon) | `pqc-litmus_darwin_arm64.tar.gz` |
| macOS (Intel) | `pqc-litmus_darwin_amd64.tar.gz` |
| Linux (x86-64) | `pqc-litmus_linux_amd64.tar.gz` |
| Linux (ARM64) | `pqc-litmus_linux_arm64.tar.gz` |
| Windows (x86-64) | `pqc-litmus_windows_amd64.zip` |
| Windows (ARM64) | `pqc-litmus_windows_arm64.zip` |

Besides the executable, each downloaded file holds `pqc-litmus-licenses.txt`, the license texts of the software built into the executable. The SHA-256 of each file is in `SHA256SUMS` in the same place. If you download a file with a browser on macOS, macOS may stop it from opening. Fetch it with the `curl` command above, or run `xattr -d com.apple.quarantine pqc-litmus`.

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

| Usage | Command |
| --- | --- |
| Check several sites | `pqc-litmus example.com www.example.co.jp` |
| Check a list written in a file | `pqc-litmus -f domains.txt` |
| Output a Markdown table | `pqc-litmus -f domains.txt --markdown` |
| Output JSON | `pqc-litmus -f domains.txt --json` |
| Set the exit code to 2 if any site is affected | `pqc-litmus -f domains.txt --strict` |
| Set the output language (`en` or `ja`) | `pqc-litmus --lang ja example.com` |

The text inside the JSON (error reasons, the names of key types and so on) also changes with the output language. When you read the JSON from a script, add `--lang en` to fix the language. The names and order of the fields do not change with the language.

TLS connections are made with Go's standard library. The command does not verify whether the certificate chain is trusted; it reads the certificates the server sent as they are. Even for a site with an expired certificate, it shows the key types. Only the part that checks HTTP/3 uses [quic-go](https://github.com/quic-go/quic-go).

The command connects straight to the site's port 443. It does not go through a proxy, even when `HTTPS_PROXY` is set. On a network where a proxy is the only way out, the output says "could not connect" or "no reply in time". Run the command on a machine that can connect directly, or use the check page. Only the lookups made over HTTPS (`--dns`, `--keys` and `--ct`) go through the proxy. On a network where a device in between decrypts and inspects TLS, the certificate the command reads is the one that device made, not the site's.

### Checking other routes

P-256 and classical key exchange are also used in places other than web certificates. With options, the command checks those places too. None of these routes has a change with a set date.

| Route to check | Option | What it shows |
| --- | --- | --- |
| DNS | `--dns` | The type of key used for the signatures of DNSSEC (a mechanism that adds signatures to DNS answers), which certificate authorities (CAs) are allowed to issue certificates (CAA), and whether HTTP/3 is advertised |
| Mail | `--mail` | The certificate and key exchange of the servers that receive mail. It checks by connecting to port 25 |
| SSH | `--ssh` | The key exchange methods the server offers, and the types of the server's keys. It does not log in |
| HTTP/3 | `--http3` | Whether the HTTP/3 key exchange is a post-quantum hybrid |
| Published signing keys | `--keys` | The types of the keys for the signatures attached to login and API tokens. It reads fixed locations under the site's `/.well-known/` |
| The five above | `--all` | |
| Certificate issuance records (CT logs) | `--ct` | The names and CAs of the certificates issued for the domain. Subdomains you had forgotten show up too |

```
$ pqc-litmus --all example.com
example.com
  Issuing CA                 Cloudflare TLS Issuing ECC CA 3 (key: P-256)
  March 15, 2027 change      affected; if the certificate stays as it is, Chrome will show a warning page from March 15, 2027
  Server certificate key     P-256 (no deadline; Chrome strongly recommends moving away from it)
  Key exchange               X25519MLKEM768
  Certificate expires        2027-02-22
  DNSSEC signatures          example.com uses P-256 (algorithm 13), parent domain com uses P-256 (algorithm 13); no deadline is set for P-256 signatures
  CAA setting                not set
  HTTPS record               advertises HTTP/3 (alpn=h3,h2)
  HTTP/3 key exchange        X25519MLKEM768
  Published signing keys     none found
  SSH key exchange           could not be checked (no reply in time)
  Servers that receive mail  set up not to receive mail (the MX of example.com is ".")
```

Where there is an SSH server, the output looks like this.

```
$ pqc-litmus --ssh github.com
  SSH key exchange           offers a post-quantum hybrid (mlkem768x25519-sha256, sntrup761x25519-sha512, sntrup761x25519-sha512@openssh.com)
  SSH host keys              ssh-ed25519, ecdsa-sha2-nistp256 (P-256; no deadline is set), rsa-sha2-512, rsa-sha2-256, ssh-rsa
```

Both results were taken on December 6, 2026. The SSH example shows only the SSH lines.

| Usage | Command |
| --- | --- |
| Check a specific server, such as the server used for sending mail | `pqc-litmus --starttls smtp smtp.example.com:587` (`imap` and `pop3` also work) |
| Specify the SSH port | `pqc-litmus --ssh --ssh-port 2222 example.com` |
| Change where DNS is looked up | `pqc-litmus --dns --doh https://dns.google/resolve example.com` |
| Collect names from the issuance records and check them all at once | `pqc-litmus --ct --names-only example.co.jp > names.txt`, then `pqc-litmus -f names.txt` |

There are some things to know before you use these.

- `--ssh`, `--mail` and `--starttls` connect to ports of the target server other than 443: port 22, port 25, and the port you give. Use them only on your own company's servers, or on servers you have been told you may check.
- `--dns` and `--mail` send the names being checked to a public DNS service (`cloudflare-dns.com` by default). `--ct` sends the domain name to crt.sh.
- Port 25 is sometimes blocked on the way out of home and office connections. In that case the output says "could not connect". It is not a problem on the server's side.
- crt.sh sometimes returns no answer when it is busy. If the CA's key is shown as "could not be looked up", wait a while and try again. Even for the same domain, the number of names sometimes changed from one lookup to the next (30 and 19 when tried with nic.ad.jp on December 6, 2026). To check that nothing is missing, look it up again.
- `--strict` sets the exit code to 2 only when a site is affected by the change with a set date (web certificates). The results for the other routes do not change it.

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

## API that checks a site from its address alone

So that the check page can check a site from its address alone, the repository includes an API that runs on Cloudflare.

| Where | Contents |
| --- | --- |
| `api/` | The check program. Written in [Almide](https://github.com/almide/almide) and built to wasm |
| `worker/` | The Cloudflare Worker and the container definition |
| `infra/` | The Terraform configuration |

### How it works

```mermaid
flowchart LR
  page["Check page<br>GitHub Pages"] -->|"Site address"| worker["Worker<br>Input check, rate limit"]
  worker -->|"One request per check"| nautra["Nautra inside a container<br>Outbound: public addresses, port 443 only"]
  nautra --> probe["Almide wasm<br>Reads the first exchange of TLS"]
  probe -->|"TCP 443"| site["The site to check"]
  worker -->|"DNS queries"| doh["Public DNS<br>cloudflare-dns.com"]
  worker -->|"List of signing keys"| site
```

- It does no cryptographic computation. When it speaks TLS 1.2 to a server, the server returns the certificate chain in plaintext. When it offers "X25519MLKEM768 only for key exchange" in TLS 1.3, a server that supports it returns the same number. It only reads these two replies, so it does not use OpenSSL. A server that accepts TLS 1.3 only sends its certificate encrypted, so the API cannot read it and the page says so; the command can check such a server.
- A container is used because a Worker's TCP sockets cannot connect to Cloudflare's IP ranges. To check a site behind Cloudflare, the connection has to be made directly from a container.
- Inside the container, [Nautra](https://github.com/Aid-On/nautra) listens on a port and runs the wasm once for each request the Worker sends it, from nothing each time. Nautra restricts outbound connections to port 443 of public addresses on the internet (`net = ["public:443"]` in `worker/nautra.toml`: this machine, private networks and the cloud's metadata address are refused), and memory is limited to 32 MiB. The program itself also resolves the name, and connects to the resolved addresses only when all of them are public addresses on the internet.
- What is visible in DNS (the DNSSEC signature algorithm, CAA, the servers that receive mail, and the HTTP/3 advertisement) is checked by the Worker, which queries a public DNS service (`worker/src/dns.js`). It uses `cloudflare-dns.com` and does not connect to the target site.
- For the list of signing keys, the Worker fetches and reads the site's `/.well-known/openid-configuration` and `/.well-known/jwks.json` (`worker/src/keys.js`). If the former gives the location of the key list (`jwks_uri`), the Worker reads that too. It does not fetch any other page. It does not follow replies that send it somewhere else (redirects), and it returns only the key types.
- The Worker checks that the input has the form of a site name. Each IP address is limited to 20 requests per minute, and the result for the same site is reused for 10 minutes. It keeps no request logs.

### Deploying

You need Almide 0.70, Node.js, a running Docker, and a paid Cloudflare Workers plan. This is because containers are a feature of the paid plan.

```
$ export CLOUDFLARE_API_TOKEN=<token>
$ cd infra
$ terraform init
$ terraform apply -var account_id=<account ID>
```

The Cloudflare Terraform provider (as of v5.30.0) has no resource for uploading a container image. For that reason, the wasm build and `wrangler deploy` are run by calling `infra/deploy.sh` from Terraform. If you attach a custom domain (`-var hostname=... -var zone_id=...`), it is managed with Terraform resources.

You can also deploy with `sh infra/deploy.sh` alone, without Terraform. In that case, the authentication from `wrangler login` can be used as it is. Pass the custom domain in an environment variable.

```
$ API_HOSTNAME=pqc-litmus.example.com sh infra/deploy.sh
```

Once a custom domain is attached, the workers.dev address is no longer used.

After deploying, write the URL that is printed into `API_URL` in `web/src/config.ts`. To call the API from another page, add that page's origin to `allowed_origins`.

### Running it locally

```
$ almide build api/src/main.almd --target wasm -o api/dist/pqc-litmus-probe.wasm
$ nautra run --allow-net public:443 api/dist/pqc-litmus-probe.wasm example.com   # Nautra 0.2.0 or newer
$ cd worker && npm ci && npx wrangler dev
$ curl 'http://127.0.0.1:8787/check?host=example.com'
```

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

## Running the tests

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
