# The pqc-litmus command

English · [日本語](command.ja.md) · [中文](command.zh.md)

Everything about the command is here. The [README](../README.md#command) has the short version.

`pqc-litmus` is written in Go. It does not use external commands such as `openssl`. The result does not change with the version of `openssl` that is installed, and it offers the same key exchange (with X25519MLKEM768 first) on every machine.

## Install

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

## Use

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

## Checking other routes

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
