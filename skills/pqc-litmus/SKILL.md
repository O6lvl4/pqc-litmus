---
name: pqc-litmus
description: Check the certificate and key exchange of the user's own sites and report whether each site is affected by the change with a set date that followed the U.S. government's joint statement of December 2, 2026 (Chrome plans to stop trusting certificate authorities that use P-256 keys from March 15, 2027). Covers the CA's key, the server certificate's key and the key exchange (X25519MLKEM768), and can also check DNS, mail, SSH, HTTP/3, published signing keys and certificate issuance records. Produces an explanation non-engineers can read, a summary table (a cryptographic inventory) and an inquiry text for the provider. Use it when asked "Is our site affected by Chrome's March 15 change?", "Check whether our certificate's CA uses P-256", "Where do we stand on post-quantum cryptography?", "Do a cryptographic inventory", "Find the places that use ES256 or P-256" or "Check the key exchange for mail and SSH too", in any language. Not for monitoring certificate expiry or diagnosing TLS configuration in general.
---

# pqc-litmus

On December 2, 2026, three U.S. government agencies (ONCD, NSA and CISA) announced that they had received a disclosure of findings that affect some of the cryptography in use today. What was found has not been made public. The next day, Chrome announced that it plans to stop trusting certificate authorities (CAs) that use P-256 keys from March 15, 2027. So far, this is the only change with a set date.

Take the address of a site, check the following places and report.

| | Place | Affected when | Deadline | Who fixes it |
| --- | --- | --- | --- | --- |
| 1 | The issuing CA's key | It uses P-256 | March 15, 2027 (Chrome) | The CA. The site operator either chooses a different CA or waits for the provider to switch |
| 2 | The server certificate's key | It uses P-256 | None. Chrome strongly recommends moving away from it | The site operator |
| 3 | Key exchange | It does not use X25519MLKEM768 | None. Chrome and Mozilla recommend using it | The site operator. The server or a library may need an update |
| 4 | Signatures the organization creates itself | P-256 is used for JWT ES256, passkeys, code signing and the like | None. The browser announcements cover web certificates only | The organization itself |
| 5 | Routes other than the web certificate | DNSSEC signatures, mail servers, SSH, HTTP/3 or published signing keys use P-256 or a classical key exchange | None | The organization itself, or the provider of the server or DNS |

## Steps

### 1. Decide the targets

Target the site addresses written in the request. If no address is written, ask which sites to check. For an address found in a configuration file in the repository, ask whether it may be checked before adding it to the targets.

### 2. Check the sites (rows 1 to 3)

Check with the `pqc-litmus` command. It is written in Go and uses no external command such as `openssl`. It offers the same key exchange on every machine (X25519MLKEM768 first), so the result does not change from machine to machine.

First run `pqc-litmus --version` to see whether it is installed. Even if it is not, it can be run without installing it as long as Go (1.26 or later) is available. Replace `pqc-litmus` in the examples below with `go run github.com/O6lvl4/pqc-litmus/cmd/pqc-litmus@latest`.

```
pqc-litmus --json --lang en example.com www.example.co.jp
pqc-litmus -f domains.txt --markdown
go run github.com/O6lvl4/pqc-litmus/cmd/pqc-litmus@latest --json --lang en example.com
```

Pass `--lang en` on every command you run to read the JSON. The human-readable strings in the JSON (error reasons, key labels, notes) follow the output language, and this skill describes the English values. The JSON keys, their order and the code-like values do not change with the language.

If neither the command nor Go is available, do not install anything on your own. Explain how to install it and ask what to do. There are two ways to install it.

- Download the executable. Go is not needed. On macOS (Apple silicon), `curl -L https://github.com/O6lvl4/pqc-litmus/releases/latest/download/pqc-litmus_darwin_arm64.tar.gz | tar xz` puts `pqc-litmus` in the current folder. The file names for other machines and how to get it on Windows are at <https://github.com/O6lvl4/pqc-litmus#command>.
- Install Go and run `go install github.com/O6lvl4/pqc-litmus/cmd/pqc-litmus@latest`.

`verdict` in the JSON takes the following values.

| Field | Value | Meaning |
| --- | --- | --- |
| `ca` | `hit` | The certificate chain contains a CA that uses a P-256 key. Affected by the March 15, 2027 change |
| `ca` | `clear` | The CA keys are P-384, RSA or the like. Not affected |
| `leaf` | `advise` | The server certificate's key is P-256. There is no deadline, but moving away from it is recommended |
| `kex` | `ok` | The key exchange is a post-quantum hybrid (X25519MLKEM768 or the like) |
| `kex` | `advise` | The key exchange is classical. The server side does not support a post-quantum hybrid yet |
| any | `unknown` | Could not be determined |

`kex` is `unknown` when the connection failed and when the key exchange that was settled on could not be read. `tool_can_pq` is always `true` (because the command always offers the new key exchange). Key exchange names appear as `X25519MLKEM768`, `X25519`, `P-256` and so on.

A site whose `error` contains text is a site that could not be reached. Do not count it as a site that is not affected.

The command connects straight to port 443 and does not use the proxy in `HTTPS_PROXY`. When every site, including one that is certainly up, fails with "could not connect" or "no reply in time", the machine may reach the outside only through a proxy. Say so in the report instead of calling the sites unreachable, and point to the check page (<https://o6lvl4.github.io/pqc-litmus/>) or to running the command on a machine that connects directly.

### 3. Check the other routes (row 5)

When the request covers not only the web certificate but also mail, SSH, DNS and so on, or when you are asked for a cryptographic inventory, run the same command with more options. None of these routes has a deadline with a set date.

```
pqc-litmus --all --json --lang en example.com
pqc-litmus --ct --names-only example.co.jp
```

| Option | What it checks | Where in the JSON |
| --- | --- | --- |
| `--dns` | The DNSSEC signing algorithm (P-256 is algorithm 13), what CAA specifies, and the HTTPS record | `dns` of the site |
| `--mail` | The certificate and key exchange of the servers that receive mail (MX). Connects to port 25 with STARTTLS | `mail` of the site |
| `--ssh` | The key exchanges the SSH server offers, and the server's keys. Does not authenticate | `ssh` of the site |
| `--http3` | The key exchange of HTTP/3 | `http3` of the site |
| `--keys` | The signing keys the site publishes (`/.well-known/openid-configuration` and `/.well-known/jwks.json`) | `keys` of the site |
| `--all` | Checks the five above together | |
| `--starttls smtp` | Checks the given address as a mail server (`smtp.example.com:587`, for example. `imap` and `pop3` can also be used) | `starttls` of the site |
| `--ct` | Looks up the certificate issuance records of the given domain on crt.sh and lists the names and the CAs. With `--names-only`, prints the names only | `ct` at the top level |

Follow these rules.

- `--dns` and `--mail` send the names being checked to a DNS over HTTPS server (Cloudflare by default. `--doh` changes it). `--ct` sends them to crt.sh. For a name that should not be sent outside, ask first whether these options may be used.
- Use `--ssh`, `--mail` and `--starttls` only on the organization's own servers or on servers you have been told you may check. They connect to ports other than 443.
- Before checking a name found with `--ct`, ask whether it may be checked, and only then add it to the targets.
- `status` in `http3` is one of `pq` (the key exchange settled on X25519MLKEM768), `classical` (it settled on a classical one), `none` (no reply over HTTP/3) and `failed` (could not connect).
- When the result for a mail server says that port 25 is sometimes blocked, that is a restriction on the side of the network connection. Do not write it up as a problem with the server.

### 4. Search the code and configuration (row 4)

When the request includes a repository, look for the places that use P-256.

```
git grep -nEi 'ES256|P-?256|prime256v1|secp256r1|nistp256'
```

`ES256` is the name of the setting for using P-256 signatures in JWT. The rest are names for P-256. Report the lines found grouped by what they are used for, such as JWT settings, server curve settings, SSH keys, test data and documentation. No dated deadline has been issued for signatures the organization creates itself, so do not write that they must be fixed right away. The purpose is to list where P-256 is used.

### 5. Write the report

Write the report and the inquiry in the language the user is writing in.

Write the report in this order.

1. Conclusion. In one to three sentences, say how many sites are affected and what is needed by when.
2. Summary table. The columns are: site, issuing CA, that CA's key, server certificate's key, key exchange, the March 15, 2027 change, next step.
3. Next steps for the affected sites. They depend on who obtains the certificate.
   - If the organization obtains it itself (for example, it runs an ACME client on its own server), the next step is to choose a different CA, one that uses a key other than P-256.
   - If a hosting or CDN company issues it, the next step is to ask the provider, using the inquiry text below.
4. What was found on the other routes (if they were checked). For each route, list the places that use P-256 and the places where the key exchange is classical. State that no deadline has been set.
5. Places found by the code search (if a search was done).
6. What could not be checked.

When the reader is a non-engineer, explain each term where it first appears. Describe a certificate authority as "a third party that signs certificates", P-256 as "one kind of key", and key exchange as "the procedure by which the browser and the server decide on the key used to encrypt the communication".

## What you may write

- The trigger is the joint statement that three U.S. government agencies (ONCD, NSA and CISA) issued on December 2, 2026. The joint statement does not name P-256. What set a date for P-256 is Chrome's announcement the next day.
- Chrome's announcement covers CAs that use ECDSA P-256 keys. The date is March 15, 2027. The announcement was made on December 3, 2026.
- No deadline has been set for a server certificate whose key is P-256 or for a key exchange that is classical. The same goes for DNSSEC, mail, SSH, HTTP/3 and published signing keys.
- Nobody has officially said that "P-256 has been broken". Do not write that in the report. What was found has not been made public. Do not write a verdict of "safe" or "dangerous" either. What you write is what is used where.
- The SSH result is the list of methods the server offers. Which one is actually used depends on the combination with the connecting side.
- For HTTP/3, the command offers the same key exchange as when it checks the web certificate, and judges by the one that is settled on.
- The `--ct` result is a record of issuance. It is not necessarily the certificate that is on the server now. The CA's key is inferred from the signature on the certificate. A CA for which crt.sh returned no certificate is shown as one that could not be looked up.
- CAs that use RSA keys are not covered by Chrome's announcement. What Chrome regards as preferable is a CA that uses a P-384 key or an RSA key of 3072 bits or more.
- What the command sees is the certificate presented when connecting from the place where the command was run. A CDN may present a different certificate depending on who connects and from where. A server can also hold more than one certificate and choose by what the connecting side says it accepts: on December 7, 2026, www.google.com presented one issued by WE2 (a P-256 key) to the command, and one issued by WR2 (an RSA key) to a client that said it accepts only RSA signatures. The command says it accepts both kinds, as browsers do.
- When the server did not send the CA's certificate, the CA's key is inferred from the signature algorithm (`issuer.inferred` in the JSON is `true`). State in the report that it is inferred.

## Inquiry text for the provider

The template below is in English. Render it in the language the user is writing in.

```
Hello,

We would like to ask about the certificate for our site (<site address>).

On December 2, 2026, U.S. government agencies issued a joint statement about findings that affect some of the cryptography in use today.
The next day, Chrome announced that it plans to stop trusting certificate authorities that use ECDSA P-256 keys from March 15, 2027.
When we checked, the certificate authority that issues the certificate for our site (<name of the certificate authority>) was using a P-256 key.

Please tell us the following three things.
1. When will the certificate switch to one from a certificate authority that uses a key other than P-256?
2. Is there any work we need to do on our side at the time of the switch?
3. Is there a setting that lets us choose the certificate authority on our side?

Reference: U.S. government joint statement
https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities
Reference: Chrome's announcement
https://blog.google/security/keeping-https-connections-safe-in-chrome/
```

## Sources

- Joint statement by ONCD, NSA and CISA: Joint Statement on Recent Advances in Cryptographic and Cybersecurity Capabilities
  https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities
- Chrome: Keeping HTTPS Connections Safe in Chrome
  https://blog.google/security/keeping-https-connections-safe-in-chrome/
- Mozilla: Accelerating our post-quantum transition
  https://blog.mozilla.org/en/mozilla/post-quantum-transition/
