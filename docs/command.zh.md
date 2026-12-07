# pqc-litmus 命令

[English](command.md) · [日本語](command.ja.md) · 中文

关于命令的全部内容都在这里。简短的说明在 [README](../README.zh.md#命令) 中。

`pqc-litmus` 用 Go 编写，不使用 `openssl` 等外部命令。结果不会因本机所装 `openssl` 的版本而变化，在任何机器上都会提出相同的密钥交换（X25519MLKEM768 排在最前）。

## 安装

如果有 Go（1.26 及以上），可以用下面任意一种方式运行。

```
$ go install github.com/O6lvl4/pqc-litmus/cmd/pqc-litmus@latest          # 安装
$ go run github.com/O6lvl4/pqc-litmus/cmd/pqc-litmus@latest example.com  # 不安装，只运行一次
```

在没有安装 Go 的机器上，使用放在 [Releases](https://github.com/O6lvl4/pqc-litmus/releases/latest) 中的可执行文件。只需这一个文件即可运行，不需要安装其他东西。下面是 macOS（Apple 芯片）的例子。

```
$ curl -L https://github.com/O6lvl4/pqc-litmus/releases/latest/download/pqc-litmus_darwin_arm64.tar.gz | tar xz
$ ./pqc-litmus example.com
```

在 Windows 上，用 PowerShell 按如下方式操作。

```
> curl.exe -LO https://github.com/O6lvl4/pqc-litmus/releases/latest/download/pqc-litmus_windows_amd64.zip
> tar -xf pqc-litmus_windows_amd64.zip
> .\pqc-litmus.exe example.com
```

在其他机器上，把文件名换成下面的名称。每次发布时，每个文件都会按上面的步骤下载到相应 OS 的实机上，并确认可以运行。

| 机器 | 文件 |
| --- | --- |
| macOS（Apple 芯片） | `pqc-litmus_darwin_arm64.tar.gz` |
| macOS（Intel） | `pqc-litmus_darwin_amd64.tar.gz` |
| Linux（x86-64） | `pqc-litmus_linux_amd64.tar.gz` |
| Linux（ARM64） | `pqc-litmus_linux_arm64.tar.gz` |
| Windows（x86-64） | `pqc-litmus_windows_amd64.zip` |
| Windows（ARM64） | `pqc-litmus_windows_arm64.zip` |

下载的文件里，除了可执行文件，还有 `pqc-litmus-licenses.txt`，是可执行文件中所含软件的许可证文本。各文件的 SHA-256 在同一位置的 `SHA256SUMS` 中。在 macOS 上用浏览器下载时，macOS 有时会阻止打开文件。请用上面的 `curl` 下载，或者执行 `xattr -d com.apple.quarantine pqc-litmus`。

## 用法

输出默认为英语；加上 `--lang ja`，或环境变量 `LANG` 以 `ja` 开头（如 `ja_JP.UTF-8`）时，输出为日语。下面是英语输出的例子。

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

这是 2026年12月6日取得的结果。

| 用法 | 命令 |
| --- | --- |
| 检查多个网站 | `pqc-litmus example.com www.example.co.jp` |
| 检查写在文件中的列表 | `pqc-litmus -f domains.txt` |
| 以 Markdown 表格输出 | `pqc-litmus -f domains.txt --markdown` |
| 以 JSON 输出 | `pqc-litmus -f domains.txt --json` |
| 有受影响的网站时，把退出码设为 2 | `pqc-litmus -f domains.txt --strict` |
| 指定输出的语言（`en` 或 `ja`） | `pqc-litmus --lang ja example.com` |

JSON 中的文字（错误原因、密钥类型的名称等）也会随输出的语言变化。用脚本读取 JSON 时，请加上 `--lang en` 固定语言。字段的名称和顺序不随语言变化。

TLS 连接使用 Go 的标准库。不验证证书链是否可信，直接读取服务器发来的证书。即使网站的证书已过期，也会显示密钥类型。只有检查 HTTP/3 的部分使用了 [quic-go](https://github.com/quic-go/quic-go)。

命令直接连接网站的 443 号端口。即使设置了 `HTTPS_PROXY`，也不经过代理。在只能通过代理访问外部的网络中，会显示“could not connect”或“no reply in time”。请在可以直接连接的机器上运行，或者使用检查页面。只有通过 HTTPS 获取的部分（`--dns`、`--keys`、`--ct`）会经过代理。在中间设备解密并检查 TLS 的网络中，命令读到的是该设备生成的证书，而不是网站的证书。

## 检查其他途径

P-256 和传统方式的密钥交换，在 Web 证书以外的地方也在使用。加上选项后，也会检查这些地方。这些途径都没有已确定日期的变更。

| 检查的途径 | 选项 | 能了解到的内容 |
| --- | --- | --- |
| DNS | `--dns` | DNSSEC（为 DNS 应答添加签名的机制）签名所用的密钥类型、允许签发证书的证书颁发机构（CA）的指定（CAA）、HTTP/3 的通告 |
| 邮件 | `--mail` | 接收邮件的服务器的证书和密钥交换。连接 25 号端口进行检查 |
| SSH | `--ssh` | 服务器提出的密钥交换，以及服务器的密钥类型。不登录 |
| HTTP/3 | `--http3` | HTTP/3 的密钥交换是否为与后量子密码的混合方式 |
| 公开的签名密钥 | `--keys` | 登录和 API 令牌上的签名所用的密钥类型。读取网站 `/.well-known/` 下的约定位置 |
| 以上 5 项 | `--all` | |
| 证书的签发记录（CT 日志） | `--ct` | 为该域名签发的证书上的名称和 CA。被遗忘的子域名也会出现 |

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

在有 SSH 服务器的地方，会显示如下内容。

```
$ pqc-litmus --ssh github.com
  SSH key exchange           offers a post-quantum hybrid (mlkem768x25519-sha256, sntrup761x25519-sha512, sntrup761x25519-sha512@openssh.com)
  SSH host keys              ssh-ed25519, ecdsa-sha2-nistp256 (P-256; no deadline is set), rsa-sha2-512, rsa-sha2-256, ssh-rsa
```

两者都是 2026年12月6日取得的结果。SSH 的例子只摘录了 SSH 的行。

| 用法 | 命令 |
| --- | --- |
| 指定对象进行检查，例如发送邮件时使用的服务器 | `pqc-litmus --starttls smtp smtp.example.com:587`（也可以用 `imap` 和 `pop3`） |
| 指定 SSH 的端口 | `pqc-litmus --ssh --ssh-port 2222 example.com` |
| 更换查询 DNS 的服务器 | `pqc-litmus --dns --doh https://dns.google/resolve example.com` |
| 从签发记录中收集名称，再批量检查 | `pqc-litmus --ct --names-only example.co.jp > names.txt`，然后 `pqc-litmus -f names.txt` |

使用前有几点需要了解。

- `--ssh`、`--mail` 和 `--starttls` 会连接对方服务器 443 号以外的端口：22 号、25 号，以及你指定的端口。请只用于自己公司的服务器，或者已获准检查的服务器。
- `--dns` 和 `--mail` 会把要检查的名称发送给公共 DNS（默认是 `cloudflare-dns.com`）。`--ct` 会把域名发送给 crt.sh。
- 25 号端口在家庭或公司的网络中，有时在出口处被封锁。这时会显示“could not connect”。这不是服务器一方的问题。
- crt.sh 在繁忙时有时不返回结果。如果 CA 的密钥显示为“could not be looked up”，请过一段时间再试。即使是同一个域名，每次查询得到的名称数量也出现过不同（2026年12月6日用 nic.ad.jp 试验时，分别是 30 个和 19 个）。是否有遗漏，请重新查询确认。
- `--strict` 只在受已确定日期的变更（Web 证书）影响时，才把退出码设为 2。其他途径的结果不会改变退出码。
