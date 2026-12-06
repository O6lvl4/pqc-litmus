# pqc-litmus

[English](README.md) · [日本語](README.ja.md) · 中文

这是一个用来检查自己网站的证书和密钥交换的仓库。

2026年12月2日，美国政府的三个机构（ONCD、NSA、CISA）宣布，它们收到了美国 AI 企业的披露，内容是一项影响目前所用部分密码技术的发现。具体发现了什么，没有公布。

次日，Chrome 宣布，计划自 2027年3月15日起不再信任使用 P-256 这种密钥的证书颁发机构（CA）。如果证书保持不变，从那一天起用 Chrome 打开网站时，显示的将是警告界面，而不是网页。关于 Web 证书，目前已确定日期的只有这一项变更。

这个仓库用来检查自己的网站是否受这个日期的影响，以及密钥交换是否采用了与后量子密码的混合方式。也可以检查 Web 证书以外的途径（DNS、邮件、SSH、HTTP/3、公开的签名密钥）是否使用了 P-256。

来源：Joint Statement on Recent Advances in Cryptographic and Cybersecurity Capabilities（ONCD、NSA、CISA，2026年12月2日）
<https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities>

来源：Keeping HTTPS Connections Safe in Chrome（Chrome Security Team，2026年12月3日）
<https://blog.google/security/keeping-https-connections-safe-in-chrome/>

## 包含的内容

| 使用者 | 包含的内容 | 位置 |
| --- | --- | --- |
| 不使用命令的人 | 检查页面 | <https://o6lvl4.github.io/pqc-litmus/>（源码在 `web/`） |
| 使用命令的人 | 批量检查网站的命令 | `cmd/pqc-litmus/`（Go） |
| 使用 Claude Code 的人 | 完成检查，并写好报告和询问文稿的技能 | `skills/pqc-litmus/` |
| 想自己运行 API 的人 | 仅凭地址检查的 API | `api/`、`worker/`、`infra/` |

## 检查页面

<https://o6lvl4.github.io/pqc-litmus/>

输入网站的 URL 后，页面会显示以下内容。

- 签发证书的证书颁发机构（CA），以及该 CA 的密钥类型。是否在已确定日期的变更范围内
- 服务器证书的密钥类型和有效期
- 密钥交换的方式
- 服务器发来的证书链

除证书外，还会显示以下内容。这些项目没有已确定日期的变更，所以不作判定，只列出看到的情况。

- 是否使用 DNSSEC（为 DNS 应答添加签名的机制），以及签名所用的密钥类型
- 允许签发证书的 CA 的指定（DNS 中名为 CAA 的设置）
- 网站公开的签名密钥的类型（用于验证登录和 API 令牌上的签名的密钥）
- 接收邮件的服务器的名称
- 是否通告了 HTTP/3

邮件服务器、SSH 和 HTTP/3 的密钥交换，页面不检查，要用下面的命令检查。

页面有英语、日语和中文三种语言。语言写在地址中（`/en/`、`/ja/`、`/zh/`）。打开不带语言的地址时，会按上次选择的语言或浏览器的语言设置，跳转到其中一种语言的页面。在右上角可以切换语言，以及浅色和深色配色。没有选择配色时，跟随设备的设置。

页面的设计是用 Figma Make 制作的，导出的项目原样放在 `web/` 中（React 和 Vite）。只有调用 API 的部分单独放在 `web/src/api.ts` 中。读取证书内容并作出判定的，是在浏览器中运行的 `web/src/lib/pqc.js`。

静态页面无法直接读取对方网站的证书。实际连接网站的，是下面的“仅凭地址检查的 API”。输入的 URL 中，只有网站的名称会发送给 API。

```
$ cd web
$ pnpm install
$ echo 'VITE_PQC_LITMUS_API=http://127.0.0.1:8787' > .env.local   # 使用本地的 API 时
$ pnpm dev
$ pnpm run build:pages   # 构建成用于发布的形式。dist/ 中会生成各语言的页面和入口页面
```

页面的文案在 `web/src/i18n/` 中。每种语言一个文件，标题和说明文字在 `languages.json` 中。

## 命令

`pqc-litmus` 用 Go 编写，不使用 `openssl` 等外部命令。结果不会因本机所装 `openssl` 的版本而变化，在任何机器上都会提出相同的密钥交换（X25519MLKEM768 排在最前）。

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

### 检查其他途径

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

## Claude Code 技能

```
/plugin marketplace add O6lvl4/pqc-litmus
/plugin install pqc-litmus@pqc-litmus
```

安装之后，可以像“查一下 example.co.jp 是否受 3月15日 Chrome 变更的影响”这样提出请求。技能会运行上面的命令，并生成以下内容。

- 结论，以及按网站列出的一览表
- 受影响的网站接下来要做的事
- 写给提供商的询问文稿
- 在邮件、SSH、DNS 等其他途径上了解到的情况（提出要求时）
- 仓库中使用 P-256 的位置的列表（提出要求时）

## 仅凭地址检查的 API

为了让检查页面仅凭地址就能检查，仓库中包含一个运行在 Cloudflare 上的 API。

| 位置 | 内容 |
| --- | --- |
| `api/` | 检查程序。用 [Almide](https://github.com/almide/almide) 编写，构建为 wasm |
| `worker/` | Cloudflare 的 Worker，以及容器的定义 |
| `infra/` | Terraform 的配置 |

### 工作原理

```mermaid
flowchart LR
  page["检查页面<br>GitHub Pages"] -->|"网站的地址"| worker["Worker<br>检查输入、限制次数"]
  worker -->|"每次检查发送一次请求"| nautra["容器中的 Nautra<br>出站仅限公共地址的 443 号端口"]
  nautra --> probe["Almide 的 wasm<br>读取 TLS 最初的交互"]
  probe -->|"TCP 443"| site["要检查的网站"]
  worker -->|"DNS 查询"| doh["公共 DNS<br>cloudflare-dns.com"]
  worker -->|"签名密钥的列表"| site
```

- 不做密码运算。用 TLS 1.2 发起连接时，服务器会以明文返回证书链。用 TLS 1.3 提出“密钥交换只用 X25519MLKEM768”时，支持的服务器会返回相同的编号。只需读取这两个应答，所以没有使用 OpenSSL。只接受 TLS 1.3 的服务器会加密发送证书，因此 API 无法读取，页面也会如实提示；这样的服务器可以用命令检查。
- 之所以使用容器，是因为 Worker 的 TCP 套接字无法连接 Cloudflare 的 IP 范围。要检查位于 Cloudflare 后面的网站，必须从容器直接连接。
- 在容器中，[Nautra](https://github.com/Aid-On/nautra) 监听一个端口，Worker 每发来一次请求，就从头运行一次 wasm。Nautra 把出站连接限制为只能连接互联网上公共地址的 443 号端口（`worker/nautra.toml` 中的 `net = ["public:443"]`：本机、私有网络和云的元数据地址会被拒绝），内存上限为 32 MiB。程序自身也会先解析名称，只有解析出的地址全部是互联网上的公共地址时，才连接这些地址。
- 能从 DNS 看到的内容（DNSSEC 签名的算法、CAA、接收邮件的服务器、HTTP/3 的通告），由 Worker 查询公共 DNS 得到（`worker/src/dns.js`）。使用的是 `cloudflare-dns.com`，不连接对方的网站。
- 签名密钥的列表，由 Worker 获取并读取网站的 `/.well-known/openid-configuration` 和 `/.well-known/jwks.json`（`worker/src/keys.js`）。如果前者写有密钥列表的位置（`jwks_uri`），也会读取那里。不获取其他页面。不跟随指向别处的应答（重定向），返回的只有密钥的类型。
- Worker 会检查输入是否符合网站名称的形式。每个 IP 地址每分钟最多 20 次，同一网站的结果在 10 分钟内重复使用。不记录请求日志。

### 部署

需要 Almide 0.70、Node.js、正在运行的 Docker，以及 Cloudflare Workers 的付费套餐。因为容器是付费套餐的功能。

```
$ export CLOUDFLARE_API_TOKEN=<令牌>
$ cd infra
$ terraform init
$ terraform apply -var account_id=<账户 ID>
```

Cloudflare 的 Terraform provider（截至 v5.30.0）没有用于上传容器镜像的资源。因此，wasm 的构建和 `wrangler deploy` 是由 Terraform 调用 `infra/deploy.sh` 来执行的。使用自定义域名时（`-var hostname=... -var zone_id=...`），由 Terraform 的资源管理。

也可以不用 Terraform，只用 `sh infra/deploy.sh` 部署。这时可以直接使用 `wrangler login` 的认证。自定义域名通过环境变量传入。

```
$ API_HOSTNAME=pqc-litmus.example.com sh infra/deploy.sh
```

使用自定义域名后，workers.dev 的地址将不再使用。

部署之后，把得到的 URL 写入 `web/src/config.ts` 的 `API_URL`。如果要从其他页面调用，把该页面的源（origin）加到 `allowed_origins` 中。

### 在本地运行

```
$ almide build api/src/main.almd --target wasm -o api/dist/pqc-litmus-probe.wasm
$ nautra run --allow-net public:443 api/dist/pqc-litmus-probe.wasm example.com   # Nautra 0.2.0 或更高版本
$ cd worker && npm ci && npx wrangler dev
$ curl 'http://127.0.0.1:8787/check?host=example.com'
```

## 判定标准

| | 位置 | 受影响的条件 | 期限 | 由谁修改 |
| --- | --- | --- | --- | --- |
| 1 | 签发证书的证书颁发机构（CA）的密钥 | 使用 P-256 | 2027年3月15日（Chrome） | CA。网站一方要么重新选择 CA，要么等待提供商切换 |
| 2 | 服务器证书的密钥 | 使用 P-256 | 无。Chrome 强烈建议迁移 | 网站一方 |
| 3 | 密钥交换 | 未使用 X25519MLKEM768 | 无。Chrome 和 Mozilla 建议使用 | 网站一方。有时需要更新服务器或库 |
| 4 | 自己生成的签名 | 在 JWT 的 ES256、通行密钥、代码签名等处使用 P-256 | 无。浏览器的公告只针对 Web 证书 | 自己的公司 |
| 5 | DNSSEC 签名 | 用 P-256（算法 13）签名 | 无 | 域名 DNS 的托管方。上级域名则是其管理者 |
| 6 | 邮件服务器的证书和密钥交换 | 判断方法与 1 和 3 相同 | 无。Chrome 的变更只针对用 Chrome 打开的网站 | 邮件服务的提供商 |
| 7 | SSH | 服务器的密钥为 P-256。或者，密钥交换中没有与后量子密码的混合方式 | 无 | 服务器的管理者 |
| 8 | HTTP/3 的密钥交换 | 未使用 X25519MLKEM768 | 无 | 网站一方 |

已确定日期的只有 1。2 到 8 是用来了解哪些地方使用 P-256、哪些地方的密钥交换只有传统方式的项目。

页面检查的是 1 到 3 和 5，以及 4 中网站公开的密钥。命令加上选项后，也会检查 5 到 8。4 中在仓库里使用的位置，由技能搜索并列出。

使用 RSA 密钥的 CA 不在 Chrome 公告的范围内。Chrome 认为可取的，是使用 P-384 或 3072 位及以上 RSA 密钥的 CA。

## 尚不清楚的事

- 没有人正式说过“P-256 已被攻破”。具体发现了什么，没有公布。这个仓库只检查是否受 Chrome 公布的日期影响。
- 命令看到的，是从运行命令的地方连接时收到的证书。CDN 有时会根据连接方及其所在位置，给出不同的证书。
- 服务器可以持有多张证书，并根据连接方声明接受的方式选择其中一张。2026年12月7日试验时，www.google.com 给命令的是 WE2（密钥为 P-256）颁发的证书，给只声明接受 RSA 签名的客户端的是 WR2（密钥为 RSA）颁发的证书。命令和页面与浏览器一样，声明两种都接受。判定针对的是当时收到的证书。
- 没有收到证书颁发机构（CA）的证书时，页面会显示“未能确定 CA 的密钥”。命令和 API 会根据证书上的签名推断 CA 的密钥类型，并在结果中写明这是推断。
- DNS 的结果是从公共 DNS 看到的内容。只在公司内部使用的 DNS 设置看不到。
- SSH 能了解到的，是服务器提出的方式的列表。实际使用哪种方式，取决于与连接方的组合。
- HTTP/3 的检查，是提出与检查 Web 证书时相同的密钥交换，再根据最终确定的方式判定。
- 证书的签发记录（CT 日志）中出现的，是已签发的证书，不一定是服务器上现在安装的证书。
- 页面只在约定用来放置密钥列表的位置查找签名密钥。在其他位置公开的密钥，以及没有公开的密钥（如公司内部服务之间使用的密钥），是找不到的。
- 判定依据的是截至 2026年12月已公布的内容。公告的内容如有变化，标准也会随之变化。

## 测试

```
$ node tests/test.mjs                       # 读取证书并作出判定的部分
$ go test ./...                             # pqc-litmus 命令
$ cd worker && node --test                  # Worker 的输入检查，以及 DNS 和签名密钥的读取
$ cd api && almide test                     # 用 Almide 编写的检查程序
```

测试不连接外部。`tests/samples/` 中的内容，是对 example.com 实际取得的 `openssl` 和 `curl` 的输出。

## 来源

- Chrome：[Keeping HTTPS Connections Safe in Chrome](https://blog.google/security/keeping-https-connections-safe-in-chrome/)
- Mozilla：[Accelerating our post-quantum transition](https://blog.mozilla.org/en/mozilla/post-quantum-transition/)
- ONCD、NSA、CISA 的联合声明：[Joint Statement on Recent Advances in Cryptographic and Cybersecurity Capabilities](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities)

## 许可证

MIT

Releases 中的可执行文件包含 Go 的标准库、[quic-go](https://github.com/quic-go/quic-go) 和 `golang.org/x` 的模块。从 v0.2.1 起，它们的许可证文本在下载文件内的 `pqc-litmus-licenses.txt` 中。该文件由 `scripts/licenses.sh` 生成。
