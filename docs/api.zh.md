# 仅凭地址检查的 API

[English](api.md) · [日本語](api.ja.md) · 中文

为了让检查页面仅凭地址就能检查，仓库中包含一个运行在 Cloudflare 上的 API。

| 位置 | 内容 |
| --- | --- |
| `api/` | 检查程序。用 [Almide](https://github.com/almide/almide) 编写，构建为 wasm |
| `worker/` | Cloudflare 的 Worker，以及容器的定义 |
| `infra/` | Terraform 的配置 |

## 工作原理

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
- 有些服务器只不响应来自 Cloudflare 容器的连接（在 Xserver 的共享服务器上发现；同一探针在其他地方运行时会响应）。如果容器在 5 秒内没有得出结论，或报告无法连接到站点，Worker 还会询问部署在 Cloud Run 东京的另一个探针：同一 Nautra 镜像、同一 wasm、同样的授权，并由 Bearer 令牌保护（`cloudrun/nautra.toml`，镜像由 `worker/Dockerfile` 构建）。返回先得出结论的答案，其中的 `checked_from` 表示在哪里检查（`cloudflare` 或 `cloud-run-tokyo`）。
- 能从 DNS 看到的内容（DNSSEC 签名的算法、CAA、接收邮件的服务器、HTTP/3 的通告），由 Worker 查询公共 DNS 得到（`worker/src/dns.js`）。使用的是 `cloudflare-dns.com`，不连接对方的网站。
- 签名密钥的列表，由 Worker 获取并读取网站的 `/.well-known/openid-configuration` 和 `/.well-known/jwks.json`（`worker/src/keys.js`）。如果前者写有密钥列表的位置（`jwks_uri`），也会读取那里。不获取其他页面。不跟随指向别处的应答（重定向），返回的只有密钥的类型。
- Worker 会检查输入是否符合网站名称的形式。每个 IP 地址每分钟最多 20 次，同一网站的结果在 10 分钟内重复使用。不记录请求日志。

## 部署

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

Cloud Run 上的探针用 `GCP_PROJECT=<项目> sh infra/deploy-cloudrun.sh` 部署。它会创建服务和 Secret Manager 中的令牌，并把 secret `OUTSIDE_PROBE_URL` 和 `OUTSIDE_PROBE_TOKEN` 交给 Worker。没有这两个 secret 时，Worker 只使用容器。

两个脚本默认用 Docker 构建镜像。设置 `BUILDER=nautra` 时完全不使用 Docker：由 Nautra 0.6.2 或更新版本运行 crane（`nautra run --linux`），在 `worker/Dockerfile` 中写的 Nautra 镜像上叠加 wasm 和 `nautra.toml`，再推送到 Cloudflare 的镜像仓库或 Artifact Registry（`infra/nautra-image.sh`）。打包层需要 Python 3。

## 在本地运行

```
$ almide build api/src/main.almd --target wasm -o api/dist/pqc-litmus-probe.wasm
$ nautra run --allow-net public:443 api/dist/pqc-litmus-probe.wasm example.com   # Nautra 0.2.0 或更高版本
$ cd worker && npm ci && npx wrangler dev
$ curl 'http://127.0.0.1:8787/check?host=example.com'
```
