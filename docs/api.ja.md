# アドレスだけで調べる API

[English](api.md) · 日本語 · [中文](api.zh.md)

確認用のページからアドレスだけで調べられるように、Cloudflare の上で動く API を入れています。

| 場所 | 中身 |
| --- | --- |
| `api/` | 確認のプログラム。[Almide](https://github.com/almide/almide) で書き、wasm にビルドする |
| `worker/` | Cloudflare の Worker と、コンテナの定義 |
| `infra/` | Terraform の設定 |

## 仕組み

```mermaid
flowchart LR
  page["確認用のページ<br>GitHub Pages"] -->|"サイトのアドレス"| worker["Worker<br>入力の確認、回数制限"]
  worker -->|"確認1回につきリクエスト1回"| nautra["コンテナの中の Nautra<br>外向きは公開アドレスの 443 番だけ"]
  nautra --> probe["Almide の wasm<br>TLS の最初のやり取りを読む"]
  probe -->|"TCP 443"| site["調べたいサイト"]
  worker -->|"DNS の問い合わせ"| doh["公開の DNS<br>cloudflare-dns.com"]
  worker -->|"署名用の鍵の一覧"| site
```

- 暗号の計算はしていません。TLS 1.2 で話しかけると、サーバーは証明書チェーンを平文で返します。TLS 1.3 で「鍵交換は X25519MLKEM768 だけ」と申し出ると、対応しているサーバーは同じ番号を返します。この2つの返事を読むだけなので、OpenSSL は使っていません。TLS 1.3 だけを受け付けるサーバーは証明書を暗号化して送るので、API では読めず、ページにもそう出ます。そういうサーバーは、コマンドなら調べられます。
- コンテナを使うのは、Worker の TCP ソケットが Cloudflare の IP 範囲につなげないからです。Cloudflare の裏にあるサイトを調べるには、コンテナから直接つなぐ必要があります。
- コンテナの中では、[Nautra](https://github.com/Aid-On/nautra) がポートで待ち受け、Worker からリクエストが届くたびに wasm を最初から1回動かします。外向きの接続は Nautra がインターネット上の公開アドレスの 443 番ポートだけに絞り（`worker/nautra.toml` の `net = ["public:443"]`。自分のマシン、プライベートネットワーク、クラウドのメタデータのアドレスは断ります）、メモリは 32 MiB までにしています。プログラムの側でも名前を引いて、引いたアドレスが全部インターネット上の公開アドレスのときだけ、そのアドレスにつなぎます。
- Cloudflare のコンテナからの接続にだけ答えないサーバーがあります（Xserver の共用サーバーで見つかりました。同じプローブをほかの場所で動かすと答えます）。コンテナが 5 秒以内に決着しないか、サイトに届かなかったと答えたときは、Worker は Cloud Run の東京に置いたもう 1 つのプローブにも聞きます。同じ Nautra のイメージ、同じ wasm、同じ許可で、Bearer トークンで守っています（`cloudrun/nautra.toml`。イメージは `worker/Dockerfile` から作ります）。先に決着した答えを返し、その中の `checked_from` がどちらで調べたか（`cloudflare` か `cloud-run-tokyo`）を示します。
- DNS で見えるもの（DNSSEC の署名の方式、CAA、メールを受けるサーバー、HTTP/3 の案内）は、Worker が公開の DNS に問い合わせて調べます（`worker/src/dns.js`）。使っているのは `cloudflare-dns.com` で、相手のサイトにはつなぎません。
- 署名用の鍵の一覧は、Worker がサイトの `/.well-known/openid-configuration` と `/.well-known/jwks.json` を取りに行って読みます（`worker/src/keys.js`）。前者に鍵の一覧の場所（`jwks_uri`）が書いてあれば、そこも読みます。ほかのページは取得しません。別の場所へ飛ばす返事（リダイレクト）にはついていかず、返すのは鍵の種類だけです。
- Worker は、入力がサイトの名前の形をしているかを確かめます。1つの IP アドレスからは 1分に 20 回までで、同じサイトの結果は 10 分のあいだ使い回します。リクエストのログは取っていません。

## デプロイ

Almide 0.70、Node.js、動いている Docker と、Cloudflare の Workers の有料プランが要ります。コンテナが有料プランの機能だからです。

```
$ export CLOUDFLARE_API_TOKEN=<トークン>
$ cd infra
$ terraform init
$ terraform apply -var account_id=<アカウントの ID>
```

Cloudflare の Terraform プロバイダー（v5.30.0 の時点）には、コンテナのイメージを載せるリソースがありません。そのため、wasm のビルドと `wrangler deploy` は、Terraform から `infra/deploy.sh` を呼んで実行しています。独自ドメインを付ける場合（`-var hostname=... -var zone_id=...`）は、Terraform のリソースで管理します。

Terraform を使わずに `sh infra/deploy.sh` だけで出すこともできます。このときは、`wrangler login` の認証がそのまま使えます。独自ドメインは環境変数で渡します。

```
$ API_HOSTNAME=pqc-litmus.example.com sh infra/deploy.sh
```

独自ドメインを付けると、workers.dev のアドレスは使われなくなります。

デプロイしたら、出てきた URL を `web/src/config.ts` の `API_URL` に書きます。別のページから呼ぶ場合は、そのページのオリジンを `allowed_origins` に足します。

Cloud Run のプローブは `GCP_PROJECT=<プロジェクト> sh infra/deploy-cloudrun.sh` でデプロイします。サービスと Secret Manager のトークンを作り、Worker に secret の `OUTSIDE_PROBE_URL` と `OUTSIDE_PROBE_TOKEN` を渡します。この 2 つがなければ、Worker はコンテナだけを使います。

どちらのスクリプトも、ふだんは Docker でイメージを作ります。`BUILDER=nautra` を付けると Docker を使いません。Nautra 0.6.2 以降が crane を動かし（`nautra run --linux`）、`worker/Dockerfile` に書いた Nautra のイメージに wasm と `nautra.toml` を重ねて、Cloudflare のレジストリか Artifact Registry に送ります（`infra/nautra-image.sh`）。層を作るのに Python 3 を使います。

## 手元で動かす

```
$ almide build api/src/main.almd --target wasm -o api/dist/pqc-litmus-probe.wasm
$ nautra run --allow-net public:443 api/dist/pqc-litmus-probe.wasm example.com   # Nautra 0.2.0 以降
$ cd worker && npm ci && npx wrangler dev
$ curl 'http://127.0.0.1:8787/check?host=example.com'
```
