# pqc-litmus

[English](README.md) · 日本語 · [中文](README.zh.md)

自分のサイトの証明書と鍵交換を確かめるためのリポジトリです。

2026年12月2日、米政府の3つの機関（ONCD・NSA・CISA）が、米国の AI 企業から、いま使われている一部の暗号に影響する発見の開示を受けたと発表しました。何が見つかったのかは公表されていません。

その翌日に Chrome が、P-256 という種類の鍵を使う認証局を、2027年3月15日から信頼しない予定だと発表しました。証明書がそのままなら、その日から Chrome でサイトを開くと、ページの代わりに警告画面が出ます。Web の証明書について日付が決まっているのは、いまのところこの変更だけです。

このリポジトリは、自分のサイトがその日付に当てはまるかと、鍵交換が耐量子暗号との組み合わせになっているかを確かめます。Web の証明書のほかの経路（DNS、メール、SSH、HTTP/3、公開している署名用の鍵）で P-256 が使われているかも調べられます。

出典：Joint Statement on Recent Advances in Cryptographic and Cybersecurity Capabilities（ONCD・NSA・CISA、2026年12月2日）
<https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities>

出典：Keeping HTTPS Connections Safe in Chrome（Chrome Security Team、2026年12月3日）
<https://blog.google/security/keeping-https-connections-safe-in-chrome/>

## 入っているもの

| 使う人 | 入っているもの | 場所 |
| --- | --- | --- |
| コマンドを使わない人 | 確認用のページ | <https://o6lvl4.github.io/pqc-litmus/>（ソースは `web/`） |
| コマンドを使う人 | サイトをまとめて確かめるコマンド | `cmd/pqc-litmus/`（Go） |
| Claude Code を使う人 | 調べて報告と問い合わせの文面まで作るスキル | `skills/pqc-litmus/` |
| 自分のところで API を動かしたい人 | アドレスだけで調べる API | `api/`、`worker/`、`infra/` |

## 確認用のページ

<https://o6lvl4.github.io/pqc-litmus/>

サイトの URL を入れると、次のことを出します。

- 証明書を出した認証局と、その認証局の鍵の種類。日付の決まった変更の対象かどうか
- サーバー証明書の鍵の種類と有効期限
- 鍵交換の方式
- サーバーが送ってきた証明書チェーン

証明書のほかに、次のことも出します。こちらには日付の決まった変更がないので、判定は付けずに、見えたことだけを並べます。

- DNSSEC（DNS の答えに署名を付ける仕組み）を使っているかと、署名に使っている鍵の種類
- 証明書を出してよい認証局の指定（DNS の CAA という設定）
- サイトが公開している署名用の鍵の種類（ログインや API のトークンに付ける署名を確かめるための鍵）
- メールを受けるサーバーの名前
- HTTP/3 を案内しているか

メールサーバー、SSH、HTTP/3 の鍵交換は、ページでは調べません。下のコマンドで調べます。

ページは英語、日本語、中国語で出ます。言語はアドレスに入ります（`/en/`、`/ja/`、`/zh/`）。言語の付かないアドレスを開くと、前に選んだ言語か、ブラウザの言語の設定に合わせて、どれかに送ります。右上で、言語と、明るい配色・暗い配色を切り替えられます。配色は、選ばなければ端末の設定に合わせます。

ページのデザインは Figma Make で作ったもので、書き出したプロジェクトをそのまま `web/` に置いています（React と Vite）。API を呼ぶところだけを `web/src/api.ts` に分けてあります。証明書の中身を読んで判定するのは、ブラウザの中の `web/src/lib/pqc.js` です。

静的なページからは、相手のサイトの証明書を直接読めません。実際にサイトへつなぐのは、下の「アドレスだけで調べる API」です。入れた URL のうち、サイトの名前だけを API に送ります。

```
$ cd web
$ pnpm install
$ echo 'VITE_PQC_LITMUS_API=http://127.0.0.1:8787' > .env.local   # 手元の API を使うとき
$ pnpm dev
$ pnpm run build:pages   # 公開する形にビルドする。dist/ に、言語ごとのページと入口のページができる
```

ページの文言は `web/src/i18n/` にあります。言語ごとに1ファイルで、タイトルと説明文は `languages.json` です。

## コマンド

`pqc-litmus` は Go で書いてあります。`openssl` などの外のコマンドは使いません。入っている `openssl` のバージョンで結果が変わることがなく、どのマシンでも同じ鍵交換（X25519MLKEM768 を先頭に）を申し出ます。

Go（1.26 以上）があれば、次のどちらかで動かせます。

```
$ go install github.com/O6lvl4/pqc-litmus/cmd/pqc-litmus@latest          # 入れる
$ go run github.com/O6lvl4/pqc-litmus/cmd/pqc-litmus@latest example.com  # 入れずに1回だけ動かす
```

Go を入れていないマシンでは、[Releases](https://github.com/O6lvl4/pqc-litmus/releases/latest) に置いてある実行ファイルを使います。ファイル1つで動き、ほかに入れるものはありません。次は macOS（Apple シリコン）の例です。

```
$ curl -L https://github.com/O6lvl4/pqc-litmus/releases/latest/download/pqc-litmus_darwin_arm64.tar.gz | tar xz
$ ./pqc-litmus example.com
```

Windows では、PowerShell で次のようにします。

```
> curl.exe -LO https://github.com/O6lvl4/pqc-litmus/releases/latest/download/pqc-litmus_windows_amd64.zip
> tar -xf pqc-litmus_windows_amd64.zip
> .\pqc-litmus.exe example.com
```

ほかのマシンでは、ファイルの名前を次のものに替えます。どのファイルも、リリースのたびに、その OS の実機に上の手順で取ってきて、動くことを確かめています。

| マシン | ファイル |
| --- | --- |
| macOS（Apple シリコン） | `pqc-litmus_darwin_arm64.tar.gz` |
| macOS（Intel） | `pqc-litmus_darwin_amd64.tar.gz` |
| Linux（x86-64） | `pqc-litmus_linux_amd64.tar.gz` |
| Linux（ARM64） | `pqc-litmus_linux_arm64.tar.gz` |
| Windows（x86-64） | `pqc-litmus_windows_amd64.zip` |
| Windows（ARM64） | `pqc-litmus_windows_arm64.zip` |

ダウンロードしたファイルには、実行ファイルのほかに `pqc-litmus-licenses.txt` が入っています。実行ファイルに組み込まれているソフトウェアのライセンス文です。それぞれのファイルの SHA-256 は、同じ場所の `SHA256SUMS` にあります。macOS でブラウザからダウンロードすると、macOS が開くのを止めることがあります。上の `curl` で取るか、`xattr -d com.apple.quarantine pqc-litmus` を実行してください。

出力は英語が既定です。`--lang ja` を付けるか、環境変数 `LANG` が `ja` で始まっていれば（`ja_JP.UTF-8` など）、日本語で出ます。下は日本語の環境で動かした例です。

```
$ pqc-litmus example.com
example.com
  証明書を出した認証局  Cloudflare TLS Issuing ECC CA 3（鍵は P-256）
  2027年3月15日の変更   当てはまる。証明書がこのままなら、2027年3月15日から Chrome で警告画面が出る
  サーバー証明書の鍵    P-256（期限なし。Chrome は移すことを強く勧めている）
  鍵交換                X25519MLKEM768
  証明書の有効期限      2027-02-22

使ったもの：pqc-litmus（Go 1.27.4）
```

これは 2026年12月6日に取った結果です。

| 使い方 | コマンド |
| --- | --- |
| いくつかのサイトを確かめる | `pqc-litmus example.com www.example.co.jp` |
| ファイルに書いた一覧を確かめる | `pqc-litmus -f domains.txt` |
| Markdown の表で出す | `pqc-litmus -f domains.txt --markdown` |
| JSON で出す | `pqc-litmus -f domains.txt --json` |
| 当てはまるサイトがあれば終了コードを 2 にする | `pqc-litmus -f domains.txt --strict` |
| 出力の言語を決める（`en` か `ja`） | `pqc-litmus --lang ja example.com` |

JSON の中の文（エラーの理由、鍵の種類の呼び方など）も、出力の言語に合わせて変わります。スクリプトから JSON を読むときは、`--lang en` を付けて言語を固定してください。項目の名前と並びは、言語で変わりません。

TLS は Go の標準ライブラリでつなぎます。証明書チェーンが信頼できるかは確かめず、サーバーが送ってきた証明書をそのまま読みます。期限の切れた証明書のサイトでも、鍵の種類は出ます。HTTP/3 を調べるところだけ、[quic-go](https://github.com/quic-go/quic-go) を使っています。

コマンドは、サイトの 443番ポートに直接つなぎます。`HTTPS_PROXY` が設定されていても、プロキシは通しません。プロキシを通さないと外に出られないネットワークでは、「つながりませんでした」か「時間内に返事がありませんでした」と出ます。直接つなげるマシンで動かすか、確認用のページを使ってください。HTTPS で取りに行くところ（`--dns`、`--keys`、`--ct`）だけは、プロキシを通します。途中の機器が TLS を復号して検査しているネットワークでは、コマンドが読むのは、その機器が作った証明書です。サイトの証明書ではありません。

### ほかの経路を調べる

P-256 と従来の方式の鍵交換は、Web の証明書のほかの場所でも使われています。オプションを付けると、そこも調べます。どの経路にも、日付の決まった変更はありません。

| 調べる経路 | オプション | わかること |
| --- | --- | --- |
| DNS | `--dns` | DNSSEC（DNS の答えに署名を付ける仕組み）の署名に使っている鍵の種類、証明書を出してよい認証局の指定（CAA）、HTTP/3 の案内 |
| メール | `--mail` | メールを受けるサーバーの証明書と鍵交換。25番ポートにつないで調べる |
| SSH | `--ssh` | サーバーが申し出ている鍵交換と、サーバーの鍵の種類。ログインはしない |
| HTTP/3 | `--http3` | HTTP/3 の鍵交換が、耐量子暗号との組み合わせか |
| 公開している署名用の鍵 | `--keys` | ログインや API のトークンに付ける署名の鍵の種類。サイトの `/.well-known/` の下の決まった場所を読む |
| 上の5つ | `--all` | |
| 証明書の発行記録（CT ログ） | `--ct` | そのドメインに出ている証明書の名前と認証局。忘れていたサブドメインも出る |

```
$ pqc-litmus --all example.com
example.com
  証明書を出した認証局  Cloudflare TLS Issuing ECC CA 3（鍵は P-256）
  2027年3月15日の変更   当てはまる。証明書がこのままなら、2027年3月15日から Chrome で警告画面が出る
  サーバー証明書の鍵    P-256（期限なし。Chrome は移すことを強く勧めている）
  鍵交換                X25519MLKEM768
  証明書の有効期限      2027-02-22
  DNSSEC の署名         example.com は P-256（方式 13）、上位の com は P-256（方式 13）。P-256 の署名に、期限は決まっていない
  CAA の指定            指定なし
  HTTPS レコード        HTTP/3 を案内している（alpn=h3,h2）
  HTTP/3 の鍵交換       X25519MLKEM768
  公開している署名用の鍵  見つかりませんでした
  SSH の鍵交換          確かめられませんでした（時間内に返事がありませんでした）
  メールを受けるサーバー  メールを受けない設定になっています（example.com の MX が「.」）
```

SSH のサーバーがあるところでは、次のように出ます。

```
$ pqc-litmus --ssh github.com
  SSH の鍵交換          耐量子暗号との組み合わせを申し出ている（mlkem768x25519-sha256、sntrup761x25519-sha512、sntrup761x25519-sha512@openssh.com）
  SSH のサーバーの鍵    ssh-ed25519、ecdsa-sha2-nistp256（P-256。期限は決まっていない）、rsa-sha2-512、rsa-sha2-256、ssh-rsa
```

どちらも 2026年12月6日に取った結果です。SSH の例は、SSH の行だけを抜き出しています。

| 使い方 | コマンド |
| --- | --- |
| メールを送るときのサーバーなど、相手を決めて調べる | `pqc-litmus --starttls smtp smtp.example.com:587`（`imap` と `pop3` も使える） |
| SSH のポートを指定する | `pqc-litmus --ssh --ssh-port 2222 example.com` |
| DNS を引く先を替える | `pqc-litmus --dns --doh https://dns.google/resolve example.com` |
| 発行記録から名前を集めて、まとめて確かめる | `pqc-litmus --ct --names-only example.co.jp > names.txt`、次に `pqc-litmus -f names.txt` |

使う前に知っておくことがあります。

- `--ssh`、`--mail`、`--starttls` は、相手のサーバーの 443番ではないポートにつなぎます。22番、25番、指定したポートです。自社のサーバーか、確かめてよいと言われたサーバーにだけ使ってください。
- `--dns` と `--mail` は、調べる名前を公開の DNS（既定は `cloudflare-dns.com`）に送ります。`--ct` は、ドメインの名前を crt.sh に送ります。
- 25番ポートは、家庭や会社の回線では出口でふさがれていることがあります。そのときは「つながりませんでした」と出ます。サーバーの側の問題ではありません。
- crt.sh は、混んでいると答えを返さないことがあります。認証局の鍵が「調べられなかった」と出たら、時間をおいて試し直してください。同じドメインでも、引くたびに名前の数が変わることがありました（2026年12月6日に nic.ad.jp で試したとき、30 個と 19 個）。抜けがないかは、引き直して確かめてください。
- `--strict` が終了コードを 2 にするのは、日付の決まった変更（Web の証明書）に当てはまるときだけです。ほかの経路の結果では変わりません。

## Claude Code のスキル

```
/plugin marketplace add O6lvl4/pqc-litmus
/plugin install pqc-litmus@pqc-litmus
```

入れたあとは、「example.co.jp が 3月15日の Chrome の変更に当てはまるか調べて」のように頼みます。スキルは上のコマンドを動かして、次のものを作ります。

- 結論と、サイトごとの一覧表
- 当てはまるサイトで次にすること
- 提供元への問い合わせの文面
- メール、SSH、DNS などのほかの経路でわかったこと（頼んだとき）
- リポジトリの中で P-256 を使っている場所の一覧（頼んだとき）

## アドレスだけで調べる API

確認用のページからアドレスだけで調べられるように、Cloudflare の上で動く API を入れています。

| 場所 | 中身 |
| --- | --- |
| `api/` | 確認のプログラム。[Almide](https://github.com/almide/almide) で書き、wasm にビルドする |
| `worker/` | Cloudflare の Worker と、コンテナの定義 |
| `infra/` | Terraform の設定 |

### 仕組み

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
- DNS で見えるもの（DNSSEC の署名の方式、CAA、メールを受けるサーバー、HTTP/3 の案内）は、Worker が公開の DNS に問い合わせて調べます（`worker/src/dns.js`）。使っているのは `cloudflare-dns.com` で、相手のサイトにはつなぎません。
- 署名用の鍵の一覧は、Worker がサイトの `/.well-known/openid-configuration` と `/.well-known/jwks.json` を取りに行って読みます（`worker/src/keys.js`）。前者に鍵の一覧の場所（`jwks_uri`）が書いてあれば、そこも読みます。ほかのページは取得しません。別の場所へ飛ばす返事（リダイレクト）にはついていかず、返すのは鍵の種類だけです。
- Worker は、入力がサイトの名前の形をしているかを確かめます。1つの IP アドレスからは 1分に 20 回までで、同じサイトの結果は 10 分のあいだ使い回します。リクエストのログは取っていません。

### デプロイ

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

### 手元で動かす

```
$ almide build api/src/main.almd --target wasm -o api/dist/pqc-litmus-probe.wasm
$ nautra run --allow-net public:443 api/dist/pqc-litmus-probe.wasm example.com   # Nautra 0.2.0 以降
$ cd worker && npm ci && npx wrangler dev
$ curl 'http://127.0.0.1:8787/check?host=example.com'
```

## 判定の基準

| | 場所 | 当てはまる条件 | 期限 | 直すのはだれか |
| --- | --- | --- | --- | --- |
| 1 | 証明書を出した認証局の鍵 | P-256 を使っている | 2027年3月15日（Chrome） | 認証局。サイトの側は、認証局を選び直すか、提供元の切り替えを待つ |
| 2 | サーバー証明書の鍵 | P-256 を使っている | なし。Chrome は移すことを強く勧めている | サイトの側 |
| 3 | 鍵交換 | X25519MLKEM768 を使っていない | なし。Chrome と Mozilla が勧めている | サイトの側。サーバーやライブラリの更新が要ることがある |
| 4 | 自分で作っている署名 | JWT の ES256、パスキー、コード署名などで P-256 を使っている | なし。ブラウザの発表は Web の証明書だけが対象 | 自社 |
| 5 | DNSSEC の署名 | P-256（方式 13）で署名している | なし | ドメインの DNS を預けている先。上位のドメインは、その管理者 |
| 6 | メールサーバーの証明書と鍵交換 | 1 と 3 と同じ見方をする | なし。Chrome の変更は、Chrome で開くサイトだけが対象 | メールのサービスの提供元 |
| 7 | SSH | サーバーの鍵が P-256。または、鍵交換に耐量子暗号との組み合わせがない | なし | サーバーの管理者 |
| 8 | HTTP/3 の鍵交換 | X25519MLKEM768 を使っていない | なし | サイトの側 |

日付が決まっているのは 1 だけです。2 から 8 は、P-256 を使っている場所と、鍵交換が従来の方式だけの場所を知るための項目です。

ページが見るのは 1 から 3 と 5、それに 4 のうちサイトが公開している鍵です。コマンドは、オプションを付けると 5 から 8 も見ます。4 のうちリポジトリの中で使っている場所は、スキルが検索して一覧にします。

RSA の鍵を使う認証局は、Chrome の発表の対象に入っていません。Chrome が望ましいとしているのは、P-384 か、3072 ビット以上の RSA の鍵を使う認証局です。

## わからないこと

- 「P-256 が破られた」と公式に言った人はいません。何が見つかったのかは公表されていません。このリポジトリは、Chrome が発表した日付に当てはまるかを確かめるだけです。
- コマンドが見るのは、コマンドを動かした場所からつないだときに渡された証明書です。CDN は、つないできた相手や場所によって別の証明書を渡すことがあります。
- サーバーは証明書を複数持っていて、つないできた相手が受け付けると伝えた方式に合わせて選ぶことがあります。2026年12月7日に試したとき、www.google.com は、コマンドには WE2（鍵は P-256）が出した証明書を渡し、RSA の署名だけを受け付けると伝えたクライアントには WR2（鍵は RSA）が出した証明書を渡しました。コマンドとページは、ブラウザと同じように、両方を受け付けると伝えます。判定は、そのとき渡された証明書についてのものです。
- 認証局の証明書が渡されなかったとき、ページは「認証局の鍵がわかりませんでした」と出します。コマンドと API は、証明書に付いている署名から認証局の鍵の種類を推定して、推定であることを結果に書きます。
- DNS の結果は、公開の DNS から見えたものです。社内だけで使っている DNS の設定は見えません。
- SSH でわかるのは、サーバーが申し出ている方式の一覧です。実際にどの方式を使うかは、つなぐ側との組み合わせで決まります。
- HTTP/3 は、Web の証明書を調べるときと同じ鍵交換を申し出て、決まった方式で判定しています。
- 証明書の発行記録（CT ログ）に出るのは、発行された証明書です。いまサーバーに入っている証明書とは限りません。
- ページが署名用の鍵を探すのは、鍵の一覧の置き場所として決まっている場所だけです。別の場所で公開している鍵や、公開していない鍵（社内のサービスどうしで使う鍵など）は見つかりません。
- 判定は、2026年12月の時点で公表されている内容に合わせています。発表の内容が変わったら、基準も変わります。

## 動作の確認

```
$ node tests/test.mjs                       # 証明書を読んで判定する部分
$ go test ./...                             # pqc-litmus のコマンド
$ cd worker && node --test                  # Worker の入力の確認と、DNS、署名用の鍵の読み取り
$ cd api && almide test                     # Almide で書いた確認のプログラム
```

テストは外へつなぎません。`tests/samples/` にあるのは、example.com に対して実際に取った `openssl` と `curl` の出力です。

## 出典

- Chrome：[Keeping HTTPS Connections Safe in Chrome](https://blog.google/security/keeping-https-connections-safe-in-chrome/)
- Mozilla：[Accelerating our post-quantum transition](https://blog.mozilla.org/en/mozilla/post-quantum-transition/)
- ONCD・NSA・CISA の共同声明：[Joint Statement on Recent Advances in Cryptographic and Cybersecurity Capabilities](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities)

## ライセンス

MIT

Releases の実行ファイルには、Go の標準ライブラリ、[quic-go](https://github.com/quic-go/quic-go)、`golang.org/x` のモジュールが組み込まれています。v0.2.1 からは、それぞれのライセンス文が、ダウンロードしたファイルの中の `pqc-litmus-licenses.txt` にあります。このファイルは `scripts/licenses.sh` が書き出します。
