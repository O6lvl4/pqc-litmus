# pqc-litmus

自分のサイトの証明書と鍵交換を確かめるためのリポジトリです。

2026年12月2日、米政府の3つの機関（ONCD・NSA・CISA）が、米国の AI 企業から、いま使われている一部の暗号に影響する発見の開示を受けたと発表しました。何が見つかったのかは公表されていません。

その翌日に Chrome が、P-256 という種類の鍵を使う認証局を、2027年3月15日から信頼しない予定だと発表しました。証明書がそのままなら、その日から Chrome でサイトを開くと、ページの代わりに警告画面が出ます。Web の証明書について日付が決まっているのは、いまのところこの変更だけです。

このリポジトリは、自分のサイトがその日付に当てはまるかと、鍵交換が耐量子暗号との組み合わせになっているかを確かめます。

出典：Joint Statement on Recent Advances in Cryptographic and Cybersecurity Capabilities（ONCD・NSA・CISA、2026年12月2日）
<https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities>

出典：Keeping HTTPS Connections Safe in Chrome（Chrome Security Team、2026年12月3日）
<https://blog.google/security/keeping-https-connections-safe-in-chrome/>

## 入っているもの

| 使う人 | 入っているもの | 場所 |
| --- | --- | --- |
| コマンドを使わない人 | 確認用のページ | <https://o6lvl4.github.io/pqc-litmus/>（ソースは `web/`） |
| コマンドを使う人 | サイトをまとめて確かめるスクリプト | `skills/pqc-litmus/scripts/pqc_litmus.py` |
| Claude Code を使う人 | 調べて報告と問い合わせの文面まで作るスキル | `skills/pqc-litmus/` |
| 会社で続けて見ておきたい人 | 毎日確かめる GitHub Actions | `.github/workflows/pages.yml` と `domains.txt` |
| 自分のところで API を動かしたい人 | アドレスだけで調べる API | `api/`、`worker/`、`infra/` |

## 確認用のページ

<https://o6lvl4.github.io/pqc-litmus/>

サイトの URL を入れると、次のことを出します。

- 証明書を出した認証局と、その認証局の鍵の種類。Chrome の発表に当たるかどうか
- サーバー証明書の鍵の種類と有効期限
- 鍵交換の方式
- 当たっていた場合に、サーバーや CDN の提供元に聞く3つのこと
- サーバーが送ってきた証明書チェーン

ページのデザインは Figma Make で作ったもので、書き出したプロジェクトをそのまま `web/` に置いています（React と Vite）。API を呼ぶところだけを `web/src/api.ts` に分けてあります。証明書の中身を読んで判定するのは、ブラウザの中の `web/src/lib/pqc.js` です。

静的なページからは、相手のサイトの証明書を直接読めません。実際にサイトへつなぐのは、下の「アドレスだけで調べる API」です。入れた URL のうち、サイトの名前だけを API に送ります。

```
$ cd web
$ pnpm install
$ echo 'VITE_PQC_LITMUS_API=http://127.0.0.1:8787' > .env.local   # 手元の API を使うとき
$ pnpm dev
```

## スクリプト

Python 3 と `openssl` コマンドがあれば動きます。ほかに入れるものはありません。

```
$ python3 skills/pqc-litmus/scripts/pqc_litmus.py example.com
example.com
  証明書を出した認証局  Cloudflare TLS Issuing ECC CA 3（鍵は P-256）
  2027年3月15日の変更   当てはまる。証明書がこのままなら、2027年3月15日から Chrome で警告画面が出る
  サーバー証明書の鍵    P-256（期限なし。Chrome は移すことを強く勧めている）
  鍵交換                X25519MLKEM768
  証明書の有効期限      2027-02-22

使ったもの：OpenSSL 3.5.9
```

これは 2026年12月6日に取った結果です。

| 使い方 | コマンド |
| --- | --- |
| いくつかのサイトを確かめる | `pqc_litmus.py example.com www.example.co.jp` |
| ファイルに書いた一覧を確かめる | `pqc_litmus.py -f domains.txt` |
| Markdown の表で出す | `pqc_litmus.py -f domains.txt --markdown` |
| JSON で出す | `pqc_litmus.py -f domains.txt --json` |
| 当てはまるサイトがあれば終了コードを 2 にする | `pqc_litmus.py -f domains.txt --strict` |
| 使う openssl を指定する | `pqc_litmus.py --openssl /opt/homebrew/bin/openssl example.com` |

鍵交換（X25519MLKEM768）まで確かめるには、OpenSSL 3.5 以上が要ります。macOS に最初から入っている `openssl` は LibreSSL で、新しい鍵交換を申し出ません。その場合、認証局の鍵とサーバー証明書の鍵は判定し、鍵交換は「調べられない」と出します。

## Claude Code のスキル

```
/plugin marketplace add O6lvl4/pqc-litmus
/plugin install pqc-litmus@pqc-litmus
```

入れたあとは、「example.co.jp が 3月15日の Chrome の変更に当てはまるか調べて」のように頼みます。スキルは上のスクリプトを動かして、次のものを作ります。

- 結論と、サイトごとの一覧表
- 当てはまるサイトで次にすること
- 提供元への問い合わせの文面
- リポジトリの中で P-256 を使っている場所の一覧（頼んだとき）

## 自社のサイトを毎日確かめる

このリポジトリを fork すると、自社のサイトの一覧を GitHub Actions が毎日確かめます。

1. このリポジトリを fork します。
2. `domains.txt` を、自社のサイトのアドレスに書き換えます。1行に1つ書きます。
3. Actions のタブを開き、ワークフローを有効にします。

確かめた結果は、Actions の実行結果の Summary に表で出ます。確かめるのは、`main` に push したときと、毎日 9時23分ごろ（日本時間）です。

公開の fork では、`domains.txt` と結果の表がだれにでも見えます。公開したくないアドレスは書かないでください。その場合は、スクリプトを手元か社内の CI で動かします。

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
  worker -->|"コマンドを1回実行"| nautra["コンテナの中の Nautra<br>外向きは 443 番だけ"]
  nautra --> probe["Almide の wasm<br>TLS の最初のやり取りを読む"]
  probe -->|"TCP 443"| site["調べたいサイト"]
```

- 暗号の計算はしていません。TLS 1.2 で話しかけると、サーバーは証明書チェーンを平文で返します。TLS 1.3 で「鍵交換は X25519MLKEM768 だけ」と申し出ると、対応しているサーバーは同じ番号を返します。この2つの返事を読むだけなので、OpenSSL は使っていません。
- コンテナを使うのは、Worker の TCP ソケットが Cloudflare の IP 範囲につなげないからです。Cloudflare の裏にあるサイトを調べるには、コンテナから直接つなぐ必要があります。
- コンテナの中では、[Nautra](https://github.com/Aid-On/nautra) が wasm を動かします。外向きの接続は Nautra が 443 番ポートだけに絞ります。プログラムは名前を引いて、インターネット上の公開アドレスのときだけつなぎます。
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
$ nautra run --allow-net '*:443' api/dist/pqc-litmus-probe.wasm example.com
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

ページとスクリプトが見るのは 1 から 3 です。4 は、スキルがリポジトリの中を検索して一覧にします。

RSA の鍵を使う認証局は、Chrome の発表の対象に入っていません。Chrome が望ましいとしているのは、P-384 か、3072 ビット以上の RSA の鍵を使う認証局です。

## わからないこと

- 「P-256 が破られた」と公式に言った人はいません。何が見つかったのかは公表されていません。このリポジトリは、Chrome が発表した日付に当てはまるかを確かめるだけです。
- スクリプトが見るのは、スクリプトを動かした場所からつないだときに渡された証明書です。CDN は、つないできた相手や場所によって別の証明書を渡すことがあります。
- 認証局の証明書が渡されなかったとき、ページは「認証局の鍵がわかりませんでした」と出します。スクリプトと API は、証明書に付いている署名から認証局の鍵の種類を推定して、推定であることを結果に書きます。
- 判定は、2026年12月の時点で公表されている内容に合わせています。発表の内容が変わったら、基準も変わります。

## 動作の確認

```
$ node tests/test.mjs          # 証明書を読んで判定する部分
$ cd worker && node --test     # Worker の入力の確認
$ cd api && almide test        # Almide で書いた確認のプログラム
```

テストは外へつなぎません。`tests/samples/` にあるのは、example.com に対して実際に取った `openssl` と `curl` の出力です。

## 出典

- Chrome：[Keeping HTTPS Connections Safe in Chrome](https://blog.google/security/keeping-https-connections-safe-in-chrome/)
- Mozilla：[Accelerating our post-quantum transition](https://blog.mozilla.org/en/mozilla/post-quantum-transition/)
- ONCD・NSA・CISA の共同声明：[Joint Statement on Recent Advances in Cryptographic and Cybersecurity Capabilities](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities)

## ライセンス

MIT
