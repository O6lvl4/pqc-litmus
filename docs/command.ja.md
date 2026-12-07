# pqc-litmus コマンド

[English](command.md) · 日本語 · [中文](command.zh.md)

コマンドのことは、全部ここにあります。短い説明は [README](../README.ja.md#コマンド) にあります。

`pqc-litmus` は Go で書いてあります。`openssl` などの外のコマンドは使いません。入っている `openssl` のバージョンで結果が変わることがなく、どのマシンでも同じ鍵交換（X25519MLKEM768 を先頭に）を申し出ます。

## 入れ方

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

## 使い方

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

## ほかの経路を調べる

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
