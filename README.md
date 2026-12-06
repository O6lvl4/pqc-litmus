# pqc-litmus

自分のサイトが、Chrome の 2027年3月15日の変更に当てはまるかを確かめるためのリポジトリです。

Chrome は 2026年12月3日に、P-256 という種類の鍵を使う認証局を、2027年3月15日から信頼しない予定だと発表しました。証明書がそのままなら、その日から Chrome でサイトを開くと、ページの代わりに警告画面が出ます。当てはまるかどうかは、サイトの証明書を出した認証局の鍵を見ればわかります。

出典：Keeping HTTPS Connections Safe in Chrome（Chrome Security Team、2026年12月3日）
<https://blog.google/security/keeping-https-connections-safe-in-chrome/>

## 入っているもの

| 使う人 | 入っているもの | 場所 |
| --- | --- | --- |
| コマンドを使わない人 | 確認用のページ | <https://o6lvl4.github.io/pqc-litmus/> |
| コマンドを使う人 | サイトをまとめて確かめるスクリプト | `skills/pqc-litmus/scripts/pqc_litmus.py` |
| Claude Code を使う人 | 調べて報告と問い合わせの文面まで作るスキル | `skills/pqc-litmus/` |
| 会社で続けて見ておきたい人 | 毎日確かめて表にする GitHub Actions | `.github/workflows/pages.yml` と `domains.txt` |

## 確認用のページ

<https://o6lvl4.github.io/pqc-litmus/>

証明書のファイルか、コマンドの結果を入れると、やさしい言葉で読み解きます。

- 方法1：Chrome の「証明書ビューア」から証明書を保存して、ページに入れます。何もインストールせずにできます。
- 方法2：ページが作る `openssl` のコマンドを打って、出てきた文字を貼ります。鍵交換までわかります。

当てはまっていた場合は、サーバーや CDN の提供元に送る問い合わせの文面が出ます。入れたデータはブラウザの中で読むだけで、外へ送りません。

静的なページからは、相手のサイトの証明書を直接読めません。そのため、アドレスを入れるだけで調べる形にはしていません。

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

このリポジトリを fork すると、自社のサイトの一覧を毎日確かめて、確認用のページに表として出せます。

1. このリポジトリを fork します。
2. `domains.txt` を、自社のサイトのアドレスに書き換えます。1行に1つ書きます。
3. fork したリポジトリの Settings の Pages を開き、Source を「GitHub Actions」にします。
4. Actions のタブを開き、ワークフローを有効にします。

`https://<アカウント名>.github.io/pqc-litmus/` に、確かめた結果の表が出ます。確かめるのは、`main` に push したときと、毎日 9時23分ごろ（日本時間）です。

公開の fork では、`domains.txt` と結果の表がだれにでも見えます。公開したくないアドレスは書かないでください。その場合は、スクリプトを手元か社内の CI で動かします。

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
- 認証局の証明書が渡されなかったときは、証明書に付いている署名から認証局の鍵の種類を推定します。ページは署名の長さを、スクリプトは署名の方式を使います。
- 判定は、2026年12月の時点で公表されている内容に合わせています。発表の内容が変わったら、基準も変わります。

## 動作の確認

```
$ node tests/test.js
```

テストは外へつなぎません。`tests/samples/` にあるのは、example.com に対して実際に取った `openssl` と `curl` の出力です。

## 出典

- Chrome：[Keeping HTTPS Connections Safe in Chrome](https://blog.google/security/keeping-https-connections-safe-in-chrome/)
- Mozilla：[Accelerating our post-quantum transition](https://blog.mozilla.org/en/mozilla/post-quantum-transition/)
- ONCD・NSA・CISA の共同声明：[Joint Statement on Recent Advances in Cryptographic and Cybersecurity Capabilities](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities)

## ライセンス

MIT
