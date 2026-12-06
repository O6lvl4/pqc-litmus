// このサイトの設定。

// アドレスを調べる API（worker/ をデプロイしたもの）の URL。
// 自分のところで API を動かすときは、ここを書き換える。
// 手元で試すときは、web/.env.local に VITE_PQC_LITMUS_API=http://127.0.0.1:8787 と書くと、そちらが使われる。
export const API_URL = "https://pqc-litmus.aid-on.org";

// 解説の記事の URL。空のあいだは、リンクを出さない。
export const ARTICLE_URL = "";

// 手元で動かすコマンド（pqc-litmus）の説明の URL。ページでは調べられない経路の案内に使う。
export const SCRIPT_URL = "https://github.com/O6lvl4/pqc-litmus#コマンド";
