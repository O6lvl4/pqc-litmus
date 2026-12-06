// サイトの名前の扱い。Worker の外（Node.js のテスト）からも読めるように、ここだけ分けてある。

const HOST_RE = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/;

// 入力からホスト名だけを取り出す。読めなければ空文字を返す。
// 返した名前は、そのままコンテナの中のコマンドの引数になる。
export function normalizeHost(input) {
  let s = String(input || "").trim().toLowerCase();
  if (!s || s.length > 300) return "";
  if (!/^[a-z][a-z0-9+.-]*:\/\//.test(s)) s = "https://" + s;
  let url;
  try {
    url = new URL(s);
  } catch {
    return "";
  }
  if (url.protocol !== "https:" || url.username || url.password) return "";
  if (url.port && url.port !== "443") return "";
  const host = url.hostname;
  if (!HOST_RE.test(host) || host.length > 253) return "";
  if (/^[0-9.]+$/.test(host)) return ""; // IP アドレスは受けない
  return host;
}

// 入力が IP アドレスだったか。名前として読めなかった理由を、返事で言い分けるのに使う。
export function isIpAddress(input) {
  let s = String(input || "").trim().toLowerCase();
  if (!s || s.length > 300) return false;
  if (!/^[a-z][a-z0-9+.-]*:\/\//.test(s)) s = "https://" + s;
  try {
    const host = new URL(s).hostname;
    return /^[0-9.]+$/.test(host) || host.startsWith("[");
  } catch {
    return false;
  }
}

// 同じサイトは同じコンテナに回す（結果を覚えているのがコンテナごとなので）。
export function poolIndex(host, size) {
  let h = 0;
  for (let i = 0; i < host.length; i++) h = (h * 31 + host.charCodeAt(i)) >>> 0;
  return h % size;
}
