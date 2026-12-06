// サイトが決まった場所に公開している、署名を確かめるための鍵の一覧（JWKS）を読む。
// ログインや API のトークンに付ける署名の鍵で、Web の証明書とは別のもの。
//
// 読むのは次の場所だけ。ほかのページは取得しない。
//   https://サイト/.well-known/openid-configuration （鍵の一覧の場所が jwks_uri に書いてある）
//   そこに書いてある鍵の一覧の場所（別のサイトのこともある）
//   https://サイト/.well-known/jwks.json
import { normalizeHost } from "./host.js";

const MAX_BYTES = 256 * 1024;
const TIMEOUT_MS = 5000;
const MAX_KEYS = 50;

// 返事の本文を、決めた大きさまでだけ読む。越えたら null を返す。
async function readCapped(response, max) {
  const reader = response.body?.getReader();
  if (!reader) return "";
  const chunks = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > max) {
      await reader.cancel();
      return null;
    }
    chunks.push(value);
  }
  const all = new Uint8Array(size);
  let at = 0;
  for (const chunk of chunks) {
    all.set(chunk, at);
    at += chunk.byteLength;
  }
  return new TextDecoder().decode(all);
}

// JSON を取ってくる。なかったとき、JSON でなかったとき、別の場所へ飛ばされたときは json が null になる。
async function getJson(fetcher, url) {
  const response = await fetcher(url, {
    redirect: "manual",
    headers: { accept: "application/json", "user-agent": "pqc-litmus" },
    signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  const altSvc = response.headers.get("alt-svc");
  if (response.status !== 200) {
    await response.body?.cancel();
    return { json: null, altSvc };
  }
  const text = await readCapped(response, MAX_BYTES);
  let json = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = null;
  }
  return { json, altSvc };
}

const short = (value) => (typeof value === "string" && /^[A-Za-z0-9._+-]{1,24}$/.test(value) ? value : "");

// RSA の鍵の長さを、公開している数（n）の長さから出す。
function rsaBits(n) {
  if (typeof n !== "string" || !/^[A-Za-z0-9_-]+$/.test(n)) return 0;
  return Math.floor((n.length * 3) / 4) * 8;
}

// 鍵の一覧から、種類だけを取り出す。鍵そのものは返さない。
export function describeKeys(jwks) {
  const keys = jwks && Array.isArray(jwks.keys) ? jwks.keys : [];
  return keys
    .filter((k) => k && typeof k === "object" && short(k.kty))
    .slice(0, MAX_KEYS)
    .map((k) => {
      const kty = short(k.kty);
      const crv = short(k.crv);
      const alg = short(k.alg);
      return {
        kty,
        crv,
        alg,
        use: short(k.use),
        bits: kty === "RSA" ? rsaBits(k.n) : 0,
        p256: (kty === "EC" && crv === "P-256") || alg === "ES256",
      };
    });
}

// 設定に書いてある鍵の一覧の場所。https の、公開されている名前のものだけを使う。
export function jwksUriOf(config) {
  if (!config || typeof config.jwks_uri !== "string" || config.jwks_uri.length > 500) return "";
  let url;
  try {
    url = new URL(config.jwks_uri);
  } catch {
    return "";
  }
  if (url.protocol !== "https:" || url.username || url.password) return "";
  if (url.port && url.port !== "443") return "";
  if (!normalizeHost(url.hostname)) return "";
  url.hash = "";
  return url.href;
}

// Alt-Svc ヘッダーに HTTP/3 の案内があるか。ヘッダーがなければ null（わからない）。
export function altSvcHasH3(values) {
  const seen = values.filter((v) => typeof v === "string");
  if (!seen.length) return null;
  return seen.some((v) => /(^|[\s,])h3(-\d+)?=/.test(v));
}

export async function checkKeys(host, fetcher = fetch) {
  const base = `https://${host}`;
  const fallback = `${base}/.well-known/jwks.json`;
  const empty = { json: null, altSvc: null };
  const [config, direct] = await Promise.all([
    getJson(fetcher, `${base}/.well-known/openid-configuration`).catch(() => null),
    getJson(fetcher, fallback).catch(() => null),
  ]);
  // どちらの場所にもつなげなかったときは、「見つからなかった」ではなく「調べられなかった」にする。
  if (!config && !direct) throw new Error("could not reach the site");

  const altSvc = altSvcHasH3([config?.altSvc, direct?.altSvc]);
  const uri = jwksUriOf(config?.json);
  const candidates = [];
  if (uri && uri !== fallback) {
    candidates.push({ source: uri, reply: await getJson(fetcher, uri).catch(() => empty) });
  }
  candidates.push({ source: fallback, reply: direct || empty });

  for (const { source, reply } of candidates) {
    const keys = describeKeys(reply.json);
    if (keys.length) return { found: true, source, keys, alt_svc_h3: altSvc };
  }
  return { found: false, source: "", keys: [], alt_svc_h3: altSvc };
}
