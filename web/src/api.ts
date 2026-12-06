// 画面から API を呼ぶところ。
// API（worker/）は、証明書チェーンを PEM で、鍵交換を確かめた結果と一緒に返す。
// 証明書の中身を読んで判定するのは、ブラウザの中の lib/pqc.js。

import type { Cert, Dns, Failure, KxVerdict, Name, Result, SigningKeys, Verdict } from "./App";
import { API_URL, ARTICLE_URL, SCRIPT_URL } from "./config";
import { CHROME_DATE, analyze, isP256, keyLabel, normalizeHost } from "./lib/pqc.js";
import type { PqcName } from "./lib/pqc.js";

const API = String(import.meta.env.VITE_PQC_LITMUS_API || API_URL).replace(/\/+$/, "");

export const articleUrl = ARTICLE_URL;
export const scriptUrl = SCRIPT_URL;

// 認証局が証明書を公開しているページ。組織の名前（O）で引く。
const CA_PAGES: Record<string, string> = {
  "Google Trust Services": "https://pki.goog/repository/",
  "Let's Encrypt": "https://letsencrypt.org/certificates/",
  Amazon: "https://www.amazontrust.com/repository/",
  "Sectigo Limited":
    "https://www.sectigo.com/knowledge-base/detail/Sectigo-Intermediate-Certificates/kA01N000000rfBO",
};

const fail = (code: string, message: string): Failure => ({ error: { code, message } });

// 入力からサイトの名前を取り出す。https:// を省いた入力も受ける。
export function hostFromInput(value: string): string | Failure {
  const raw = value.trim();
  if (!raw) return fail("empty_url", "URL を入れてください。例: https://example.com");
  let url: URL;
  try {
    url = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(raw) ? raw : `https://${raw}`);
  } catch {
    return fail("invalid_url", "URL を入れてください。例: https://example.com");
  }
  if (url.protocol !== "https:" && url.protocol !== "http:")
    return fail("invalid_url", "URL を入れてください。例: https://example.com");
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(url.hostname) || url.hostname.includes(":"))
    return fail(
      "ip_address",
      "IP アドレスではなく、サイトの名前（example.com など）で入れてください。",
    );
  if (url.port && url.port !== "443")
    return fail("unsupported_port", "調べられるのは 443 番ポート（ふつうの https）だけです。");
  if (
    url.hostname === "localhost" ||
    url.hostname.endsWith(".local") ||
    !url.hostname.includes(".")
  )
    return fail("private_host", "インターネットに公開されているサイトだけを調べられます。");
  const host = normalizeHost(url.hostname);
  if (!host) return fail("invalid_url", "URL を入れてください。例: https://example.com");
  return host;
}

const ymd = (date: Date | null) => (date ? date.toISOString().slice(0, 10) : "");

function toName(name: PqcName): Name {
  const parts = [name.o && `O=${name.o}`, name.cn && `CN=${name.cn}`].filter(Boolean);
  return {
    text: parts.join(", ") || "（名前なし）",
    organization: name.o || undefined,
    common_name: name.cn || undefined,
    source_url: CA_PAGES[name.o],
  };
}

type ApiBody = {
  checked_at?: string;
  pem?: string;
  raw?: string; // openssl の出力をそのまま返す実装のとき
  error?: string;
  site?: { error?: string; kex?: { name: string; pq: boolean } | null };
  // 証明書のほかに調べたこと。調べられなかったときは null、古い API では項目そのものがない。
  dns?: Dns | null;
  signing_keys?: SigningKeys | null;
};

// API の返事を、画面が使う形に直す。
export function toResult(host: string, body: ApiBody): Result | Failure {
  const analysis = analyze(body.pem || body.raw || "");
  if (!analysis.leaf) {
    return fail("no_certificate", "サーバーから証明書を受け取れませんでした。");
  }

  const chain: Cert[] = analysis.chain.map((item, level) => ({
    level,
    subject: toName(item.subject),
    issuer: toName(item.issuer),
    key: {
      type: item.key.type,
      curve: item.key.curve || undefined,
      label: keyLabel(item.key),
      p256: isP256(item.key),
    },
    signature: item.sigAlg,
    not_before: ymd(item.notBefore),
    not_after: ymd(item.notAfter),
  }));

  // 認証局の証明書が送られてこなかったときは、わからないと出す。
  let certificate: Verdict = "unknown";
  let affected_upper: string | undefined;
  if (chain.length > 1) {
    certificate =
      analysis.caVerdict === "hit"
        ? "affected"
        : analysis.caVerdict === "clear"
          ? "not_affected"
          : "unknown";
    if (certificate === "affected" && !chain[1].key.p256) {
      affected_upper = analysis.cas.find((ca) => isP256(ca.key))?.name;
    }
  }
  const affected_levels = chain
    .filter((item) => item.level > 0 && item.key.p256)
    .map((item) => item.level);

  const kex = body.site?.kex;
  const key_exchange: KxVerdict = kex ? (kex.pq ? "post_quantum_hybrid" : "classical") : "unknown";

  return {
    host,
    checked_at: body.checked_at || new Date().toISOString(),
    key_exchange: { group: kex?.name || "わかりませんでした" },
    issuer: toName(analysis.leaf.issuer),
    chain,
    verdict: {
      certificate,
      affected_levels,
      affected_upper,
      key_exchange,
      chrome_date: CHROME_DATE,
    },
    dns: body.dns ?? null,
    signing_keys: body.signing_keys ?? null,
  };
}

export async function fetchCheck(value: string): Promise<Result | Failure> {
  const host = hostFromInput(value);
  if (typeof host !== "string") return host;
  if (!API) return fail("no_api", "調べるサーバーの場所が設定されていません。");

  let response: Response;
  try {
    response = await fetch(`${API}/check?host=${encodeURIComponent(host)}`);
  } catch {
    return fail(
      "network",
      "調べるサーバーにつなげませんでした。少し待ってから、もう一度試してください。",
    );
  }
  let body: ApiBody = {};
  try {
    body = await response.json();
  } catch {
    // 返事が JSON でないときは、下でまとめて扱う
  }

  if (response.ok && (body.pem || body.raw)) return toResult(host, body);

  if (response.status === 429)
    return fail(
      "rate_limited",
      body.error || "回数の上限に達しました。1分ほど待ってから、もう一度試してください。",
    );
  // サイトにつなげなかったとき
  if (body.site?.error) {
    const text = body.site.error.replace(/[。.]$/, "");
    return fail(
      "unreachable",
      `${host} は、${text}。調べられるのは、インターネットに公開されているサイトだけです。`,
    );
  }
  if (body.error) return fail("check_failed", body.error);
  return fail("check_failed", "少し待ってから、もう一度試してください。");
}
