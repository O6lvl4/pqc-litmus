// Where the page calls the API.
// The API (worker/) returns the certificate chain as PEM together with what it
// found about the key exchange. Reading the certificates and judging them is
// done in the browser, by lib/pqc.js.
//
// Nothing here is a sentence: results and failures carry codes and values, and
// src/i18n/ turns them into the visitor's language when the page is drawn.

import { API_URL, ARTICLE_URL, REPO_URL } from "./config";
import { CHROME_DATE, analyze, isP256, normalizeHost } from "./lib/pqc.js";
import type { PqcName } from "./lib/pqc.js";
import type {
  Cert,
  Dns,
  ErrorCode,
  Failure,
  KxVerdict,
  Name,
  Result,
  SigningKeys,
  SiteReason,
  Verdict,
} from "./types";

const API = String(import.meta.env.VITE_PQC_LITMUS_API || API_URL).replace(/\/+$/, "");

export const articleUrl = ARTICLE_URL;
export const repoUrl = REPO_URL;

// The page where each certificate authority publishes its certificates, by organization name (O).
const CA_PAGES: Record<string, string> = {
  "Google Trust Services": "https://pki.goog/repository/",
  "Let's Encrypt": "https://letsencrypt.org/certificates/",
  Amazon: "https://www.amazontrust.com/repository/",
  "Sectigo Limited":
    "https://www.sectigo.com/knowledge-base/detail/Sectigo-Intermediate-Certificates/kA01N000000rfBO",
};

const fail = (code: ErrorCode, more: Omit<Failure["error"], "code"> = {}): Failure => ({
  error: { code, ...more },
});

// Takes the site's name out of what was typed. Input without https:// is accepted.
export function hostFromInput(value: string): string | Failure {
  const raw = value.trim();
  if (!raw) return fail("empty_url");
  let url: URL;
  try {
    url = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(raw) ? raw : `https://${raw}`);
  } catch {
    return fail("invalid_url");
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") return fail("invalid_url");
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(url.hostname) || url.hostname.includes(":"))
    return fail("ip_address");
  if (url.port && url.port !== "443") return fail("unsupported_port");
  if (
    url.hostname === "localhost" ||
    url.hostname.endsWith(".local") ||
    !url.hostname.includes(".")
  )
    return fail("private_host");
  const host = normalizeHost(url.hostname);
  if (!host) return fail("invalid_url");
  return host;
}

const ymd = (date: Date | null) => (date ? date.toISOString().slice(0, 10) : "");

function toName(name: PqcName): Name {
  return {
    organization: name.o || undefined,
    common_name: name.cn || undefined,
    source_url: CA_PAGES[name.o],
  };
}

type ApiBody = {
  checked_at?: string;
  pem?: string;
  raw?: string; // for an implementation that returns openssl's output as it is
  error?: string;
  code?: string;
  site?: { error?: string; code?: string; kex?: { name: string; pq: boolean } | null };
  // What was checked besides the certificate. null when it could not be checked; an older API has no such field.
  dns?: Dns | null;
  signing_keys?: SigningKeys | null;
};

// Turns the API's reply into what the page uses.
export function toResult(host: string, body: ApiBody): Result | Failure {
  const analysis = analyze(body.pem || body.raw || "");
  if (!analysis.leaf) return fail("no_certificate");

  const chain: Cert[] = analysis.chain.map((item, level) => ({
    level,
    subject: toName(item.subject),
    issuer: toName(item.issuer),
    key: {
      type: item.key.type,
      curve: item.key.curve || undefined,
      bits: item.key.bits,
      p256: isP256(item.key),
    },
    signature: item.sigAlg,
    not_before: ymd(item.notBefore),
    not_after: ymd(item.notAfter),
  }));

  // When the CA's certificate was not sent, the verdict is "unknown".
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
    key_exchange: { group: kex?.name || "" },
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

// The API gives a `code` beside each error, and a sentence. The page never shows
// the API's sentence: it picks its own, in the visitor's language, from the code.
// An API deployed before the codes existed sends only a Japanese sentence; those
// sentences (worker/src/index.js, api/src/judge.almd, api/src/target.almd) are
// matched by how they begin.
const SITE_REASONS: [string, SiteReason][] = [
  ["つながりませんでした", "not_reached"],
  ["証明書を受け取れませんでした", "no_certificate"],
  ["証明書を読み取れませんでした", "unreadable_certificate"],
];
const SITE_CODES: SiteReason[] = ["not_reached", "no_certificate", "unreadable_certificate"];
const API_CODES: ErrorCode[] = [
  "invalid_url",
  "ip_address",
  "not_public",
  "rate_limited",
  "timeout",
  "busy",
  "not_ready",
  "check_failed",
];

function siteReason(site: NonNullable<ApiBody["site"]>): SiteReason | undefined {
  const code = SITE_CODES.find((item) => item === site.code);
  return code || SITE_REASONS.find(([text]) => site.error?.startsWith(text))?.[1];
}

function apiErrorCode(status: number, body: ApiBody): ErrorCode {
  const code = API_CODES.find((item) => item === body.code);
  if (code) return code;
  const text = body.error || "";
  if (status === 429) return "rate_limited";
  if (status === 504) return "timeout";
  if (status === 503) return text.startsWith("混み合っています") ? "busy" : "not_ready";
  if (status === 400) {
    if (text.startsWith("IP アドレス")) return "ip_address";
    if (text.startsWith("この名前は")) return "not_public";
    return "invalid_url";
  }
  return "check_failed";
}

export async function fetchCheck(value: string): Promise<Result | Failure> {
  const host = hostFromInput(value);
  if (typeof host !== "string") return host;
  if (!API) return fail("no_api");

  let response: Response;
  try {
    response = await fetch(`${API}/check?host=${encodeURIComponent(host)}`);
  } catch {
    return fail("network");
  }
  let body: ApiBody = {};
  try {
    body = await response.json();
  } catch {
    // A reply that is not JSON is handled below with the rest.
  }

  if (response.ok && (body.pem || body.raw)) return toResult(host, body);

  // The site could not be connected to, or sent nothing to judge.
  if (body.site?.error || body.site?.code) {
    return fail("unreachable", { host, reason: siteReason(body.site) });
  }
  return fail(apiErrorCode(response.status, body));
}
