// What the page shows, in a form that does not depend on the display language.
// Sentences are chosen from src/i18n/ when the page is drawn, so switching the
// language redraws a result without asking the API again.

export type Verdict = "affected" | "not_affected" | "unknown";
export type KxVerdict = "post_quantum_hybrid" | "classical" | "unknown";

export type Name = {
  organization?: string;
  common_name?: string;
  source_url?: string;
};

export type CertKey = { type: string; curve?: string; bits: number; p256: boolean };

export type Cert = {
  level: number;
  subject: Name;
  issuer: Name;
  key: CertKey;
  signature: string;
  not_before: string;
  not_after: string;
};

export type Result = {
  host: string;
  checked_at: string;
  // "" when the group could not be read.
  key_exchange: { group: string };
  issuer: Name;
  chain: Cert[];
  verdict: {
    certificate: Verdict;
    affected_levels: number[];
    // The CA with a P-256 key, when it sits above the one that issued the certificate.
    affected_upper?: string;
    key_exchange: KxVerdict;
    chrome_date: string;
  };
  dns: Dns | null;
  signing_keys: SigningKeys | null;
};

// What DNS showed. A part that could not be looked up is null.
export type Dns = {
  zone: string;
  dnssec: {
    signed: boolean;
    zones: { zone: string; algorithms: number[]; keys: string[] }[];
  } | null;
  caa: { at: string; issue: string[]; issuewild: string[]; issue_none: boolean } | null;
  mail: { domain: string; hosts: string[]; accepts_mail: boolean } | null;
  http3: { advertised: boolean } | null;
};

// The keys a site publishes for verifying signatures.
export type SigningKey = {
  kty: string;
  crv: string;
  alg: string;
  use: string;
  bits: number;
  p256: boolean;
};

export type SigningKeys = {
  found: boolean;
  source: string;
  keys: SigningKey[];
  // Whether the server's reply advertised HTTP/3. null when the reply had no such field.
  alt_svc_h3: boolean | null;
};

export type ErrorCode =
  | "empty_url"
  | "invalid_url"
  | "ip_address"
  | "unsupported_port"
  | "private_host"
  | "not_public"
  | "no_certificate"
  | "no_api"
  | "network"
  | "rate_limited"
  | "unreachable"
  | "timeout"
  | "busy"
  | "not_ready"
  | "check_failed";

// Why a site that was probed gave no chain to judge.
export type SiteReason = "not_reached" | "no_certificate" | "unreadable_certificate";

export type Failure = {
  error: {
    code: ErrorCode;
    host?: string;
    reason?: SiteReason;
  };
};
