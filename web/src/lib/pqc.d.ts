// Types for pqc.js. Only what the UI (api.ts) uses is written here.

export type PqcName = { cn: string; o: string; raw: string };
export type PqcKey = { type: string; curve: string; bits: number };
export type PqcCert = {
  source: "cert" | "text";
  subject: PqcName;
  issuer: PqcName;
  notBefore: Date | null;
  notAfter: Date | null;
  key: PqcKey;
  sigAlg: string;
  sigSize: number;
  isCA: boolean;
  selfSigned: boolean;
  names: string[];
};
export type PqcCa = { name: string; key: PqcKey; inferred: boolean; cert: PqcCert | null };
export type PqcResult = {
  chromeDate: string;
  chain: PqcCert[];
  leaf: PqcCert | null;
  cas: PqcCa[];
  issuingCa: PqcCa | null;
  caVerdict: "hit" | "clear" | "unknown";
  leafVerdict: "advise" | "clear" | "unknown";
  kex: { name: string; pq: boolean } | null;
  tls: string;
  tool: { name: string; version: string; canPq: boolean } | null;
  fromCurl: boolean;
  kexVerdict: "ok" | "advise" | "unknown";
  kexCaveat: boolean;
  problems: string[];
};

export const CHROME_DATE: string;
export function analyze(input: string | Uint8Array): PqcResult;
export function parseCert(der: Uint8Array): PqcCert;
export function pemBlocks(text: string): Uint8Array[];
export function keyLabel(key: PqcKey | null | undefined): string;
export function isP256(key: PqcKey | null | undefined): boolean;
export function normalizeHost(input: string): string;
export function opensslCommand(host: string): string;
export function describeKex(name: string): { name: string; pq: boolean } | null;
export function daysUntil(date: string, now?: number): number;
