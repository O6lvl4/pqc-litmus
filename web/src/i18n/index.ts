// Display languages: which ones exist, how the page picks one, and the shape
// every language's sentences must fill in.
//
// The language is part of the path (/en/, /ja/, /zh/). A path that names a
// language always keeps it. Only the path without a language (the entry page)
// picks one, from what the visitor chose before or from the browser's languages.

import type { Failure, Verdict } from "../types";
import { en } from "./en";
import { ja } from "./ja";
import site from "./languages.json";
import { zh } from "./zh";

export const LANGS = ["en", "ja", "zh"] as const;
export type Lang = (typeof LANGS)[number];

// languages.json is also read by scripts/language-pages.mjs, which writes one
// HTML file per language and the entry page that picks between them.
export const DEFAULT_LANG = site.default as Lang;
const STORAGE_KEY = site.storageKey;

// What goes in <head> for a language, and what it is called in the switcher.
export const PAGE: Record<
  Lang,
  { label: string; htmlLang: string; title: string; description: string }
> = site.languages;

const isLang = (value: unknown): value is Lang => LANGS.includes(value as Lang);

// The language the path names, or null on the entry path.
export function langFromPath(pathname: string = location.pathname): Lang | null {
  const last = pathname.split("/").filter(Boolean).pop();
  return isLang(last) ? last : null;
}

// The browser's languages are a preference the visitor set, not a guess from
// where they are.
export function preferredLang(): Lang {
  try {
    const saved = localStorage.getItem(STORAGE_KEY);
    if (isLang(saved)) return saved;
  } catch {
    // Detection still works when storage is unavailable.
  }
  const preferences = navigator.languages?.length ? navigator.languages : [navigator.language];
  for (const preference of preferences) {
    const language = String(preference ?? "")
      .toLowerCase()
      .split(/[-_]/)[0];
    if (isLang(language)) return language;
  }
  return DEFAULT_LANG;
}

export function rememberLang(lang: Lang) {
  try {
    localStorage.setItem(STORAGE_KEY, lang);
  } catch {
    // The switch itself still works.
  }
}

// The address of the same page in another language, relative to this one.
export function langHref(lang: Lang, pathname: string = location.pathname): string {
  return `${langFromPath(pathname) ? "../" : "./"}${lang}/`;
}

export type Messages = {
  header: { language: string; theme: string; light: string; dark: string };
  hero: {
    title: { text: string; strong?: boolean }[];
    intro: string;
    check: string;
    checking: string;
  };
  unknown: string;
  noName: string;
  // A date written as 2027-03-15.
  date: (ymd: string) => string;
  // A time written as an ISO string.
  time: (iso: string) => string;
  list: (items: string[]) => string;
  issuerName: (organization: string, commonName: string) => string;
  keys: { ec: string; ecUnknown: string; rsa: (bits: number) => string };
  verdict: Record<
    Verdict,
    { title: string; body: (key: string, date: string, upper?: string) => string }
  >;
  facts: {
    title: string;
    site: string;
    issuer: string;
    issuerKey: string;
    leafKey: string;
    validUntil: (date: string) => string;
    keyExchange: string;
    hybrid: string;
    classical: string;
  };
  others: {
    title: string;
    lead: string;
    p256Found: (places: string) => string;
    p256None: string;
    signingGroup: string;
    caaGroup: string;
    routesGroup: string;
    foot: string;
    commandLink: string;
    // Where the command is explained, as a path after the repository's URL.
    commandPath: string;
  };
  places: { dnssec: string; dnssecParent: string; signingKeys: string };
  dnssec: { label: string; unused: string; unusedNote: string; note: string; parent: string };
  signingKeys: {
    label: string;
    failed: string;
    none: string;
    noneNote: string;
    note: string;
    count: (count: number) => string;
  };
  caa: {
    label: string;
    nobody: string;
    nobodyNote: string;
    unset: string;
    unsetNote: string;
    note: string;
  };
  mail: {
    label: string;
    none: string;
    noneNote: (domain: string) => string;
    note: (domain: string) => string;
  };
  http3: {
    advertised: string;
    advertisedNote: string;
    notAdvertised: string;
    neither: string;
    notInDns: string;
    notInReply: string;
  };
  chain: {
    title: string;
    mark: string;
    subject: string;
    issuer: string;
    key: string;
    signature: string;
    validity: string;
  };
  notes: {
    checkedAt: string;
    // The text before the command, the placeholder for a site's name inside it, the text after.
    openssl: { before: string; site: string; after: string };
    scope: string;
    background: string;
    sources: string;
    statement: string;
    chrome: string;
    separator: string;
    article: string;
  };
  errors: {
    title: string;
    announce: (message: string) => string;
    message: (error: Failure["error"]) => string;
  };
};

export const MESSAGES: Record<Lang, Messages> = { en, ja, zh };
