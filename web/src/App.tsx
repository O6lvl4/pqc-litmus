import {
  FormEvent,
  MouseEvent,
  ReactNode,
  createContext,
  useContext,
  useEffect,
  useRef,
  useState,
} from "react";
import { articleUrl, fetchCheck, repoUrl } from "./api";
import { LANGS, MESSAGES, PAGE, langFromPath, langHref, preferredLang, rememberLang } from "./i18n";
import type { Lang, Messages } from "./i18n";
import type {
  CertKey,
  Dns,
  Failure,
  Name,
  Result,
  SigningKey,
  SigningKeys,
  Verdict,
} from "./types";

// The API is called from src/api.ts. The page holds no sample data.
// Every sentence comes from src/i18n/, through this context.
const I18n = createContext<Messages>(MESSAGES.en);
const useT = () => useContext(I18n);

const displayName = (value: Name, t: Messages) =>
  value.common_name || value.organization || t.noName;
const issuerName = (value: Name, t: Messages) =>
  value.organization && value.common_name
    ? t.issuerName(value.organization, value.common_name)
    : displayName(value, t);

// The same rules as keyLabel in lib/pqc.js, in the visitor's language.
const keyLabel = (key: CertKey, t: Messages) =>
  key.type === "EC"
    ? key.curve || t.keys.ecUnknown
    : key.type === "RSA"
      ? key.bits
        ? t.keys.rsa(key.bits)
        : "RSA"
      : key.type;

function Mark({ verdict }: { verdict: Verdict }) {
  return (
    <span className="mark" aria-hidden="true">
      {verdict === "affected" ? "!" : verdict === "not_affected" ? "✓" : "?"}
    </span>
  );
}

function Facts({ result }: { result: Result }) {
  const t = useT();
  const ca = result.chain.find((item) => item.level === 1);
  const leaf = result.chain.find((item) => item.level === 0);
  const caKey = (ca && keyLabel(ca.key, t)) || t.unknown;
  const v = result.verdict.certificate;
  const verdictText = t.verdict[v];
  return (
    <section className="card facts-card" aria-labelledby="facts-title">
      <h2 id="facts-title">{t.facts.title}</h2>
      <dl>
        <Fact label={t.facts.site} value={result.host} />
        <Fact
          label={t.facts.issuer}
          value={issuerName(result.issuer, t)}
          sourceUrl={result.issuer.source_url}
        />
        <div className={`fact strong verdict-fact ${v}`}>
          <dt>{t.facts.issuerKey}</dt>
          <dd>
            <span className="mono value">{caKey}</span>
            <div className="inline-verdict">
              <Mark verdict={v} />
              <div>
                <h3 id="result-title">{verdictText.title}</h3>
                <p>
                  {verdictText.body(
                    caKey,
                    result.verdict.chrome_date,
                    result.verdict.affected_upper,
                  )}
                </p>
              </div>
            </div>
          </dd>
        </div>
        <Fact
          label={t.facts.leafKey}
          value={(leaf && keyLabel(leaf.key, t)) || t.unknown}
          note={leaf ? t.facts.validUntil(leaf.not_after) : undefined}
        />
        <Fact
          label={t.facts.keyExchange}
          value={result.key_exchange.group || t.unknown}
          note={
            result.verdict.key_exchange === "post_quantum_hybrid"
              ? t.facts.hybrid
              : result.verdict.key_exchange === "classical"
                ? t.facts.classical
                : t.unknown
          }
        />
      </dl>
    </section>
  );
}

// Passing children instead of value puts a list or tags where the value goes.
function Fact({
  label,
  value,
  children,
  note,
  strong,
  sourceUrl,
}: {
  label: string;
  value?: string;
  children?: ReactNode;
  note?: string;
  strong?: Verdict;
  sourceUrl?: string;
}) {
  return (
    <div className={`fact ${strong ? `strong ${strong}` : ""}`}>
      <dt>{label}</dt>
      <dd>
        {children ?? <span className="mono value">{value}</span>}
        {note && <span className="note">{note}</span>}
        {sourceUrl && (
          <a className="source-link mono" href={sourceUrl} target="_blank" rel="noreferrer">
            <span>{sourceUrl}</span>
            <svg viewBox="0 0 16 16" aria-hidden="true">
              <path d="M6 3.5H3.5v9h9V10M8.5 3.5h4v4M12.2 3.8 7 9" />
            </svg>
          </a>
        )}
      </dd>
    </div>
  );
}

// What was checked besides the certificate and the key exchange.
// None of it has a change with a set date, so no verdict is given: only what was seen.
// Where P-256 turns up, it gets the same colour as the mark in the certificate chain.
function Tag({ children, p256 }: { children: ReactNode; p256?: boolean }) {
  return <span className={p256 ? "tag p256" : "tag"}>{children}</span>;
}

function DnssecFact({ dns }: { dns: Dns | null }) {
  const t = useT();
  const label = t.dnssec.label;
  const dnssec = dns?.dnssec;
  if (!dnssec) return <Fact label={label} value={t.unknown} />;
  if (!dnssec.signed)
    return <Fact label={label} value={t.dnssec.unused} note={t.dnssec.unusedNote} />;
  return (
    <Fact label={label} note={t.dnssec.note}>
      <ul className="zones">
        {dnssec.zones.map((item, index) => (
          <li key={item.zone}>
            <span className="mono">{item.zone}</span>
            {item.keys.map((key) => (
              <Tag key={key} p256={key === "P-256"}>
                {key}
              </Tag>
            ))}
            {index > 0 && <span className="where">{t.dnssec.parent}</span>}
          </li>
        ))}
      </ul>
    </Fact>
  );
}

const keyKind = (key: SigningKey, t: Messages) =>
  key.kty === "RSA"
    ? key.bits
      ? t.keys.rsa(key.bits)
      : "RSA"
    : key.crv || (key.kty === "EC" ? t.keys.ec : key.kty);

function KeysFact({ keys }: { keys: SigningKeys | null }) {
  const t = useT();
  const label = t.signingKeys.label;
  if (!keys) return <Fact label={label} value={t.signingKeys.failed} />;
  if (!keys.found)
    return <Fact label={label} value={t.signingKeys.none} note={t.signingKeys.noneNote} />;
  // Count the keys of each kind.
  const kinds = new Map<string, { count: number; p256: boolean }>();
  for (const key of keys.keys) {
    const name = keyKind(key, t);
    const kind = kinds.get(name) || { count: 0, p256: key.p256 };
    kinds.set(name, { count: kind.count + 1, p256: kind.p256 || key.p256 });
  }
  return (
    <Fact label={label} note={t.signingKeys.note} sourceUrl={keys.source}>
      <span className="tags">
        {[...kinds].map(([kind, { count, p256 }]) => (
          <Tag key={kind} p256={p256}>
            {kind}
            <small>{t.signingKeys.count(count)}</small>
          </Tag>
        ))}
      </span>
    </Fact>
  );
}

function CaaFact({ dns }: { dns: Dns | null }) {
  const t = useT();
  const label = t.caa.label;
  const caa = dns?.caa;
  if (!caa) return <Fact label={label} value={t.unknown} />;
  if (caa.issue_none) return <Fact label={label} value={t.caa.nobody} note={t.caa.nobodyNote} />;
  if (!caa.issue.length) return <Fact label={label} value={t.caa.unset} note={t.caa.unsetNote} />;
  return (
    <Fact label={label} note={t.caa.note}>
      <span className="tags">
        {caa.issue.map((name) => (
          <Tag key={name}>{name}</Tag>
        ))}
      </span>
    </Fact>
  );
}

function MailFact({ dns }: { dns: Dns | null }) {
  const t = useT();
  const label = t.mail.label;
  const mail = dns?.mail;
  if (!mail) return <Fact label={label} value={t.unknown} />;
  if (!mail.accepts_mail)
    return <Fact label={label} value={t.mail.none} note={t.mail.noneNote(mail.domain)} />;
  return (
    <Fact label={label} note={t.mail.note(mail.domain)}>
      <ul className="hosts mono">
        {mail.hosts.map((host) => (
          <li key={host}>{host}</li>
        ))}
      </ul>
    </Fact>
  );
}

function Http3Fact({ dns, keys }: { dns: Dns | null; keys: SigningKeys | null }) {
  const t = useT();
  const label = "HTTP/3";
  const inDns = dns?.http3?.advertised;
  const inReply = keys?.alt_svc_h3;
  if (inDns || inReply)
    return <Fact label={label} value={t.http3.advertised} note={t.http3.advertisedNote} />;
  if (inDns === false || inReply === false)
    return (
      <Fact
        label={label}
        value={t.http3.notAdvertised}
        note={
          inDns === false && inReply === false
            ? t.http3.neither
            : inDns === false
              ? t.http3.notInDns
              : t.http3.notInReply
        }
      />
    );
  return <Fact label={label} value={t.unknown} />;
}

// The places in this card where P-256 was found.
function p256Places(dns: Dns | null, keys: SigningKeys | null, t: Messages) {
  const places: string[] = [];
  const zones = dns?.dnssec?.zones || [];
  if (zones[0]?.keys.includes("P-256")) places.push(t.places.dnssec);
  else if (zones.some((item) => item.keys.includes("P-256"))) places.push(t.places.dnssecParent);
  if (keys?.keys.some((key) => key.p256)) places.push(t.places.signingKeys);
  return places;
}

function Others({ result }: { result: Result }) {
  const t = useT();
  const { dns, signing_keys: keys } = result;
  // An older API does not return these.
  if (!dns && !keys) return null;
  const places = p256Places(dns, keys, t);
  return (
    <section className="card facts-card others" aria-labelledby="others-title">
      <h2 id="others-title">{t.others.title}</h2>
      <p className="lead">{t.others.lead}</p>
      {places.length > 0 ? (
        <p className="found p256">
          <span aria-hidden="true">!</span>
          {t.others.p256Found(t.list(places))}
        </p>
      ) : (
        dns?.dnssec && keys && <p className="found">{t.others.p256None}</p>
      )}
      <h3 className="group-title">{t.others.signingGroup}</h3>
      <dl>
        <DnssecFact dns={dns} />
        <KeysFact keys={keys} />
      </dl>
      <h3 className="group-title">{t.others.caaGroup}</h3>
      <dl>
        <CaaFact dns={dns} />
      </dl>
      <h3 className="group-title">{t.others.routesGroup}</h3>
      <dl>
        <MailFact dns={dns} />
        <Http3Fact dns={dns} keys={keys} />
      </dl>
      <p className="foot">
        <span>{t.others.foot}</span>
        <a
          className="source-link"
          href={`${repoUrl}${t.others.commandPath}`}
          target="_blank"
          rel="noreferrer"
        >
          <span>{t.others.commandLink}</span>
          <svg viewBox="0 0 16 16" aria-hidden="true">
            <path d="M6 3.5H3.5v9h9V10M8.5 3.5h4v4M12.2 3.8 7 9" />
          </svg>
        </a>
      </p>
    </section>
  );
}

function Chain({ result }: { result: Result }) {
  const t = useT();
  return (
    <section className="card chain">
      <details>
        <summary>
          {t.chain.title}
          <span className="chevron" aria-hidden="true" />
        </summary>
        <div className="certs">
          {result.chain.map((item) => {
            const marked = item.level > 0 && result.verdict.affected_levels.includes(item.level);
            return (
              <article className="certificate" key={item.level}>
                {marked && (
                  <p className="certificate-mark">
                    <span aria-hidden="true">!</span>
                    {t.chain.mark}
                  </p>
                )}
                <dl>
                  <CertFact label={t.chain.subject} value={displayName(item.subject, t)} />
                  <CertFact label={t.chain.issuer} value={displayName(item.issuer, t)} />
                  <CertFact label={t.chain.key} value={keyLabel(item.key, t)} />
                  <CertFact label={t.chain.signature} value={item.signature} />
                  <CertFact
                    label={t.chain.validity}
                    value={`${item.not_before} — ${item.not_after}`}
                  />
                </dl>
              </article>
            );
          })}
        </div>
      </details>
    </section>
  );
}
function CertFact({ label, value }: { label: string; value: string }) {
  return (
    <div>
      <dt>{label}</dt>
      <dd className="mono">{value}</dd>
    </div>
  );
}

function ResultView({ result }: { result: Result }) {
  const t = useT();
  const { before, site, after } = t.notes.openssl;
  return (
    <div className="results">
      <Facts result={result} />
      <Others result={result} />
      <Chain result={result} />
      <footer className="notes">
        <p>
          {t.notes.checkedAt}
          {t.time(result.checked_at)}
        </p>
        <p>
          {before}
          <code>
            openssl s_client -connect {site}:443 -servername {site}
          </code>
          {after}
        </p>
        <p>{t.notes.scope}</p>
        <p>{t.notes.background}</p>
        <p className="sources">
          {t.notes.sources}
          <a href="https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities">
            {t.notes.statement}
          </a>
          {t.notes.separator}
          <a href="https://blog.google/security/keeping-https-connections-safe-in-chrome/">
            {t.notes.chrome}
          </a>
        </p>
        {articleUrl && <a href={articleUrl}>{t.notes.article}</a>}
      </footer>
    </div>
  );
}

// The site's name. The hyphen is drawn as a test strip; once there is a verdict,
// only the colour of the side that applies stays.
function Brand({ verdict, small }: { verdict?: Verdict; small?: boolean }) {
  return (
    <a className={small ? "brand small" : "brand"} href="./" aria-label="pqc-litmus">
      <span aria-hidden="true">pqc</span>
      <span className={verdict ? `strip is-${verdict}` : "strip"} aria-hidden="true">
        <i />
        <i />
      </span>
      <span aria-hidden="true">litmus</span>
    </a>
  );
}

// The colour theme. "auto" follows the device. The choice is applied to <html>
// by the script in index.html before the first paint, and kept in step here.
type ThemeMode = "auto" | "light" | "dark";
const THEME_KEY = "pqc-litmus-theme";

function savedTheme(): ThemeMode {
  try {
    const saved = localStorage.getItem(THEME_KEY);
    if (saved === "light" || saved === "dark") return saved;
  } catch {
    // Without storage the theme follows the device.
  }
  return "auto";
}

function useTheme() {
  const [mode, setMode] = useState<ThemeMode>(savedTheme);
  useEffect(() => {
    const device = matchMedia("(prefers-color-scheme: dark)");
    const apply = () =>
      document.documentElement.setAttribute(
        "data-theme",
        mode === "auto" ? (device.matches ? "dark" : "light") : mode,
      );
    apply();
    try {
      if (mode === "auto") localStorage.removeItem(THEME_KEY);
      else localStorage.setItem(THEME_KEY, mode);
    } catch {
      // A browser that refuses storage still gets the change it asked for.
    }
    if (mode !== "auto") return;
    device.addEventListener("change", apply);
    return () => device.removeEventListener("change", apply);
  }, [mode]);
  // Pressing the theme that is already chosen goes back to following the device.
  const choose = (want: "light" | "dark") => setMode((now) => (now === want ? "auto" : want));
  return [mode, choose] as const;
}

function SiteHeader({
  lang,
  verdict,
  onLang,
}: {
  lang: Lang;
  verdict?: Verdict;
  onLang: (event: MouseEvent<HTMLAnchorElement>, lang: Lang) => void;
}) {
  const t = useT();
  const [theme, chooseTheme] = useTheme();
  return (
    <header className="site-header">
      <div className="site-header-inner">
        <Brand verdict={verdict} small />
        <div className="site-controls">
          <div className="locale-switcher" role="group" aria-label={t.header.language}>
            {LANGS.map((code) =>
              code === lang ? (
                <span key={code} className="locale-btn active" aria-current="true" lang={code}>
                  {PAGE[code].label}
                </span>
              ) : (
                <a
                  key={code}
                  className="locale-btn"
                  href={`${langHref(code)}${location.search}`}
                  lang={code}
                  hrefLang={code}
                  onClick={(event) => onLang(event, code)}
                >
                  {PAGE[code].label}
                </a>
              ),
            )}
          </div>
          <div className="theme-toggle" role="group" aria-label={t.header.theme}>
            <button
              type="button"
              className="theme-btn"
              aria-pressed={theme === "light"}
              aria-label={t.header.light}
              title={t.header.light}
              onClick={() => chooseTheme("light")}
            >
              <svg
                aria-hidden="true"
                viewBox="0 0 16 16"
                fill="none"
                stroke="currentColor"
                strokeWidth="1.4"
                strokeLinecap="round"
              >
                <circle cx="8" cy="8" r="3" />
                <path d="M8 1v1.5M8 13.5V15M1 8h1.5M13.5 8H15M3.05 3.05 4.1 4.1M11.9 11.9l1.05 1.05M12.95 3.05 11.9 4.1M4.1 11.9l-1.05 1.05" />
              </svg>
            </button>
            <button
              type="button"
              className="theme-btn"
              aria-pressed={theme === "dark"}
              aria-label={t.header.dark}
              title={t.header.dark}
              onClick={() => chooseTheme("dark")}
            >
              <svg aria-hidden="true" viewBox="0 0 16 16" fill="currentColor">
                <path d="M13.5 10.5A6 6 0 0 1 5.5 2.5a.5.5 0 0 0-.6-.6A7 7 0 1 0 14.1 11.1a.5.5 0 0 0-.6-.6z" />
              </svg>
            </button>
          </div>
        </div>
      </div>
    </header>
  );
}

export default function App() {
  const initial = new URLSearchParams(location.search).get("url") || "";
  const [lang, setLang] = useState<Lang>(() => langFromPath() ?? preferredLang());
  const [url, setUrl] = useState(initial);
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<Result | null>(null);
  const [error, setError] = useState<Failure["error"] | null>(null);
  const started = useRef(false);
  const t = MESSAGES[lang];

  async function check(value: string, push = true) {
    setLoading(true);
    setResult(null);
    setError(null);
    if (push) {
      const next = new URL(location.href);
      value ? next.searchParams.set("url", value) : next.searchParams.delete("url");
      history.pushState({}, "", next);
    }
    const response = await fetchCheck(value);
    "error" in response ? setError(response.error) : setResult(response);
    setLoading(false);
  }
  function submit(event: FormEvent) {
    event.preventDefault();
    if (!loading) void check(url);
  }
  // Switches the language in place, so a result on screen stays. A click meant
  // for a new tab or window is left to the link itself.
  function switchLang(event: MouseEvent<HTMLAnchorElement>, next: Lang) {
    rememberLang(next);
    if (event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey)
      return;
    event.preventDefault();
    history.pushState({}, "", `${langHref(next)}${location.search}${location.hash}`);
    setLang(next);
  }
  useEffect(() => {
    // On the path without a language, move to the language that was picked.
    if (!langFromPath())
      history.replaceState({}, "", `${langHref(lang)}${location.search}${location.hash}`);
    const onPop = () => setLang((now) => langFromPath() ?? now);
    addEventListener("popstate", onPop);
    if (initial && !started.current) {
      started.current = true;
      void check(initial, false);
    }
    return () => removeEventListener("popstate", onPop);
  }, []);
  useEffect(() => {
    document.documentElement.lang = PAGE[lang].htmlLang;
    document.title = PAGE[lang].title;
    document
      .querySelector('meta[name="description"]')
      ?.setAttribute("content", PAGE[lang].description);
  }, [lang]);

  const announcement = loading
    ? t.hero.checking
    : result
      ? t.verdict[result.verdict.certificate].title
      : error
        ? t.errors.announce(t.errors.message(error))
        : "";
  return (
    <I18n.Provider value={t}>
      <SiteHeader lang={lang} verdict={result?.verdict.certificate} onLang={switchLang} />
      <main>
        <div className="shell">
          <div className="hero">
            <header className="intro">
              <Brand verdict={result?.verdict.certificate} />
              <h1>
                {t.hero.title.map((part) =>
                  part.strong ? (
                    <strong key={part.text}>{part.text}</strong>
                  ) : (
                    <span key={part.text}>{part.text}</span>
                  ),
                )}
              </h1>
              <p>{t.hero.intro}</p>
            </header>
            <form className="form" onSubmit={submit}>
              <label htmlFor="url">URL</label>
              <div>
                <span className="url-field">
                  <input
                    id="url"
                    type="text"
                    inputMode="url"
                    autoCapitalize="none"
                    autoCorrect="off"
                    spellCheck={false}
                    placeholder="https://example.com"
                    value={url}
                    onChange={(event) => setUrl(event.target.value)}
                  />
                </span>
                <button disabled={loading}>
                  {loading ? (
                    <>
                      <span className="button-progress" aria-hidden="true">
                        <i />
                        <i />
                        <i />
                      </span>
                      {t.hero.checking}
                    </>
                  ) : (
                    t.hero.check
                  )}
                </button>
              </div>
            </form>
          </div>
          <div className="sr-only" role="status" aria-live="polite" aria-atomic="true">
            {announcement}
          </div>
          {loading && (
            <div className="loading" aria-hidden="true">
              <div className="scan-progress">
                <span className="scan-track">
                  <i />
                </span>
                <span className="scan-node active" />
                <span className="scan-node" />
                <span className="scan-node" />
              </div>
              <p>{t.hero.checking}</p>
            </div>
          )}
          {!loading && error && (
            <section className="error" aria-labelledby="error-title">
              <span aria-hidden="true">i</span>
              <div>
                <h2 id="error-title">{t.errors.title}</h2>
                <p>{t.errors.message(error)}</p>
              </div>
            </section>
          )}
          {!loading && result && <ResultView result={result} />}
        </div>
      </main>
    </I18n.Provider>
  );
}
