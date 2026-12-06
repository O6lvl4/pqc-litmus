import { FormEvent, useEffect, useRef, useState } from "react";
import { articleUrl, fetchCheck } from "./api";

export type Verdict = "affected" | "not_affected" | "unknown";
export type KxVerdict = "post_quantum_hybrid" | "classical" | "unknown";
export type Name = {
  text: string;
  organization?: string;
  common_name?: string;
  source_url?: string;
};
export type Cert = {
  level: number;
  subject: Name;
  issuer: Name;
  key: { type: string; curve?: string; label: string; p256: boolean };
  signature: string;
  not_before: string;
  not_after: string;
};
export type Result = {
  host: string;
  checked_at: string;
  key_exchange: { group: string };
  issuer: Name;
  chain: Cert[];
  verdict: {
    certificate: Verdict;
    affected_levels: number[];
    // P-256 の鍵を使っているのが、証明書を出した認証局より上の認証局だけのときの名前
    affected_upper?: string;
    key_exchange: KxVerdict;
    chrome_date: string;
  };
};
export type Failure = { error: { code: string; message: string } };

// API を呼ぶところは src/api.ts にあります。見本のデータは持っていません。

const jaDate = (value: string) => {
  const [y, m, d] = value.split("-");
  return `${y}年${Number(m)}月${Number(d)}日`;
};
const displayName = (value: Name) => value.common_name || value.organization || value.text;
const issuerName = (value: Name) =>
  value.organization && value.common_name
    ? `${value.organization} の ${value.common_name}`
    : displayName(value);

const copy = {
  affected: {
    title: "証明書を替える必要があります",
    body: (key: string, date: string, upper?: string) =>
      `${upper ? `この証明書を出した認証局の鍵は ${key} ですが、その上にある認証局（${upper}）の鍵が P-256 です。` : `この証明書を出した認証局の鍵は ${key} です。`}Chrome は、P-256 の鍵を使う認証局を ${jaDate(date)}から信頼しない予定だと発表しています。証明書がいまのままなら、その日から Chrome でこのサイトを開くと警告画面が出ます。`,
  },
  not_affected: {
    title: "Chrome の発表には当たりません",
    body: (key: string, date: string) =>
      `この証明書を出した認証局の鍵は ${key} です。P-256 ではないので、${jaDate(date)}からの変更の対象ではありません。`,
  },
  unknown: {
    title: "認証局の鍵がわかりませんでした",
    body: () =>
      "サーバーが認証局の証明書を送ってきませんでした。認証局の鍵の種類は、この調べ方ではわかりません。",
  },
};

function Mark({ verdict }: { verdict: Verdict }) {
  return (
    <span className="mark" aria-hidden="true">
      {verdict === "affected" ? "!" : verdict === "not_affected" ? "✓" : "?"}
    </span>
  );
}

function Facts({ result }: { result: Result }) {
  const ca = result.chain.find((item) => item.level === 1);
  const leaf = result.chain.find((item) => item.level === 0);
  const caKey = ca?.key.label || "わかりませんでした";
  const v = result.verdict.certificate;
  const verdictText = copy[v];
  return (
    <section className="card facts-card" aria-labelledby="facts-title">
      <h2 id="facts-title">わかったこと</h2>
      <dl>
        <Fact label="調べたサイト" value={result.host} />
        <Fact
          label="証明書を出した認証局"
          value={issuerName(result.issuer)}
          sourceUrl={result.issuer.source_url}
        />
        <div className={`fact strong verdict-fact ${v}`}>
          <dt>その認証局の鍵</dt>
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
          label="サーバー証明書の鍵"
          value={leaf?.key.label || "わかりませんでした"}
          note={leaf ? `有効期限は ${jaDate(leaf.not_after)}まで` : undefined}
        />
        <Fact
          label="鍵交換"
          value={result.key_exchange.group}
          note={
            result.verdict.key_exchange === "post_quantum_hybrid"
              ? "耐量子暗号との組み合わせです"
              : result.verdict.key_exchange === "classical"
                ? "従来の方式だけです"
                : "わかりませんでした"
          }
        />
      </dl>
    </section>
  );
}

function Fact({
  label,
  value,
  note,
  strong,
  sourceUrl,
}: {
  label: string;
  value: string;
  note?: string;
  strong?: Verdict;
  sourceUrl?: string;
}) {
  return (
    <div className={`fact ${strong ? `strong ${strong}` : ""}`}>
      <dt>{label}</dt>
      <dd>
        <span className="mono value">{value}</span>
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

function Chain({ result }: { result: Result }) {
  return (
    <section className="card chain">
      <details>
        <summary>
          証明書チェーン
          <span className="chevron" aria-hidden="true" />
        </summary>
        <div className="certs">
          {result.chain.map((item) => {
            const marked = item.level > 0 && result.verdict.affected_levels.includes(item.level);
            return (
              <article className="certificate" key={item.level}>
                {marked && (
                  <p className="certificate-mark">
                    <span aria-hidden="true">!</span>P-256 の鍵を持つ認証局
                  </p>
                )}
                <dl>
                  <CertFact label="だれの証明書か" value={displayName(item.subject)} />
                  <CertFact label="だれが出したか" value={displayName(item.issuer)} />
                  <CertFact label="鍵の種類" value={item.key.label} />
                  <CertFact label="署名の方式" value={item.signature} />
                  <CertFact label="有効期限" value={`${item.not_before} — ${item.not_after}`} />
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
  const verdict = result.verdict.certificate;
  const questions =
    "P-256 でない認証局の証明書に、いつ切り替わるか\n切り替えのときに、こちらの作業は要るか\n認証局を自分で選ぶ設定はあるか";
  return (
    <div className="results">
      <Facts result={result} />
      {verdict === "affected" && (
        <section className="card next" aria-labelledby="next-title">
          <h2 id="next-title">次に確かめること</h2>
          <p>
            この証明書をだれが取っているかを確かめます。自分で取っているなら、発行先の認証局を自分で選べます。ホスティングや
            CDN が出しているなら、提供元に次の3つを聞きます。
          </p>
          <div className="questions">
            <ul>
              <li>P-256 でない認証局の証明書に、いつ切り替わるか</li>
              <li>切り替えのときに、こちらの作業は要るか</li>
              <li>認証局を自分で選ぶ設定はあるか</li>
            </ul>
            <button type="button" onClick={() => navigator.clipboard.writeText(questions)}>
              コピー
            </button>
          </div>
        </section>
      )}
      <Chain result={result} />
      <footer className="notes">
        <p>
          確かめた時刻：
          {new Intl.DateTimeFormat("ja-JP", {
            dateStyle: "long",
            timeStyle: "medium",
            timeZone: "Asia/Tokyo",
          }).format(new Date(result.checked_at))}
        </p>
        <p>
          見ているのは <code>openssl s_client -connect サイト:443 -servername サイト</code>{" "}
          で見られるものと同じです。サーバーが送ってきた証明書だけを見ていて、ブラウザが持っているルート認証局の証明書の鍵は見ていません。
        </p>
        <p>調べるのは接続の最初のやりとりだけで、ページの中身は取得しません。</p>
        {articleUrl && <a href={articleUrl}>解説の記事</a>}
      </footer>
    </div>
  );
}

export default function App() {
  const initial = new URLSearchParams(location.search).get("url") || "";
  const [url, setUrl] = useState(initial);
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<Result | null>(null);
  const [error, setError] = useState<Failure["error"] | null>(null);
  const started = useRef(false);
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
  useEffect(() => {
    if (initial && !started.current) {
      started.current = true;
      void check(initial, false);
    }
  }, []);
  const announcement = loading
    ? "調べています…"
    : result
      ? copy[result.verdict.certificate].title
      : error
        ? `調べられませんでした。${error.message}`
        : "";
  return (
    <main>
      <div className="shell">
        <div className="hero">
          <header className="intro">
            <h1>
              <span>サイトの証明書と鍵交換を</span>
              <strong>確かめる</strong>
            </h1>
            <p>
              URL を入れると、そのサイトの証明書を出した認証局の鍵の種類と、鍵交換の方式を調べます。
            </p>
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
                    調べています…
                  </>
                ) : (
                  "確かめる"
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
            <p>調べています…</p>
          </div>
        )}
        {!loading && error && (
          <section className="error" aria-labelledby="error-title">
            <span aria-hidden="true">i</span>
            <div>
              <h2 id="error-title">調べられませんでした</h2>
              <p>{error.message}</p>
            </div>
          </section>
        )}
        {!loading && result && <ResultView result={result} />}
      </div>
    </main>
  );
}
