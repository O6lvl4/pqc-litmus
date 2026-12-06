// DNS で見えるものを調べる。
// DoH（DNS over HTTPS）の JSON を読むだけなので、コンテナは使わない。相手のサイトにはつながない。
//
// 見るもの:
//   - DNSSEC の署名の方式（そのサイトのゾーンと、上位のゾーン）
//   - 証明書を出してよい認証局の指定（CAA）
//   - メールを受けるサーバーの名前（MX）
//   - HTTP/3 を DNS で案内しているか（HTTPS レコード）

const DOH = "https://cloudflare-dns.com/dns-query";
const QUERY_TIMEOUT_MS = 4000;
const T = { CNAME: 5, SOA: 6, MX: 15, RRSIG: 46, DNSKEY: 48, HTTPS: 65, CAA: 257 };

// DNSSEC の方式の番号と、鍵の種類。
const ALGORITHMS = {
  5: "RSA",
  7: "RSA",
  8: "RSA",
  10: "RSA",
  13: "P-256",
  14: "P-384",
  15: "Ed25519",
  16: "Ed448",
};

export const algorithmLabel = (n) => ALGORITHMS[n] || `方式 ${n}`;

const clean = (name) => String(name || "").toLowerCase().replace(/\.$/, "");

// 名前と、その上位の名前を、下から順に並べる。www.example.com → [www.example.com, example.com, com]
export function parents(name) {
  const labels = clean(name).split(".").filter(Boolean);
  return labels.map((_, i) => labels.slice(i).join("."));
}

// RRSIG の中身: 「A 13 2 300 <期限> <開始> <鍵の番号> example.com. <署名>」
export function parseRrsig(data) {
  const f = String(data || "").trim().split(/\s+/);
  if (f.length < 8) return null;
  const algorithm = Number(f[1]);
  if (!Number.isInteger(algorithm)) return null;
  return { covered: f[0].toUpperCase(), algorithm, signer: clean(f[7]) };
}

// DNSKEY の中身: 「257 3 13 <鍵>」
export function parseDnskey(data) {
  const f = String(data || "").trim().split(/\s+/);
  const algorithm = Number(f[2]);
  return f.length >= 4 && Number.isInteger(algorithm) ? algorithm : null;
}

// CAA の中身: 「0 issue "letsencrypt.org; validationmethods=dns-01"」
export function parseCaa(data) {
  const m = /^\s*(\d+)\s+([a-z0-9]+)\s+"?([^"]*)"?\s*$/i.exec(String(data || ""));
  if (!m) return null;
  // 認証局の名前のあとの「; 条件」は落とす。値が空なら「どの認証局にも許さない」という意味になる。
  const value = m[3].split(";")[0].trim().toLowerCase();
  return { tag: m[2].toLowerCase(), value: /^[a-z0-9.-]*$/.test(value) ? value : "" };
}

// MX の中身: 「10 mx.example.com.」
export function parseMx(data) {
  const m = /^\s*(\d+)\s+(\S+)\s*$/.exec(String(data || ""));
  return m ? { preference: Number(m[1]), host: clean(m[2]) } : null;
}

// HTTPS レコードの中身: 「1 . alpn=h3,h2 ipv4hint=…」
export function parseHttpsAlpn(data) {
  const m = /(?:^|\s)alpn="?([^"\s]+)"?/.exec(String(data || ""));
  return m ? m[1].split(",").map((s) => s.trim().toLowerCase()).filter(Boolean) : [];
}

async function query(fetcher, name, type, dnssec) {
  const url = `${DOH}?name=${encodeURIComponent(name)}&type=${type}${dnssec ? "&do=1" : ""}`;
  const res = await fetcher(url, {
    headers: { accept: "application/dns-json" },
    signal: AbortSignal.timeout(QUERY_TIMEOUT_MS),
  });
  if (!res.ok) throw new Error(`DoH ${res.status}`);
  const body = await res.json();
  const rows = (list) =>
    (Array.isArray(list) ? list : []).map((r) => ({
      name: clean(r.name),
      type: Number(r.type),
      data: String(r.data ?? ""),
    }));
  return { answer: rows(body.Answer), authority: rows(body.Authority) };
}

// 失敗したら null を返す。DNS のどれか 1 つが引けなくても、ほかの結果は返したい。
const soft = (promise) => promise.catch(() => null);

// そのサイトの名前に付いた署名から、DNSSEC を使っているかと、署名しているゾーンを読む。
// 別名（CNAME）の先のゾーンの署名は数えない。
export function signerOf(host, response) {
  const own = response.answer
    .filter((r) => r.type === T.RRSIG && r.name === host)
    .map((r) => parseRrsig(r.data))
    .filter(Boolean);
  // そのサイトの名前に答えがないときは、「ない」という返事に付いた署名を見る。
  const denial = response.answer.length
    ? []
    : response.authority
        .filter((r) => r.type === T.RRSIG)
        .map((r) => parseRrsig(r.data))
        .filter((s) => s && (s.signer === host || host.endsWith(`.${s.signer}`)));
  const found = own[0] || denial[0];
  return found ? { zone: found.signer, algorithm: found.algorithm } : null;
}

async function dnssecOf(fetcher, host, response) {
  const signer = signerOf(host, response);
  if (!signer) return { signed: false, zones: [] };
  // 署名しているゾーンから上へ、ゾーンごとの方式を集める。ゾーンの切れ目でない名前には DNSKEY がない。
  const names = parents(signer.zone);
  const keys = await Promise.all(names.map((name) => soft(query(fetcher, name, "DNSKEY", false))));
  const zones = [];
  names.forEach((name, i) => {
    const algorithms = [
      ...new Set(
        (keys[i]?.answer || [])
          .filter((r) => r.type === T.DNSKEY && r.name === name)
          .map((r) => parseDnskey(r.data))
          .filter((n) => n !== null),
      ),
    ].sort((a, b) => a - b);
    if (algorithms.length) zones.push({ zone: name, algorithms });
  });
  if (!zones.some((z) => z.zone === signer.zone)) {
    zones.unshift({ zone: signer.zone, algorithms: [signer.algorithm] });
  }
  return {
    signed: true,
    zones: zones.map((z) => ({ ...z, keys: z.algorithms.map(algorithmLabel) })),
  };
}

// そのサイトの名前が入っているゾーンの、いちばん上の名前を探す（www.example.co.jp → example.co.jp）。
async function zoneOf(fetcher, host) {
  const names = parents(host);
  const replies = await Promise.all(names.map((name) => soft(query(fetcher, name, "SOA", false))));
  for (let i = 0; i < names.length; i++) {
    const name = names[i];
    const r = replies[i];
    if (!r) continue;
    if (r.answer.some((x) => x.type === T.SOA && x.name === name)) return name;
    // 別名（CNAME）のときは、付いてくる SOA が別名の先のゾーンのものなので使わない。
    if (r.answer.some((x) => x.type === T.CNAME)) continue;
    const soa = r.authority.find(
      (x) => x.type === T.SOA && x.name && (x.name === name || name.endsWith(`.${x.name}`)),
    );
    if (soa) return soa.name;
  }
  return "";
}

// CAA は、サイトの名前から上へ順にたどって、最初に見つかったものを使う決まりになっている。
async function caaOf(fetcher, host) {
  const names = parents(host).filter((name) => name.includes("."));
  const replies = await Promise.all(names.map((name) => soft(query(fetcher, name, "CAA", false))));
  if (replies.every((r) => r === null)) throw new Error("CAA lookup failed");
  for (let i = 0; i < names.length; i++) {
    const rows = (replies[i]?.answer || [])
      .filter((r) => r.type === T.CAA)
      .map((r) => parseCaa(r.data))
      .filter(Boolean);
    if (!rows.length) continue;
    const pick = (tag) => [...new Set(rows.filter((r) => r.tag === tag && r.value).map((r) => r.value))];
    const issue = pick("issue");
    return {
      at: names[i],
      issue,
      issuewild: pick("issuewild"),
      // 「issue ";"」だけが書いてあるときは、どの認証局にも許していない。
      issue_none: !issue.length && rows.some((r) => r.tag === "issue"),
    };
  }
  return { at: "", issue: [], issuewild: [], issue_none: false };
}

async function mailOf(fetcher, zone) {
  if (!zone || !zone.includes(".")) return null;
  const r = await query(fetcher, zone, "MX", false);
  const rows = r.answer
    .filter((x) => x.type === T.MX)
    .map((x) => parseMx(x.data))
    .filter(Boolean)
    .sort((a, b) => a.preference - b.preference);
  // 「0 .」は、メールを受けないという設定。
  const hosts = [...new Set(rows.map((x) => x.host).filter(Boolean))];
  return { domain: zone, hosts: hosts.slice(0, 5), accepts_mail: hosts.length > 0 };
}

async function http3Of(fetcher, host) {
  const r = await query(fetcher, host, "HTTPS", false);
  const alpn = r.answer.filter((x) => x.type === T.HTTPS).flatMap((x) => parseHttpsAlpn(x.data));
  return { advertised: alpn.includes("h3") };
}

// 引けなかった項目は null にして返す。
export async function checkDns(host, fetcher = fetch) {
  const zone = soft(zoneOf(fetcher, host));
  const [dnssec, caa, mail, http3, zoneName] = await Promise.all([
    soft(query(fetcher, host, "A", true).then((response) => dnssecOf(fetcher, host, response))),
    soft(caaOf(fetcher, host)),
    soft(zone.then((name) => mailOf(fetcher, name))),
    soft(http3Of(fetcher, host)),
    zone,
  ]);
  return { zone: zoneName || "", dnssec, caa, mail, http3 };
}
