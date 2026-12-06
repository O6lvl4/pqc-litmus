// What DNS shows about a site.
// Only the JSON of DoH (DNS over HTTPS) is read, so no container is used and nothing
// connects to the site itself.
//
// What is looked at:
//   - how DNSSEC signs: the site's zone and the zones above it
//   - which certificate authorities may issue for it (CAA)
//   - the names of the servers that take its mail (MX)
//   - whether DNS advertises HTTP/3 (the HTTPS record)

const DOH = "https://cloudflare-dns.com/dns-query";
const QUERY_TIMEOUT_MS = 4000;
const T = { CNAME: 5, SOA: 6, MX: 15, RRSIG: 46, DNSKEY: 48, HTTPS: 65, CAA: 257 };

// DNSSEC algorithm numbers and the kind of key each one is.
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

export const algorithmLabel = (n) => ALGORITHMS[n] || `algorithm ${n}`;

const clean = (name) => String(name || "").toLowerCase().replace(/\.$/, "");

// A name and the names above it, from the bottom up: www.example.com → [www.example.com, example.com, com]
export function parents(name) {
  const labels = clean(name).split(".").filter(Boolean);
  return labels.map((_, i) => labels.slice(i).join("."));
}

// What an RRSIG holds: "A 13 2 300 <expires> <signed> <key tag> example.com. <signature>"
export function parseRrsig(data) {
  const f = String(data || "").trim().split(/\s+/);
  if (f.length < 8) return null;
  const algorithm = Number(f[1]);
  if (!Number.isInteger(algorithm)) return null;
  return { covered: f[0].toUpperCase(), algorithm, signer: clean(f[7]) };
}

// What a DNSKEY holds: "257 3 13 <key>"
export function parseDnskey(data) {
  const f = String(data || "").trim().split(/\s+/);
  const algorithm = Number(f[2]);
  return f.length >= 4 && Number.isInteger(algorithm) ? algorithm : null;
}

// What a CAA holds: '0 issue "letsencrypt.org; validationmethods=dns-01"'
export function parseCaa(data) {
  const m = /^\s*(\d+)\s+([a-z0-9]+)\s+"?([^"]*)"?\s*$/i.exec(String(data || ""));
  if (!m) return null;
  // The "; conditions" after the authority's name are dropped. An empty value means that no
  // authority may issue.
  const value = m[3].split(";")[0].trim().toLowerCase();
  return { tag: m[2].toLowerCase(), value: /^[a-z0-9.-]*$/.test(value) ? value : "" };
}

// What an MX holds: "10 mx.example.com."
export function parseMx(data) {
  const m = /^\s*(\d+)\s+(\S+)\s*$/.exec(String(data || ""));
  return m ? { preference: Number(m[1]), host: clean(m[2]) } : null;
}

// What an HTTPS record holds: "1 . alpn=h3,h2 ipv4hint=…"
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

// Resolves to null on failure: one lookup that fails should not take the others with it.
const soft = (promise) => promise.catch(() => null);

// From the signature on the site's own name: whether DNSSEC is used, and which zone signs.
// A signature from the zone an alias (CNAME) points into does not count.
export function signerOf(host, response) {
  const own = response.answer
    .filter((r) => r.type === T.RRSIG && r.name === host)
    .map((r) => parseRrsig(r.data))
    .filter(Boolean);
  // When the name has no answer, the signature on the "no such record" reply is read instead.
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
  // From the signing zone upwards, each zone's algorithms. A name that is not the top of a
  // zone has no DNSKEY.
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

// The top of the zone the site's name is in (www.example.co.jp → example.co.jp).
async function zoneOf(fetcher, host) {
  const names = parents(host);
  const replies = await Promise.all(names.map((name) => soft(query(fetcher, name, "SOA", false))));
  for (let i = 0; i < names.length; i++) {
    const name = names[i];
    const r = replies[i];
    if (!r) continue;
    if (r.answer.some((x) => x.type === T.SOA && x.name === name)) return name;
    // For an alias (CNAME) the SOA that comes back belongs to the zone it points into.
    if (r.answer.some((x) => x.type === T.CNAME)) continue;
    const soa = r.authority.find(
      (x) => x.type === T.SOA && x.name && (x.name === name || name.endsWith(`.${x.name}`)),
    );
    if (soa) return soa.name;
  }
  return "";
}

// CAA is looked for from the site's name upwards, and the first one found is the one that applies.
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
      // Only 'issue ";"' written: no authority may issue.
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
  // "0 ." says the domain takes no mail.
  const hosts = [...new Set(rows.map((x) => x.host).filter(Boolean))];
  return { domain: zone, hosts: hosts.slice(0, 5), accepts_mail: hosts.length > 0 };
}

async function http3Of(fetcher, host) {
  const r = await query(fetcher, host, "HTTPS", false);
  const alpn = r.answer.filter((x) => x.type === T.HTTPS).flatMap((x) => parseHttpsAlpn(x.data));
  return { advertised: alpn.includes("h3") };
}

// What could not be looked up is returned as null.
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
