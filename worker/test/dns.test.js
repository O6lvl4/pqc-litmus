// Run with `node --test`. Nothing connects anywhere.
import assert from "node:assert/strict";
import { test } from "node:test";
import {
  algorithmLabel,
  checkDns,
  parents,
  parseCaa,
  parseDnskey,
  parseHttpsAlpn,
  parseMx,
  parseRrsig,
  signerOf,
} from "../src/dns.js";

// DoH answers prepared by name and type. A question with none prepared gets an empty answer.
function fakeDoh(table) {
  return async (url) => {
    const u = new URL(url);
    const key = `${u.searchParams.get("name")} ${u.searchParams.get("type")}`;
    return new Response(JSON.stringify({ Status: 0, ...(table[key] || {}) }));
  };
}
const rr = (name, type, data) => ({ name, type, TTL: 300, data });
const SIG = "c2lnbmF0dXJl";

test("a name and the names above it", () => {
  assert.deepEqual(parents("www.example.co.jp."), ["www.example.co.jp", "example.co.jp", "co.jp", "jp"]);
  assert.deepEqual(parents("com"), ["com"]);
});

test("what each record holds is read", () => {
  assert.deepEqual(parseRrsig(`A 13 2 300 1796621515 1796441515 34505 example.com. ${SIG}`), {
    covered: "A",
    algorithm: 13,
    signer: "example.com",
  });
  // Another resolver writes the type in lower case.
  assert.equal(parseRrsig(`a 8 4 3600 1811124728 1795572728 7338 nic.ad.jp. ${SIG}`).algorithm, 8);
  assert.equal(parseRrsig("a broken answer"), null);

  assert.equal(parseDnskey("257 3 13 a2V5"), 13);
  assert.equal(parseDnskey("257 3"), null);

  assert.deepEqual(parseCaa('0 issue "pki.goog"'), { tag: "issue", value: "pki.goog" });
  assert.deepEqual(parseCaa('0 issue "letsencrypt.org; validationmethods=dns-01"'), {
    tag: "issue",
    value: "letsencrypt.org",
  });
  assert.deepEqual(parseCaa('0 issuewild ";"'), { tag: "issuewild", value: "" });
  assert.equal(parseCaa("\\# 19 00 05 69 73 73 75 65"), null);

  assert.deepEqual(parseMx("10 mx1.example.com."), { preference: 10, host: "mx1.example.com" });
  assert.deepEqual(parseMx("0 ."), { preference: 0, host: "" });

  assert.deepEqual(parseHttpsAlpn("1 . alpn=h3,h2 ipv4hint=192.0.2.1"), ["h3", "h2"]);
  assert.deepEqual(parseHttpsAlpn('1 . alpn="h2,h3"'), ["h2", "h3"]);
  assert.deepEqual(parseHttpsAlpn("1 . ipv4hint=192.0.2.1"), []);

  assert.equal(algorithmLabel(13), "P-256");
  assert.equal(algorithmLabel(8), "RSA");
  assert.equal(algorithmLabel(99), "algorithm 99");
});

test("a signature from the zone an alias points into is not the site's own", () => {
  const response = {
    answer: [
      { name: "www.example.jp", type: 5, data: "edge.cdn.example.net." },
      { name: "edge.cdn.example.net", type: 1, data: "192.0.2.1" },
      { name: "edge.cdn.example.net", type: 46, data: `A 13 4 300 1 1 1 cdn.example.net. ${SIG}` },
    ],
    authority: [],
  };
  assert.equal(signerOf("www.example.jp", response), null);
});

test("for a name with no answer, the signature on the denial is read", () => {
  const response = {
    answer: [],
    authority: [
      { name: "example.com", type: 6, data: "ns. admin. 1 1 1 1 1" },
      { name: "example.com", type: 46, data: `SOA 13 2 300 1 1 1 example.com. ${SIG}` },
    ],
  };
  assert.deepEqual(signerOf("mail.example.com", response), { zone: "example.com", algorithm: 13 });
});

test("a site that uses DNSSEC", async () => {
  const result = await checkDns(
    "www.example.com",
    fakeDoh({
      "www.example.com A": {
        Answer: [
          rr("www.example.com", 1, "192.0.2.1"),
          rr("www.example.com", 46, `A 13 3 300 1796621515 1796441515 34505 example.com. ${SIG}`),
        ],
      },
      "example.com DNSKEY": {
        Answer: [rr("example.com", 48, "256 3 13 a2V5"), rr("example.com", 48, "257 3 13 a2V5")],
      },
      // www.example.com is not the top of a zone, so it has no DNSKEY.
      "com DNSKEY": { Answer: [rr("com", 48, "257 3 13 a2V5")] },
      "www.example.com SOA": { Authority: [rr("example.com", 6, "ns. admin. 1 1 1 1 1")] },
      "example.com SOA": { Answer: [rr("example.com", 6, "ns. admin. 1 1 1 1 1")] },
      "example.com CAA": {
        Answer: [rr("example.com", 257, '0 issue "letsencrypt.org"'), rr("example.com", 257, '0 issue "pki.goog"')],
      },
      "example.com MX": {
        Answer: [rr("example.com", 15, "20 mx2.example.com."), rr("example.com", 15, "10 mx1.example.com.")],
      },
      "www.example.com HTTPS": { Answer: [rr("www.example.com", 65, "1 . alpn=h3,h2")] },
    }),
  );
  assert.equal(result.zone, "example.com");
  assert.deepEqual(result.dnssec, {
    signed: true,
    zones: [
      { zone: "example.com", algorithms: [13], keys: ["P-256"] },
      { zone: "com", algorithms: [13], keys: ["P-256"] },
    ],
  });
  assert.deepEqual(result.caa, {
    at: "example.com",
    issue: ["letsencrypt.org", "pki.goog"],
    issuewild: [],
    issue_none: false,
  });
  assert.deepEqual(result.mail, {
    domain: "example.com",
    hosts: ["mx1.example.com", "mx2.example.com"],
    accepts_mail: true,
  });
  assert.deepEqual(result.http3, { advertised: true });
});

test("a site that does not use DNSSEC", async () => {
  const result = await checkDns(
    "www.shop.example.jp",
    fakeDoh({
      "www.shop.example.jp A": {
        Answer: [rr("www.shop.example.jp", 5, "edge.cdn.example.net."), rr("edge.cdn.example.net", 1, "192.0.2.1")],
      },
      // For an alias, the SOA of the zone it points into comes back. That is not the site's zone.
      "www.shop.example.jp SOA": {
        Answer: [rr("www.shop.example.jp", 5, "edge.cdn.example.net."), rr("cdn.example.net", 6, "ns. admin. 1 1 1 1 1")],
      },
      "shop.example.jp SOA": { Authority: [rr("example.jp", 6, "ns. admin. 1 1 1 1 1")] },
      "example.jp SOA": { Answer: [rr("example.jp", 6, "ns. admin. 1 1 1 1 1")] },
      "example.jp MX": { Answer: [rr("example.jp", 15, "0 .")] },
    }),
  );
  assert.equal(result.zone, "example.jp");
  assert.deepEqual(result.dnssec, { signed: false, zones: [] });
  assert.deepEqual(result.caa, { at: "", issue: [], issuewild: [], issue_none: false });
  assert.deepEqual(result.mail, { domain: "example.jp", hosts: [], accepts_mail: false });
  assert.deepEqual(result.http3, { advertised: false });
});

test("a CAA that lets no authority issue", async () => {
  const result = await checkDns(
    "example.com",
    fakeDoh({ "example.com CAA": { Answer: [rr("example.com", 257, '0 issue ";"')] } }),
  );
  assert.deepEqual(result.caa, { at: "example.com", issue: [], issuewild: [], issue_none: true });
});

test("what could not be looked up is null", async () => {
  const result = await checkDns("www.example.com", async () => {
    throw new Error("network");
  });
  assert.deepEqual(result, { zone: "", dnssec: null, caa: null, mail: null, http3: null });
});
