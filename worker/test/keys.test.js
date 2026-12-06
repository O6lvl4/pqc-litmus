// node --test で動かす。外へはつながない。
import assert from "node:assert/strict";
import { test } from "node:test";
import { altSvcHasH3, checkKeys, describeKeys, jwksUriOf } from "../src/keys.js";

// 場所ごとの返事を用意しておく。用意していない場所は 404 で返す。
function fakeSite(pages, seen = []) {
  return async (url, init) => {
    seen.push({ url, redirect: init?.redirect });
    const page = pages[url];
    if (!page) return new Response("not found", { status: 404 });
    if (page instanceof Response) return page;
    return new Response(JSON.stringify(page), { status: 200 });
  };
}

const EC_KEY = { kty: "EC", crv: "P-256", alg: "ES256", use: "sig", kid: "a", x: "eA", y: "eQ" };
const RSA_KEY = { kty: "RSA", alg: "RS256", use: "sig", kid: "b", e: "AQAB", n: "A".repeat(342) };

test("鍵の一覧から種類だけを取り出す", () => {
  assert.deepEqual(describeKeys({ keys: [EC_KEY, RSA_KEY, { kty: "OKP", crv: "Ed25519" }, null, { kid: "x" }] }), [
    { kty: "EC", crv: "P-256", alg: "ES256", use: "sig", bits: 0, p256: true },
    { kty: "RSA", crv: "", alg: "RS256", use: "sig", bits: 2048, p256: false },
    { kty: "OKP", crv: "Ed25519", alg: "", use: "", bits: 0, p256: false },
  ]);
  assert.deepEqual(describeKeys({ keys: "ちがう形" }), []);
  assert.deepEqual(describeKeys(null), []);
  // 画面に出すので、長い文字列や記号の入った値は落とす。
  assert.equal(describeKeys({ keys: [{ kty: "EC", crv: "<script>" }] })[0].crv, "");
});

test("鍵の一覧の場所は、https の公開されている名前だけを使う", () => {
  assert.equal(jwksUriOf({ jwks_uri: "https://keys.example.com/certs#x" }), "https://keys.example.com/certs");
  for (const bad of [
    "http://keys.example.com/certs",
    "https://192.0.2.1/certs",
    "https://keys.example.com:8443/certs",
    "https://user:pass@keys.example.com/certs",
    "https://localhost/certs",
    "certs",
  ]) {
    assert.equal(jwksUriOf({ jwks_uri: bad }), "", bad);
  }
  assert.equal(jwksUriOf({}), "");
  assert.equal(jwksUriOf(null), "");
});

test("Alt-Svc ヘッダーから HTTP/3 の案内を読む", () => {
  assert.equal(altSvcHasH3(['h3=":443"; ma=86400']), true);
  assert.equal(altSvcHasH3(['h2=":443"; ma=60, h3-29=":443"']), true);
  assert.equal(altSvcHasH3(['h2=":443"']), false);
  assert.equal(altSvcHasH3([null, undefined]), null);
});

test("設定に書いてある場所から鍵の一覧を読む", async () => {
  const seen = [];
  const result = await checkKeys(
    "login.example.com",
    fakeSite(
      {
        "https://login.example.com/.well-known/openid-configuration": new Response(
          JSON.stringify({ jwks_uri: "https://keys.example.com/certs" }),
          { status: 200, headers: { "alt-svc": 'h3=":443"; ma=86400' } },
        ),
        "https://keys.example.com/certs": { keys: [EC_KEY, RSA_KEY] },
      },
      seen,
    ),
  );
  assert.equal(result.found, true);
  assert.equal(result.source, "https://keys.example.com/certs");
  assert.deepEqual(result.keys.map((k) => k.p256), [true, false]);
  assert.equal(result.alt_svc_h3, true);
  // 別の場所へ飛ばす返事には、ついていかない。
  assert.ok(seen.every((call) => call.redirect === "manual"));
  assert.deepEqual(seen.map((call) => call.url).sort(), [
    "https://keys.example.com/certs",
    "https://login.example.com/.well-known/jwks.json",
    "https://login.example.com/.well-known/openid-configuration",
  ]);
});

test("決まった場所に置いてある鍵の一覧を読む", async () => {
  const result = await checkKeys(
    "api.example.com",
    fakeSite({ "https://api.example.com/.well-known/jwks.json": { keys: [RSA_KEY] } }),
  );
  assert.equal(result.found, true);
  assert.equal(result.source, "https://api.example.com/.well-known/jwks.json");
  assert.equal(result.alt_svc_h3, null);
});

test("鍵を公開していないサイト", async () => {
  const result = await checkKeys(
    "www.example.com",
    fakeSite({
      // 別の場所へ飛ばす返事と、JSON でない返事は、見つからなかったものとして扱う。
      "https://www.example.com/.well-known/openid-configuration": new Response(null, {
        status: 302,
        headers: { location: "https://elsewhere.example.net/" },
      }),
      "https://www.example.com/.well-known/jwks.json": new Response("<html>", { status: 200 }),
    }),
  );
  assert.deepEqual(result, { found: false, source: "", keys: [], alt_svc_h3: null });
});

test("大きすぎる返事は読まない", async () => {
  const result = await checkKeys(
    "big.example.com",
    fakeSite({
      "https://big.example.com/.well-known/jwks.json": new Response(
        JSON.stringify({ keys: [EC_KEY], pad: "x".repeat(300 * 1024) }),
        { status: 200 },
      ),
    }),
  );
  assert.equal(result.found, false);
});

test("サイトにつなげなかったときは、見つからなかったことにしない", async () => {
  await assert.rejects(
    checkKeys("down.example.com", async () => {
      throw new Error("network");
    }),
  );
});
