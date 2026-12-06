// Run with `node --test`. Nothing connects anywhere.
import assert from "node:assert/strict";
import { test } from "node:test";
import { altSvcHasH3, checkKeys, describeKeys, jwksUriOf } from "../src/keys.js";

// Replies prepared by address. An address with none prepared answers 404.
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

test("only the kind of each key is taken from a list of keys", () => {
  assert.deepEqual(describeKeys({ keys: [EC_KEY, RSA_KEY, { kty: "OKP", crv: "Ed25519" }, null, { kid: "x" }] }), [
    { kty: "EC", crv: "P-256", alg: "ES256", use: "sig", bits: 0, p256: true },
    { kty: "RSA", crv: "", alg: "RS256", use: "sig", bits: 2048, p256: false },
    { kty: "OKP", crv: "Ed25519", alg: "", use: "", bits: 0, p256: false },
  ]);
  assert.deepEqual(describeKeys({ keys: "not that shape" }), []);
  assert.deepEqual(describeKeys(null), []);
  // These values are shown on a page, so a long string or one with symbols is dropped.
  assert.equal(describeKeys({ keys: [{ kty: "EC", crv: "<script>" }] })[0].crv, "");
});

test("the keys are read only from an https address with a public name", () => {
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

test("an Alt-Svc header says whether HTTP/3 is advertised", () => {
  assert.equal(altSvcHasH3(['h3=":443"; ma=86400']), true);
  assert.equal(altSvcHasH3(['h2=":443"; ma=60, h3-29=":443"']), true);
  assert.equal(altSvcHasH3(['h2=":443"']), false);
  assert.equal(altSvcHasH3([null, undefined]), null);
});

test("the keys are read from where the configuration says they are", async () => {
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
  // A reply that points somewhere else is not followed.
  assert.ok(seen.every((call) => call.redirect === "manual"));
  assert.deepEqual(seen.map((call) => call.url).sort(), [
    "https://keys.example.com/certs",
    "https://login.example.com/.well-known/jwks.json",
    "https://login.example.com/.well-known/openid-configuration",
  ]);
});

test("the keys are read from the usual place for them", async () => {
  const result = await checkKeys(
    "api.example.com",
    fakeSite({ "https://api.example.com/.well-known/jwks.json": { keys: [RSA_KEY] } }),
  );
  assert.equal(result.found, true);
  assert.equal(result.source, "https://api.example.com/.well-known/jwks.json");
  assert.equal(result.alt_svc_h3, null);
});

test("a site that publishes no keys", async () => {
  const result = await checkKeys(
    "www.example.com",
    fakeSite({
      // A reply that points somewhere else, and one that is not JSON, both count as none found.
      "https://www.example.com/.well-known/openid-configuration": new Response(null, {
        status: 302,
        headers: { location: "https://elsewhere.example.net/" },
      }),
      "https://www.example.com/.well-known/jwks.json": new Response("<html>", { status: 200 }),
    }),
  );
  assert.deepEqual(result, { found: false, source: "", keys: [], alt_svc_h3: null });
});

test("a reply that is too large is not read", async () => {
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

test("a site that could not be reached is not reported as having none", async () => {
  await assert.rejects(
    checkKeys("down.example.com", async () => {
      throw new Error("network");
    }),
  );
});
