// Run with `node --test`.
import assert from "node:assert/strict";
import { test } from "node:test";
import { isIpAddress, normalizeHost, poolIndex } from "../src/host.js";

test("the host name is taken out of an address", () => {
  assert.equal(normalizeHost("example.com"), "example.com");
  assert.equal(normalizeHost("  https://Example.com/path?q=1 "), "example.com");
  assert.equal(normalizeHost("www.example.co.jp:443"), "www.example.co.jp");
  assert.match(normalizeHost("日本語.jp"), /^xn--/);
});

test("input that must not become a command's argument is not taken", () => {
  for (const bad of [
    "", "localhost", "127.0.0.1", "10.0.0.1", "example.com:22", "http://example.com",
    "ftp://example.com", "user:pass@example.com", "example.com; rm -rf /", "$(id).example.com",
    "--allow-net=*", "-example.com", "exa mple.com", "a".repeat(301),
  ]) {
    assert.equal(normalizeHost(bad), "", JSON.stringify(bad));
  }
});

test("an IP address is told apart from other input", () => {
  for (const ip of ["127.0.0.1", "https://192.0.2.1/path", "10.0.0.1:443", "[::1]", "https://[2001:db8::1]/"]) {
    assert.equal(isIpAddress(ip), true, ip);
  }
  for (const other of ["example.com", "www.example.co.jp:443", "not a host", "", "a".repeat(301)]) {
    assert.equal(isIpAddress(other), false, JSON.stringify(other));
  }
});

test("the same site gets the same number", () => {
  assert.equal(poolIndex("example.com", 2), poolIndex("example.com", 2));
  for (const host of ["example.com", "zenn.dev", "github.com"]) {
    const n = poolIndex(host, 2);
    assert.ok(n === 0 || n === 1);
  }
});
