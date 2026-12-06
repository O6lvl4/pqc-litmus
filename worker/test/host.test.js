// node --test で動かす。
import assert from "node:assert/strict";
import { test } from "node:test";
import { normalizeHost, poolIndex } from "../src/host.js";

test("アドレスからホスト名だけを取り出す", () => {
  assert.equal(normalizeHost("example.com"), "example.com");
  assert.equal(normalizeHost("  https://Example.com/path?q=1 "), "example.com");
  assert.equal(normalizeHost("www.example.co.jp:443"), "www.example.co.jp");
  assert.match(normalizeHost("日本語.jp"), /^xn--/);
});

test("コマンドの引数にしてはいけない入力は受けない", () => {
  for (const bad of [
    "", "localhost", "127.0.0.1", "10.0.0.1", "example.com:22", "http://example.com",
    "ftp://example.com", "user:pass@example.com", "example.com; rm -rf /", "$(id).example.com",
    "--allow-net=*", "-example.com", "exa mple.com", "a".repeat(301),
  ]) {
    assert.equal(normalizeHost(bad), "", JSON.stringify(bad));
  }
});

test("同じサイトは同じ番号になる", () => {
  assert.equal(poolIndex("example.com", 2), poolIndex("example.com", 2));
  for (const host of ["example.com", "zenn.dev", "github.com"]) {
    const n = poolIndex(host, 2);
    assert.ok(n === 0 || n === 1);
  }
});
