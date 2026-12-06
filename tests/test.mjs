// Run with node tests/test.mjs. It makes no outside connections.
import assert from 'node:assert';
import fs from 'node:fs';
import * as PQC from '../web/src/lib/pqc.js';

const read = (name) => fs.readFileSync(new URL('./samples/' + name, import.meta.url), 'utf8');
let passed = 0;
function test(name, fn) {
  fn();
  passed++;
  console.log('ok  ' + name);
}

test('OpenSSL 3.5 output: affected when the CA key is P-256', () => {
  const r = PQC.analyze(read('ossl35-example.com.txt'));
  assert.strictEqual(r.chain.length, 4);
  assert.strictEqual(r.leaf.subject.cn, 'example.com');
  assert.strictEqual(PQC.keyLabel(r.leaf.key), 'P-256');
  assert.strictEqual(r.issuingCa.name, 'Cloudflare TLS Issuing ECC CA 3');
  assert.strictEqual(PQC.keyLabel(r.issuingCa.key), 'P-256');
  assert.strictEqual(r.caVerdict, 'hit');
  assert.strictEqual(r.leafVerdict, 'advise');
  assert.strictEqual(r.kex.name, 'X25519MLKEM768');
  assert.strictEqual(r.kexVerdict, 'ok');
  assert.strictEqual(r.tls, 'TLSv1.3');
  assert.strictEqual(r.tool.canPq, true);
  // the topmost certificate is signed by an RSA CA (inferred from the signature)
  const last = r.cas[r.cas.length - 1];
  assert.strictEqual(last.inferred, true);
  assert.strictEqual(last.key.type, 'RSA');
});

test('output of the openssl that ships with macOS (LibreSSL) can be read too', () => {
  const r = PQC.analyze(read('libre-example.com.txt'));
  assert.strictEqual(r.caVerdict, 'hit');
  assert.strictEqual(PQC.keyLabel(r.issuingCa.key), 'P-256');
  assert.strictEqual(r.kex.name, 'X25519');
  assert.strictEqual(r.kexVerdict, 'advise');
  assert.strictEqual(r.kexCaveat, true); // LibreSSL does not offer the new key exchange
  assert.strictEqual(r.tool.name, 'LibreSSL');
});

test('curl -sv lines alone can be read too', () => {
  const r = PQC.analyze(read('curl-example.com.txt'));
  assert.strictEqual(r.chain.length, 4);
  assert.strictEqual(r.caVerdict, 'hit');
  assert.strictEqual(r.issuingCa.name, 'Cloudflare TLS Issuing ECC CA 3');
  assert.strictEqual(r.kex.name, 'X25519MLKEM768');
  assert.strictEqual(r.kexVerdict, 'ok');
});

test('with only the server certificate, the signature length still shows the CA key', () => {
  const text = read('ossl35-example.com.txt');
  const first = /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/.exec(text)[0];
  const r = PQC.analyze(first);
  assert.strictEqual(r.chain.length, 1);
  assert.strictEqual(r.issuingCa.inferred, true);
  assert.strictEqual(PQC.keyLabel(r.issuingCa.key), 'P-256');
  assert.strictEqual(r.caVerdict, 'hit');
  assert.strictEqual(r.kexVerdict, 'unknown');
  // the same when passed as binary (DER)
  const der = PQC.pemBlocks(first)[0];
  assert.strictEqual(PQC.analyze(der).caVerdict, 'hit');
});

test('openssl a:PKEY lines alone can be read too (a P-384 CA is not affected)', () => {
  const text = [
    'Certificate chain',
    ' 0 s:CN=site.example',
    '   i:C=US, O=Example Trust, CN=E9',
    '   a:PKEY: EC, (prime256v1); sigalg: ecdsa-with-SHA384',
    ' 1 s:C=US, O=Example Trust, CN=E9',
    '   i:C=US, O=Example Trust, CN=Example Root X2',
    '   a:PKEY: EC, (secp384r1); sigalg: ecdsa-with-SHA384',
    'Peer Temp Key: X25519, 253 bits',
    'OpenSSL 3.5.9 29 Sep 2026'
  ].join('\n');
  const r = PQC.analyze(text);
  assert.strictEqual(r.caVerdict, 'clear');
  assert.strictEqual(r.leafVerdict, 'advise');
  assert.strictEqual(r.kexVerdict, 'advise');
  assert.strictEqual(r.kexCaveat, false); // classical with 3.5 means the server side does not support it
});

test('an RSA chain is not affected', () => {
  const text = [
    '* SSL connection using TLSv1.3 / TLS_AES_128_GCM_SHA256 / X25519MLKEM768 / RSASSA-PSS',
    '*   issuer: C=US; O=Example; CN=Example RSA 2048 M04',
    '*   Certificate level 0: Public key type RSA (2048/112 Bits/secBits), signed using sha256WithRSAEncryption',
    '*   Certificate level 1: Public key type RSA (2048/112 Bits/secBits), signed using sha256WithRSAEncryption'
  ].join('\n');
  const r = PQC.analyze(text);
  assert.strictEqual(r.caVerdict, 'clear');
  assert.strictEqual(r.leafVerdict, 'clear');
  assert.strictEqual(PQC.keyLabel(r.issuingCa.key), 'RSA 2048-bit');
});

test('unreadable input is not judged', () => {
  const r = PQC.analyze('hello');
  assert.strictEqual(r.chain.length, 0);
  assert.strictEqual(r.caVerdict, 'unknown');
});

test('takes only the host name out of an address', () => {
  assert.strictEqual(PQC.normalizeHost('https://Example.com/path?q=1'), 'example.com');
  assert.strictEqual(PQC.normalizeHost('  www.example.co.jp '), 'www.example.co.jp');
  assert.strictEqual(PQC.normalizeHost('example.com:8443'), 'example.com');
  assert.strictEqual(PQC.normalizeHost('example.com; rm -rf ~'), '');
  assert.strictEqual(PQC.normalizeHost('$(whoami).example.com'), '');
  assert.strictEqual(PQC.normalizeHost('localhost'), '');
  assert.ok(/^xn--/.test(PQC.normalizeHost('日本語.jp')));
  assert.ok(!/[^a-z0-9.:\- \/<>;&12]/.test(PQC.opensslCommand('example.com').replace(/openssl|version|s_client|connect|servername|showcerts|dev|null/g, '')));
});

test('days until the deadline', () => {
  assert.strictEqual(PQC.daysUntil('2027-03-15', new Date('2026-12-03T12:00:00+09:00').getTime()), 102);
});

console.log(passed + ' tests, all passed');
