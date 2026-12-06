/*
 * pqc-litmus: reads certificates (PEM) and the output of openssl / curl, and judges them.
 * An ES module that runs in both the browser and Node.js. It sends nothing outside.
 */

  var CHROME_DATE = '2027-03-15';

  // ---- Name mappings ----

  var CURVES = {
    '1.2.840.10045.3.1.7': 'P-256',
    '1.3.132.0.34': 'P-384',
    '1.3.132.0.35': 'P-521'
  };
  var CURVE_ALIASES = {
    prime256v1: 'P-256', secp256r1: 'P-256', nistp256: 'P-256', 'p-256': 'P-256',
    secp384r1: 'P-384', nistp384: 'P-384', 'p-384': 'P-384',
    secp521r1: 'P-521', nistp521: 'P-521', 'p-521': 'P-521'
  };
  var KEY_ALGS = {
    '1.2.840.10045.2.1': 'EC',
    '1.2.840.113549.1.1.1': 'RSA',
    '1.2.840.113549.1.1.10': 'RSA',
    '1.3.101.112': 'Ed25519',
    '1.3.101.113': 'Ed448',
    '2.16.840.1.101.3.4.3.17': 'ML-DSA-44',
    '2.16.840.1.101.3.4.3.18': 'ML-DSA-65',
    '2.16.840.1.101.3.4.3.19': 'ML-DSA-87'
  };
  var SIG_ALGS = {
    '1.2.840.10045.4.3.2': 'ecdsa-with-SHA256',
    '1.2.840.10045.4.3.3': 'ecdsa-with-SHA384',
    '1.2.840.10045.4.3.4': 'ecdsa-with-SHA512',
    '1.2.840.113549.1.1.5': 'sha1WithRSAEncryption',
    '1.2.840.113549.1.1.11': 'sha256WithRSAEncryption',
    '1.2.840.113549.1.1.12': 'sha384WithRSAEncryption',
    '1.2.840.113549.1.1.13': 'sha512WithRSAEncryption',
    '1.2.840.113549.1.1.10': 'RSASSA-PSS',
    '1.3.101.112': 'Ed25519',
    '2.16.840.1.101.3.4.3.17': 'ML-DSA-44',
    '2.16.840.1.101.3.4.3.18': 'ML-DSA-65',
    '2.16.840.1.101.3.4.3.19': 'ML-DSA-87'
  };

  // ---- Read DER (the container format of certificates) ----

  function tlv(buf, pos) {
    if (pos + 2 > buf.length) throw new Error('The certificate data is cut short');
    var tag = buf[pos];
    var len = buf[pos + 1];
    var p = pos + 2;
    if (len & 0x80) {
      var n = len & 0x7f;
      if (n === 0 || n > 4) throw new Error('The certificate data is in an unreadable format');
      len = 0;
      for (var i = 0; i < n; i++) len = len * 256 + buf[p++];
    }
    if (p + len > buf.length) throw new Error('The certificate data is cut short');
    return { tag: tag, pos: pos, start: p, end: p + len };
  }

  function children(buf, node) {
    var out = [];
    var p = node.start;
    while (p < node.end) {
      var c = tlv(buf, p);
      out.push(c);
      p = c.end;
    }
    return out;
  }

  function readOid(buf, node) {
    var parts = [];
    var v = 0;
    for (var i = node.start; i < node.end; i++) {
      v = v * 128 + (buf[i] & 0x7f);
      if (!(buf[i] & 0x80)) { parts.push(v); v = 0; }
    }
    if (!parts.length) return '';
    var first = parts.shift();
    var a = Math.min(2, Math.floor(first / 40));
    return [a, first - a * 40].concat(parts).join('.');
  }

  function readString(buf, node) {
    var bytes = buf.subarray(node.start, node.end);
    if (node.tag === 0x1e) { // BMPString (UTF-16BE)
      var s = '';
      for (var i = 0; i + 1 < bytes.length; i += 2) s += String.fromCharCode(bytes[i] * 256 + bytes[i + 1]);
      return s;
    }
    try { return new TextDecoder('utf-8').decode(bytes); }
    catch (e) { return String.fromCharCode.apply(null, bytes); }
  }

  function readTime(buf, node) {
    var s = readString(buf, node);
    var m;
    if (node.tag === 0x17 && (m = /^(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)?Z$/.exec(s))) {
      var yy = +m[1];
      return new Date(Date.UTC(yy < 50 ? 2000 + yy : 1900 + yy, +m[2] - 1, +m[3], +m[4], +m[5], +(m[6] || 0)));
    }
    if (node.tag === 0x18 && (m = /^(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)?/.exec(s))) {
      return new Date(Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +(m[6] || 0)));
    }
    return null;
  }

  function readName(buf, node) {
    var out = { cn: '', o: '', raw: toHex(buf.subarray(node.pos, node.end)) };
    children(buf, node).forEach(function (set) {
      children(buf, set).forEach(function (atv) {
        var kv = children(buf, atv);
        if (kv.length < 2) return;
        var id = readOid(buf, kv[0]);
        if (id === '2.5.4.3') out.cn = readString(buf, kv[1]);
        if (id === '2.5.4.10') out.o = readString(buf, kv[1]);
      });
    });
    return out;
  }

  function toHex(bytes) {
    var s = '';
    for (var i = 0; i < bytes.length; i++) s += (bytes[i] < 16 ? '0' : '') + bytes[i].toString(16);
    return s;
  }

  // Length of an integer (number of bytes, not counting leading zeros)
  function intLength(buf, node) {
    var p = node.start;
    while (p < node.end - 1 && buf[p] === 0) p++;
    return node.end - p;
  }

  function intBits(buf, node) {
    var p = node.start;
    while (p < node.end - 1 && buf[p] === 0) p++;
    var first = buf[p];
    var bits = (node.end - p - 1) * 8;
    while (first) { bits++; first >>= 1; }
    return bits;
  }

  function readKey(buf, spki) {
    var parts = children(buf, spki);
    var alg = children(buf, parts[0]);
    var id = readOid(buf, alg[0]);
    var key = { type: KEY_ALGS[id] || id, curve: '', bits: 0 };
    if (key.type === 'EC' && alg[1] && alg[1].tag === 0x06) {
      var cid = readOid(buf, alg[1]);
      key.curve = CURVES[cid] || cid;
      key.bits = { 'P-256': 256, 'P-384': 384, 'P-521': 521 }[key.curve] || 0;
    }
    if (key.type === 'RSA' && parts[1]) {
      try {
        var inner = tlv(buf, parts[1].start + 1); // skip the first byte of the BIT STRING
        key.bits = intBits(buf, children(buf, inner)[0]);
      } catch (e) { /* the type is known even if the length cannot be read */ }
    }
    return key;
  }

  // An ECDSA signature is two integers. Their length shows the size of the key that signed.
  function ecdsaSigSize(buf, sigNode) {
    try {
      var seq = tlv(buf, sigNode.start + 1);
      var rs = children(buf, seq);
      if (seq.tag !== 0x30 || rs.length !== 2) return 0;
      return Math.max(intLength(buf, rs[0]), intLength(buf, rs[1]));
    } catch (e) { return 0; }
  }

  function parseCert(der) {
    var cert = tlv(der, 0);
    if (cert.tag !== 0x30) throw new Error('This data is not a certificate');
    var top = children(der, cert);
    if (top.length < 3) throw new Error('This data is not a certificate');
    var tbs = children(der, top[0]);
    var i = tbs[0].tag === 0xa0 ? 1 : 0;
    var validity = children(der, tbs[i + 3]);
    var sigId = readOid(der, children(der, top[1])[0]);
    var info = {
      source: 'cert',
      subject: readName(der, tbs[i + 4]),
      issuer: readName(der, tbs[i + 2]),
      notBefore: readTime(der, validity[0]),
      notAfter: readTime(der, validity[1]),
      key: readKey(der, tbs[i + 5]),
      sigAlg: SIG_ALGS[sigId] || sigId,
      sigSize: 0,
      isCA: false,
      names: []
    };
    if (/^ecdsa/.test(info.sigAlg)) info.sigSize = ecdsaSigSize(der, top[2]);
    for (var j = i + 6; j < tbs.length; j++) {
      if (tbs[j].tag !== 0xa3) continue;
      var exts = children(der, children(der, tbs[j])[0]);
      exts.forEach(function (ext) {
        var f = children(der, ext);
        var id = readOid(der, f[0]);
        var val = f[f.length - 1];
        if (id === '2.5.29.19') { // basicConstraints
          var bc = children(der, tlv(der, val.start));
          if (bc.length && bc[0].tag === 0x01) info.isCA = der[bc[0].start] !== 0;
        }
        if (id === '2.5.29.17') { // subjectAltName
          children(der, tlv(der, val.start)).forEach(function (gn) {
            if (gn.tag === 0x82) info.names.push(readString(der, gn));
          });
        }
      });
    }
    info.selfSigned = info.subject.raw === info.issuer.raw;
    return info;
  }

  // ---- Pull certificates out of text ----

  function base64ToBytes(b64) {
    var clean = b64.replace(/[^A-Za-z0-9+/=]/g, '');
    if (typeof atob === 'function') {
      var bin = atob(clean);
      var out = new Uint8Array(bin.length);
      for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
      return out;
    }
    return new Uint8Array(Buffer.from(clean, 'base64'));
  }

  function pemBlocks(text) {
    var out = [];
    var re = /-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/g;
    var m;
    while ((m = re.exec(text))) out.push(base64ToBytes(m[1]));
    return out;
  }

  function keyFromText(type, detail) {
    var t = String(type || '').trim();
    var d = String(detail || '').trim();
    var key = { type: t, curve: '', bits: 0 };
    var bits = /(\d{3,5})/.exec(d);
    if (/^(EC|id-ecPublicKey|ECDSA)$/i.test(t)) {
      key.type = 'EC';
      var name = (/([A-Za-z]+-?\d{3}[a-z]?\d?)/.exec(d) || [])[1] || '';
      key.curve = CURVE_ALIASES[name.toLowerCase()] || '';
      if (!key.curve && bits) key.curve = { 256: 'P-256', 384: 'P-384', 521: 'P-521' }[bits[1]] || '';
      key.bits = { 'P-256': 256, 'P-384': 384, 'P-521': 521 }[key.curve] || 0;
    } else if (/^(RSA|rsaEncryption|RSASSA-PSS)$/i.test(t)) {
      key.type = 'RSA';
      key.bits = bits ? +bits[1] : 0;
    }
    return key;
  }

  function cnOf(dn) {
    var m = /CN\s*=\s*([^,;\/\n]+)/.exec(dn || '');
    return m ? m[1].trim() : (dn || '').trim();
  }

  // The "Certificate chain" section of openssl s_client (for when the certificates themselves are missing)
  function chainFromOpensslLines(text) {
    var out = [];
    var re = /^\s*(\d+) s:(.*)\n\s+i:(.*)\n\s+a:PKEY:\s*([^,;\n]+),\s*([^;\n]+);\s*sigalg:\s*(\S+)/gm;
    var m;
    while ((m = re.exec(text))) {
      out.push({
        source: 'text',
        subject: { cn: cnOf(m[2]), o: '', raw: m[2].trim() },
        issuer: { cn: cnOf(m[3]), o: '', raw: m[3].trim() },
        notBefore: null, notAfter: null,
        key: keyFromText(m[4], m[5]),
        sigAlg: m[6], sigSize: 0,
        isCA: +m[1] > 0, names: [], selfSigned: m[2].trim() === m[3].trim()
      });
    }
    return out;
  }

  // The "Certificate level" lines of curl -sv
  function chainFromCurlLines(text) {
    var out = [];
    var issuer = (/^\*?\s*issuer:\s*(.+)$/m.exec(text) || [])[1] || '';
    var subject = (/^\*?\s*subject:\s*(.+)$/m.exec(text) || [])[1] || '';
    var re = /Certificate level (\d+): Public key type ([^\s\/]+)(?:\/(\S+))? \((\d+)\/\d+ Bits\/secBits\), signed using (\S+)/g;
    var m;
    while ((m = re.exec(text))) {
      var level = +m[1];
      out.push({
        source: 'text',
        subject: { cn: level === 0 ? cnOf(subject) : (level === 1 ? cnOf(issuer) : ''), o: '', raw: '' },
        issuer: { cn: level === 0 ? cnOf(issuer) : '', o: '', raw: '' },
        notBefore: null, notAfter: null,
        key: keyFromText(m[2], (m[3] || '') + ' ' + m[4]),
        sigAlg: m[5], sigSize: 0,
        isCA: level > 0, names: [], selfSigned: false
      });
    }
    return out;
  }

  // ---- Key exchange ----

  function describeKex(name) {
    if (!name) return null;
    var n = String(name).trim();
    return { name: n, pq: /MLKEM|ML-KEM|Kyber/i.test(n) };
  }

  function parseTool(text) {
    var m = /^(OpenSSL|LibreSSL)\s+(\d+)\.(\d+)\.(\d+)/m.exec(text);
    if (!m) return null;
    var tool = { name: m[1], version: m[2] + '.' + m[3] + '.' + m[4] };
    // X25519MLKEM768 is offered only by OpenSSL 3.5 and later
    tool.canPq = m[1] === 'OpenSSL' && (+m[2] > 3 || (+m[2] === 3 && +m[3] >= 5));
    return tool;
  }

  function parseHandshake(text) {
    var out = { kex: null, tls: '', tool: parseTool(text), fromCurl: false };
    var m;
    if ((m = /Negotiated TLS1\.3 group:\s*(\S+)/.exec(text))) out.kex = describeKex(m[1]);
    else if ((m = /(?:Server|Peer) Temp Key:\s*(?:ECDH,\s*)?([A-Za-z0-9_\-]+)/.exec(text))) out.kex = describeKex(m[1]);
    if ((m = /Protocol\s*:\s*(TLSv[\d.]+)/.exec(text))) out.tls = m[1];
    if ((m = /SSL connection using (TLSv[\d.]+) \/ (\S+) \/ (\S+)/.exec(text))) {
      out.tls = m[1];
      out.kex = describeKex(m[3]);
      out.fromCurl = true;
    }
    return out;
  }

  // ---- Order the certificates from the server certificate upward ----

  function orderChain(certs) {
    if (!certs.length) return [];
    if (certs[0].source === 'text') return certs.slice();
    var leaf = null;
    for (var i = 0; i < certs.length; i++) if (!certs[i].isCA) { leaf = certs[i]; break; }
    if (!leaf) {
      // When there are only CA certificates. Start from one that is not the issuer of any other certificate.
      for (var j = 0; j < certs.length && !leaf; j++) {
        var used = false;
        for (var k = 0; k < certs.length; k++) {
          if (k !== j && certs[k].issuer.raw === certs[j].subject.raw) used = true;
        }
        if (!used) leaf = certs[j];
      }
      leaf = leaf || certs[0];
    }
    var chain = [leaf];
    var cur = leaf;
    for (var guard = 0; guard < certs.length; guard++) {
      if (cur.selfSigned) break;
      var next = null;
      for (var n = 0; n < certs.length; n++) {
        if (chain.indexOf(certs[n]) < 0 && certs[n].subject.raw === cur.issuer.raw) { next = certs[n]; break; }
      }
      if (!next) break;
      chain.push(next);
      cur = next;
    }
    return chain;
  }

  // Infer the key type of the signer (the issuer) from the signature on the certificate.
  function issuerKeyFromSignature(cert) {
    if (/^ecdsa/.test(cert.sigAlg)) {
      var curve = '';
      if (cert.sigSize) curve = cert.sigSize <= 32 ? 'P-256' : (cert.sigSize <= 48 ? 'P-384' : 'P-521');
      else curve = { 'ecdsa-with-SHA256': 'P-256', 'ecdsa-with-SHA384': 'P-384', 'ecdsa-with-SHA512': 'P-521' }[cert.sigAlg] || '';
      return { type: 'EC', curve: curve, bits: { 'P-256': 256, 'P-384': 384, 'P-521': 521 }[curve] || 0 };
    }
    if (/RSA/i.test(cert.sigAlg)) return { type: 'RSA', curve: '', bits: 0 };
    if (/^(Ed25519|ML-DSA)/.test(cert.sigAlg)) return { type: cert.sigAlg, curve: '', bits: 0 };
    return null;
  }

  function keyLabel(key) {
    if (!key) return 'unknown';
    if (key.type === 'EC') return key.curve || 'elliptic curve (curve unknown)';
    if (key.type === 'RSA') return key.bits ? 'RSA ' + key.bits + '-bit' : 'RSA';
    return key.type;
  }

  function isP256(key) { return !!key && key.type === 'EC' && key.curve === 'P-256'; }

  // ---- Put together what was read and judge it ----

  function analyze(input) {
    var text = typeof input === 'string' ? input : '';
    var ders = typeof input === 'string' ? pemBlocks(text) : [input];
    var problems = [];
    var certs = [];
    ders.forEach(function (der) {
      try { certs.push(parseCert(der)); }
      catch (e) { problems.push(e.message); }
    });
    if (!certs.length && text) certs = chainFromOpensslLines(text);
    if (!certs.length && text) certs = chainFromCurlLines(text);
    var chain = orderChain(certs);
    var hs = text ? parseHandshake(text) : { kex: null, tls: '', tool: null, fromCurl: false };

    var result = {
      chromeDate: CHROME_DATE,
      chain: chain,
      leaf: chain.length && !chain[0].isCA ? chain[0] : null,
      cas: [],           // list of CA keys (from the bottom up)
      issuingCa: null,   // issuing CA of the server certificate
      caVerdict: 'unknown',   // hit | clear | unknown
      leafVerdict: 'unknown', // advise | clear | unknown
      kex: hs.kex, tls: hs.tls, tool: hs.tool, fromCurl: hs.fromCurl,
      kexVerdict: 'unknown',  // ok | advise | unknown
      kexCaveat: false,       // even when classical, it may only be that the openssl on the checking side is old
      problems: problems
    };
    if (!chain.length) return result;

    for (var i = 0; i < chain.length; i++) {
      var c = chain[i];
      if (i > 0 || c.isCA) {
        result.cas.push({ name: c.subject.cn || c.subject.o || '(no name)', key: c.key, inferred: false, cert: c });
      }
    }
    // The issuing CA of the topmost certificate is inferred from the signature, because its certificate is not at hand.
    var top = chain[chain.length - 1];
    if (!top.selfSigned) {
      var k = issuerKeyFromSignature(top);
      if (k) result.cas.push({ name: top.issuer.cn || top.issuer.o || '(no name)', key: k, inferred: true, cert: null });
    }
    result.issuingCa = result.leaf ? (result.cas[0] || null) : null;

    var known = result.cas.filter(function (ca) { return ca.key && (ca.key.type !== 'EC' || ca.key.curve); });
    if (result.cas.some(function (ca) { return isP256(ca.key); })) result.caVerdict = 'hit';
    else if (result.cas.length && known.length === result.cas.length) result.caVerdict = 'clear';

    if (result.leaf) result.leafVerdict = isP256(result.leaf.key) ? 'advise' : 'clear';

    if (hs.kex) {
      if (hs.kex.pq) result.kexVerdict = 'ok';
      else {
        result.kexVerdict = 'advise';
        result.kexCaveat = !(hs.tool && hs.tool.canPq);
      }
    }
    return result;
  }

  // ---- Site address ----

  // Take only the host name out of the input. It goes into a command, so the allowed characters are restricted.
  function normalizeHost(input) {
    var s = String(input || '').trim();
    if (!s) return '';
    if (!/^[a-z][a-z0-9+.\-]*:\/\//i.test(s)) s = 'https://' + s;
    var host;
    try { host = new URL(s).hostname.toLowerCase(); }
    catch (e) { return ''; }
    if (!/^[a-z0-9]([a-z0-9\-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9\-]*[a-z0-9])?)+$/.test(host)) return '';
    if (host.length > 253) return '';
    return host;
  }

  function opensslCommand(host) {
    return 'openssl version; openssl s_client -connect ' + host + ':443 -servername ' + host +
      ' -showcerts </dev/null 2>/dev/null';
  }

  function daysUntil(dateStr, now) {
    var t = new Date(dateStr + 'T00:00:00+09:00').getTime();
    return Math.ceil((t - (now || Date.now())) / 86400000);
  }

export {
  CHROME_DATE,
  analyze,
  parseCert,
  pemBlocks,
  keyLabel,
  isP256,
  normalizeHost,
  opensslCommand,
  describeKex,
  daysUntil
};
