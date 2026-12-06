#!/usr/bin/env python3
"""サイトの証明書と鍵交換を openssl で調べて、日付の決まった変更に当てはまるかを出す。

日付が決まっているのは、Chrome が 2027年3月15日から、P-256 の鍵を使う認証局を信頼しない予定だという
変更だけ。きっかけは、米政府の 3 つの機関が 2026年12月2日に出した共同声明。

使い方:
  pqc_litmus.py example.com www.example.co.jp
  pqc_litmus.py -f domains.txt --markdown
  pqc_litmus.py -f domains.txt --markdown --save-json docs/report.json

Web の証明書のほかの経路も調べられる:
  pqc_litmus.py --dns example.com        DNSSEC の署名の方式、CAA の指定、HTTPS レコード
  pqc_litmus.py --mail example.com       メールを受けるサーバーの証明書と鍵交換
  pqc_litmus.py --starttls smtp smtp.example.com:587
  pqc_litmus.py --ssh example.com        SSH のサーバーが申し出ている鍵交換と、サーバーの鍵
  pqc_litmus.py --http3 example.com      HTTP/3 の鍵交換
  pqc_litmus.py --keys example.com       公開している署名用の鍵（JWKS）
  pqc_litmus.py --all example.com        上の 5 つをまとめて調べる
  pqc_litmus.py --ct example.co.jp       証明書の発行記録（CT ログ）から、名前と認証局を一覧にする

Python の標準ライブラリと openssl コマンドだけを使う。
鍵交換（X25519MLKEM768）まで調べるには、OpenSSL 3.5 以上が要る。
--dns と --mail は DNS over HTTPS のサーバーに、--ct は crt.sh に、調べる名前を送る。
"""
import argparse
import base64
import binascii
import datetime
import http.client
import json
import re
import shutil
import socket
import struct
import subprocess
import sys
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request

CHROME_DATE = "2027-03-15"

USER_AGENT = "pqc-litmus"
DOH_DEFAULT = "https://cloudflare-dns.com/dns-query"
CRT_SH = "https://crt.sh/"
HTTP_BODY_LIMIT = 256 * 1024
STARTTLS_PORTS = {"smtp": 25, "imap": 143, "pop3": 110}
MAIL_HOSTS_MAX = 3   # 1 つのドメインで確かめるメールサーバーの数
CT_ISSUERS_MAX = 20  # 証明書を 1 枚ずつ取ってきて鍵を推定する認証局の数

# DNS のレコードの型の番号
T_CNAME, T_SOA, T_MX, T_RRSIG, T_DNSKEY, T_HTTPS, T_CAA = 5, 6, 15, 46, 48, 65, 257
# DNSSEC の署名の方式の番号（RFC 8624 の表にあるもの）
DNSSEC_ALGS = {5: "RSA", 7: "RSA", 8: "RSA", 10: "RSA", 13: "P-256", 14: "P-384", 15: "Ed25519", 16: "Ed448"}
# SSH の鍵交換のうち、耐量子暗号との組み合わせになっているもの
SSH_PQ_KEX = ("mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com",
              "mlkem1024nistp384-sha384", "mlkem768nistp256-sha256")
# SSH の一覧に混ざっている、方式ではない目印
SSH_MARKERS = ("ext-info-s", "ext-info-c", "kex-strict-s-v00@openssh.com", "kex-strict-c-v00@openssh.com")

MAIL_BLOCKED = "つながりませんでした。25番ポートは、家庭や会社の回線では出口でふさがれていることがあります"

CURVES = {
    "prime256v1": "P-256", "secp256r1": "P-256", "P-256": "P-256",
    "secp384r1": "P-384", "P-384": "P-384",
    "secp521r1": "P-521", "P-521": "P-521",
}
HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$")
PEM_RE = re.compile(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", re.S)


def run(cmd, data=b"", timeout=20):
    try:
        p = subprocess.run(cmd, input=data, capture_output=True, timeout=timeout)
        return p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")
    except subprocess.TimeoutExpired:
        return 124, "", "時間切れ"
    except OSError as e:
        return 127, "", str(e)


def tool_info(openssl):
    """openssl の名前とバージョン、新しい鍵交換を申し出られるかを返す。"""
    _, out, _ = run([openssl, "version"])
    m = re.match(r"(OpenSSL|LibreSSL)\s+(\d+)\.(\d+)\.(\d+)", out)
    if not m:
        return {"label": out.strip() or "わからない", "can_pq": False}
    name, major, minor = m.group(1), int(m.group(2)), int(m.group(3))
    can_pq = name == "OpenSSL" and (major > 3 or (major == 3 and minor >= 5))
    return {"label": "%s %s.%s.%s" % m.groups(), "can_pq": can_pq}


def parse_host(text, default_port=443):
    """入力からホスト名とポートを取り出す。openssl に渡すので、使える文字を絞る。"""
    s = text.strip().lower()
    s = re.sub(r"^[a-z][a-z0-9+.-]*://", "", s)
    s = s.split("/")[0].split("?")[0]
    port = default_port
    m = re.match(r"^(.*):(\d{1,5})$", s)
    if m:
        s, port = m.group(1), int(m.group(2))
    try:
        s = s.encode("idna").decode("ascii")
    except UnicodeError:
        return None, None
    if not HOST_RE.match(s) or len(s) > 253 or not 0 < port < 65536:
        return None, None
    return s, port


def cn_of(dn):
    m = re.search(r"CN\s*=\s*([^,/\n]+)", dn or "")
    return m.group(1).strip() if m else (dn or "").strip()


def describe_cert(openssl, pem):
    """証明書 1 枚を openssl x509 で読んで、名前・鍵・署名の方式を取り出す。"""
    code, out, _ = run([openssl, "x509", "-noout", "-text"], pem.encode("ascii"))
    if code != 0:
        return None
    subject = re.search(r"^\s*Subject:\s*(.*)$", out, re.M)
    issuer = re.search(r"^\s*Issuer:\s*(.*)$", out, re.M)
    alg = re.search(r"Public Key Algorithm:\s*(\S+)", out)
    bits = re.search(r"Public-Key:\s*\((\d+) bit\)", out)
    curve = re.search(r"(?:ASN1 OID|NIST CURVE):\s*(\S+)", out)
    sig = re.search(r"Signature Algorithm:\s*(\S+)", out)
    not_after = re.search(r"Not After\s*:\s*(.+)$", out, re.M)

    alg_name = alg.group(1) if alg else ""
    key = {"type": alg_name, "curve": "", "bits": int(bits.group(1)) if bits else 0}
    if alg_name == "id-ecPublicKey":
        key["type"] = "EC"
        key["curve"] = CURVES.get(curve.group(1), curve.group(1)) if curve else ""
        if not key["curve"] and key["bits"] in (256, 384, 521):
            key["curve"] = "P-%d" % key["bits"]
    elif alg_name in ("rsaEncryption", "rsassaPss", "RSASSA-PSS"):
        key["type"] = "RSA"

    expires = ""
    if not_after:
        try:
            t = datetime.datetime.strptime(not_after.group(1).strip(), "%b %d %H:%M:%S %Y %Z")
            expires = t.strftime("%Y-%m-%dT%H:%M:%SZ")
        except ValueError:
            expires = not_after.group(1).strip()

    s_dn = subject.group(1).strip() if subject else ""
    i_dn = issuer.group(1).strip() if issuer else ""
    return {
        "name": cn_of(s_dn),
        "issuer_name": cn_of(i_dn),
        "key": key,
        "sig_alg": sig.group(1) if sig else "",
        "is_ca": bool(re.search(r"CA:TRUE", out)),
        "self_signed": bool(s_dn) and s_dn == i_dn,
        "not_after": expires,
    }


def key_label(key):
    if not key:
        return "わからない"
    if key["type"] == "EC":
        return key["curve"] or "楕円曲線（種類はわからない）"
    if key["type"] == "RSA":
        return "RSA %d ビット" % key["bits"] if key["bits"] else "RSA"
    return key["type"] or "わからない"


def is_p256(key):
    return bool(key) and key["type"] == "EC" and key["curve"] == "P-256"


def issuer_key_from_signature(sig_alg):
    """認証局の証明書がないときは、署名の方式から認証局の鍵の種類を推し量る。

    公開の認証局は、P-256 の鍵なら SHA-256、P-384 の鍵なら SHA-384 で署名する決まりになっている
    （CA/Browser Forum の Baseline Requirements 7.1.3.2）。
    """
    curve = {"ecdsa-with-SHA256": "P-256", "ecdsa-with-SHA384": "P-384", "ecdsa-with-SHA512": "P-521"}.get(sig_alg)
    if curve:
        return {"type": "EC", "curve": curve, "bits": int(curve[2:])}
    if "RSA" in sig_alg.upper():
        return {"type": "RSA", "curve": "", "bits": 0}
    return None


def parse_kex(text):
    m = re.search(r"Negotiated TLS1\.3 group:\s*(\S+)", text)
    if not m:
        m = re.search(r"(?:Server|Peer) Temp Key:\s*(?:ECDH,\s*)?([A-Za-z0-9_-]+)", text)
    if not m:
        return None
    name = m.group(1)
    return {"name": name, "pq": bool(re.search(r"MLKEM|ML-KEM|Kyber", name, re.I))}


def fetch_site(openssl, host, port, timeout, connect_to=None, starttls=None):
    """サイトにつないで、openssl s_client の出力を返す。

    connect_to に IP アドレスを渡すと、名前を引き直さずにそのアドレスへつなぐ（SNI は host のまま）。
    starttls に smtp などを渡すと、平文で話し始めてから TLS に切り替える（メールのサーバー向け）。
    """
    target = connect_to or host
    if ":" in target:  # IPv6
        target = "[%s]" % target
    cmd = [openssl, "s_client", "-connect", "%s:%d" % (target, port), "-servername", host, "-showcerts"]
    if starttls:
        cmd += ["-starttls", starttls]
    code, out, _ = run(cmd, timeout=timeout)
    return code, out


def check_site(openssl, tool, host, port, timeout, connect_to=None, starttls=None):
    code, out = fetch_site(openssl, host, port, timeout, connect_to, starttls)
    site = judge_site(openssl, tool, host, port, code, out)
    if starttls:
        site["starttls"] = starttls
    return site


def judge_site(openssl, tool, host, port, code, out):
    """openssl s_client の出力から、証明書チェーンと鍵交換を読んで判定する。"""
    site = {"host": host, "port": port, "error": "", "tls": "", "issuer": None, "leaf": None,
            "kex": None, "p256_cas": [], "chain": [],
            "verdict": {"ca": "unknown", "leaf": "unknown", "kex": "unknown"}}
    pems = PEM_RE.findall(out)
    if not pems:
        site["error"] = "時間内に返事がありませんでした" if code == 124 else "つながりませんでした"
        return site

    certs = [c for c in (describe_cert(openssl, pem) for pem in pems) if c]
    if not certs:
        site["error"] = "証明書を読み取れませんでした"
        return site

    m = re.search(r"Protocol\s*:\s*(TLSv[\d.]+)", out)
    site["tls"] = m.group(1) if m else ""

    leaf, cas = certs[0], [dict(name=c["name"], key=c["key"], inferred=False) for c in certs[1:]]
    top = certs[-1]
    if not top["self_signed"]:
        k = issuer_key_from_signature(top["sig_alg"])
        if k:
            cas.append({"name": top["issuer_name"], "key": k, "inferred": True})

    site["chain"] = [{"role": "leaf" if i == 0 else "ca", "name": c["name"], "key": key_label(c["key"]),
                      "sig_alg": c["sig_alg"], "not_after": c["not_after"]} for i, c in enumerate(certs)]
    site["leaf"] = {"name": leaf["name"], "key": key_label(leaf["key"]), "not_after": leaf["not_after"]}
    if cas:
        site["issuer"] = {"name": cas[0]["name"], "key": key_label(cas[0]["key"]), "inferred": cas[0]["inferred"]}
    site["p256_cas"] = [ca["name"] for ca in cas if is_p256(ca["key"])]

    if site["p256_cas"]:
        site["verdict"]["ca"] = "hit"
    elif cas and all(ca["key"]["type"] != "EC" or ca["key"]["curve"] for ca in cas):
        site["verdict"]["ca"] = "clear"
    site["verdict"]["leaf"] = "advise" if is_p256(leaf["key"]) else "clear"

    kex = parse_kex(out)
    site["kex"] = kex
    if kex:
        if kex["pq"]:
            site["verdict"]["kex"] = "ok"
        elif tool["can_pq"]:
            site["verdict"]["kex"] = "advise"
        # 古い openssl で従来の方式になったときは、サーバーの側のことはわからない。
    return site


def empty_site(host, port, error):
    """確かめられなかったサイトの結果。"""
    return {"host": host, "port": port, "error": error, "tls": "", "issuer": None, "leaf": None,
            "kex": None, "p256_cas": [], "chain": [],
            "verdict": {"ca": "unknown", "leaf": "unknown", "kex": "unknown"}}


# ---- ここから、Web の証明書のほかの経路 ----


class _HttpsOnly(urllib.request.HTTPRedirectHandler):
    """転送には 3 回まで、https の行き先にだけ付いていく。"""
    max_redirections = 3

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.lower().startswith("https://"):
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def http_get(url, timeout=8, limit=HTTP_BODY_LIMIT, accept="application/json"):
    """https の URL を 1 つ取ってくる。返すのは（HTTP の状態、本文、うまくいかなかった理由）。"""
    if not url.lower().startswith("https://"):
        return 0, b"", "https ではない"
    req = urllib.request.Request(url, headers={"accept": accept, "user-agent": USER_AGENT})
    try:
        with urllib.request.build_opener(_HttpsOnly).open(req, timeout=timeout) as r:
            body = r.read(limit + 1)
            if len(body) > limit:
                return r.status, b"", "大きすぎる"
            return r.status, body, ""
    except urllib.error.HTTPError as e:
        return e.code, b"", "HTTP %d" % e.code
    except (urllib.error.URLError, http.client.HTTPException, OSError, ValueError):
        return 0, b"", "つながりませんでした"


def load_json(body):
    try:
        return json.loads(body.decode("utf-8", "replace"))
    except ValueError:
        return None


def doh_query(doh, name, rtype, do=False, timeout=8):
    """DNS over HTTPS（JSON の形）で 1 回引く。うまくいかなければ None。"""
    url = "%s%sname=%s&type=%s%s" % (doh, "&" if "?" in doh else "?", urllib.parse.quote(name), rtype,
                                     "&do=1" if do else "")
    status, body, err = http_get(url, timeout=timeout, accept="application/dns-json")
    data = load_json(body) if not err and status == 200 else None
    return data if isinstance(data, dict) else None


def dns_name(name):
    """DNS の名前を、末尾の点を取って小文字にそろえる。"""
    return str(name or "").strip().rstrip(".").lower()


def records(resp, section):
    """DoH の答えから、Answer か Authority のレコードを取り出す。"""
    out = []
    for rr in (resp or {}).get(section) or []:
        if isinstance(rr, dict):
            out.append({"name": dns_name(rr.get("name")), "type": rr.get("type"),
                        "data": str(rr.get("data", "")).strip()})
    return out


def parents(name, min_labels=1):
    """name と、その上位の名前を、下から順に並べる。"""
    labels = name.split(".")
    return [".".join(labels[i:]) for i in range(len(labels) - min_labels + 1)]


def is_under(name, zone):
    return name == zone or name.endswith("." + zone)


def dnssec_alg_label(alg):
    name = DNSSEC_ALGS.get(alg)
    return "%s（方式 %d）" % (name, alg) if name else "方式 %d" % alg


def parse_rrsig(data):
    """RRSIG の中身（A 13 2 300 … example.com. …）から、方式の番号と、署名したゾーンを取り出す。"""
    parts = data.split()
    if len(parts) < 8 or not parts[1].isdigit():
        return None
    return {"covered": parts[0].upper(), "alg": int(parts[1]), "signer": dns_name(parts[7])}


def find_signature(resp, host):
    """host の答えに付いている署名を探す。見つからなければ None（署名されていない）。"""
    sigs = []
    for rr in records(resp, "Answer"):
        if rr["type"] == T_RRSIG:
            sig = parse_rrsig(rr["data"])
            if sig:
                sigs.append((rr["name"], sig))
    for name, sig in sigs:
        if name == host:
            return sig
    if not sigs:
        # 答えが空のとき（A レコードがない名前など）は、Authority に付いた署名を見る。
        for rr in records(resp, "Authority"):
            if rr["type"] == T_RRSIG:
                sig = parse_rrsig(rr["data"])
                if sig and sig["signer"] and is_under(host, sig["signer"]):
                    return sig
    return None


def parse_dnskey_alg(data):
    """DNSKEY の中身（257 3 13 …）から、方式の番号を取り出す。"""
    parts = data.split()
    return int(parts[2]) if len(parts) >= 3 and parts[2].isdigit() else None


def zone_algs(query, zone):
    """ゾーンの DNSKEY から、署名の方式の番号を集める。その名前がゾーンでなければ空。"""
    algs = set()
    for rr in records(query(zone, "DNSKEY"), "Answer"):
        if rr["type"] == T_DNSKEY and rr["name"] == zone:
            alg = parse_dnskey_alg(rr["data"])
            if alg is not None:
                algs.add(alg)
    return sorted(algs)


def check_dnssec(query, host):
    """host の答えが DNSSEC で署名されているかと、上位のゾーンまでの署名の方式を調べる。"""
    result = {"signed": None, "validated": False, "zones": [], "error": ""}
    resp = query(host, "A", True)
    if resp is None:
        result["error"] = "DNS を引けませんでした"
        return result
    if resp.get("Status") == 3:
        result["error"] = "この名前は DNS にありません"
        return result
    sig = find_signature(resp, host)
    if not sig:
        result["signed"] = False
        return result
    result["signed"] = True
    result["validated"] = bool(resp.get("AD"))
    for zone in parents(sig["signer"]):
        algs = zone_algs(query, zone)
        if not algs and zone == sig["signer"]:
            algs = [sig["alg"]]
        if algs:
            result["zones"].append({"zone": zone, "algs": algs,
                                    "label": " と ".join(dnssec_alg_label(a) for a in algs),
                                    "p256": 13 in algs})
    return result


def parse_caa(data):
    """CAA の中身（0 issue "pki.goog"）から、タグと値を取り出す。"""
    m = re.match(r'^\d+\s+([A-Za-z0-9]+)\s+"?(.*?)"?$', data)
    if m:
        return m.group(1).lower(), m.group(2).strip()
    m = re.match(r"^\\#\s+\d+\s+([0-9A-Fa-f\s]+)$", data)  # 型を知らないサーバーは、16 進のまま返す
    if m:
        try:
            raw = bytes.fromhex(re.sub(r"\s+", "", m.group(1)))
        except ValueError:
            return None
        if len(raw) >= 2 and len(raw) >= 2 + raw[1]:
            return (raw[2:2 + raw[1]].decode("ascii", "replace").lower(),
                    raw[2 + raw[1]:].decode("ascii", "replace").strip())
    return None


def check_caa(query, host):
    """証明書を出してよい認証局の指定（CAA）を、host から上位の名前へ順に探す。"""
    result = {"name": "", "issue": [], "issuewild": [], "error": ""}
    for name in parents(host, 2):
        resp = query(name, "CAA")
        if resp is None:
            result["error"] = "DNS を引けませんでした"
            return result
        found = [parse_caa(rr["data"]) for rr in records(resp, "Answer") if rr["type"] == T_CAA]
        found = [f for f in found if f]
        if found:
            result["name"] = name
            for tag, value in found:
                value = value.split(";")[0].strip()  # 認証局の名前のあとの「; 条件」は落とす
                if tag in ("issue", "issuewild") and value not in result[tag]:
                    result[tag].append(value)
            return result
    return result


def parse_https_alpn(data):
    """HTTPS レコードの中身（1 . alpn=h3,h2 …）から、alpn の一覧を取り出す。"""
    m = re.search(r'alpn="?([A-Za-z0-9,./_-]+)"?', data)
    return [p for p in m.group(1).split(",") if p] if m else []


def check_https_record(query, host):
    """HTTPS レコードで、HTTP/3 を案内しているかを調べる。"""
    result = {"present": False, "alpn": [], "h3": False, "error": ""}
    resp = query(host, "HTTPS")
    if resp is None:
        result["error"] = "DNS を引けませんでした"
        return result
    for rr in records(resp, "Answer"):
        if rr["type"] == T_HTTPS:
            result["present"] = True
            for p in parse_https_alpn(rr["data"]):
                if p not in result["alpn"]:
                    result["alpn"].append(p)
    result["h3"] = any(p == "h3" or p.startswith("h3-") for p in result["alpn"])
    return result


def check_dns(query, host):
    return {"dnssec": check_dnssec(query, host), "caa": check_caa(query, host),
            "https": check_https_record(query, host)}


def zone_apex(query, host):
    """host が入っているゾーンのいちばん上の名前を、SOA をたどって探す。見つからなければ None。"""
    for name in parents(host):
        resp = query(name, "SOA")
        if resp is None:
            return None
        answer = records(resp, "Answer")
        if any(rr["type"] == T_SOA and rr["name"] == name for rr in answer):
            return name
        # CNAME の先のゾーンの SOA は、この名前のゾーンではないので使わない。
        if not any(rr["type"] == T_CNAME for rr in answer):
            for rr in records(resp, "Authority"):
                if rr["type"] == T_SOA and rr["name"] and is_under(name, rr["name"]):
                    return rr["name"]
    return None


def parse_mx(data):
    parts = data.split()
    if len(parts) != 2 or not parts[0].isdigit():
        return None
    return int(parts[0]), dns_name(parts[1])


def lookup_mx(query, domain):
    """メールを受けるサーバー（MX）を、優先度の順に並べる。DNS を引けなければ None。"""
    resp = query(domain, "MX")
    if resp is None:
        return None
    found = set()
    for rr in records(resp, "Answer"):
        if rr["type"] == T_MX:
            mx = parse_mx(rr["data"])
            if mx:
                found.add(mx)
    return sorted(found)


def can_connect(host, port, timeout):
    try:
        socket.create_connection((host, port), timeout=timeout).close()
        return True
    except OSError:
        return False


def check_mail(openssl, tool, query, host, timeout, connect=can_connect, seen=None):
    """host のドメインあてのメールを受けるサーバーに、25番ポートの STARTTLS でつないで確かめる。

    seen には、もう確かめたドメインを覚えておく。同じドメインのサイトが続いたときに、つなぎ直さない。
    """
    result = {"domain": "", "total": 0, "servers": [], "error": ""}
    apex = zone_apex(query, host)
    if not apex or "." not in apex:
        result["error"] = "メールのドメインを見つけられませんでした"
        return result
    result["domain"] = apex
    if seen is not None and apex in seen:
        result["same_as"], result["total"] = seen[apex]
        return result
    mx = lookup_mx(query, apex)
    if mx is None:
        result["error"] = "DNS を引けませんでした"
        return result
    if not mx:
        result["error"] = "メールを受けるサーバーが登録されていません（%s に MX がない）" % apex
        return result
    names = [name for _, name in mx if name]
    if not names:
        result["error"] = "メールを受けない設定になっています（%s の MX が「.」）" % apex
        return result
    result["total"] = len(names)
    for priority, name in mx:
        if not name or len(result["servers"]) >= MAIL_HOSTS_MAX:
            continue
        if not HOST_RE.match(name):  # DNS から来た名前を、そのまま openssl に渡さない
            site = empty_site(name, 25, "サーバーの名前を読めませんでした")
        elif not connect(name, 25, min(timeout, 8)):
            site = empty_site(name, 25, MAIL_BLOCKED)
        else:
            site = check_site(openssl, tool, name, 25, timeout, starttls="smtp")
        site["starttls"] = "smtp"
        site["priority"] = priority
        result["servers"].append(site)
    if seen is not None:
        seen[apex] = (host, result["total"])
    return result


def parse_kexinit(payload):
    """SSH の KEXINIT から、鍵交換の一覧と、サーバーの鍵の一覧を取り出す。読めなければ None。"""
    if len(payload) < 17 or payload[0] != 20:
        return None
    pos, lists = 17, []  # 型の 1 バイトと、乱数の 16 バイトを飛ばす
    for _ in range(2):
        if pos + 4 > len(payload):
            return None
        (n,) = struct.unpack(">I", payload[pos:pos + 4])
        pos += 4
        if pos + n > len(payload):
            return None
        lists.append([x for x in payload[pos:pos + n].decode("ascii", "replace").split(",") if x])
        pos += n
    return lists[0], lists[1]


class NotSsh(Exception):
    """つながったが、相手が SSH のサーバーではなかった。"""


def read_ssh_kexinit(host, port, timeout):
    """SSH のサーバーが最初に平文で送ってくる一覧（KEXINIT）を読む。認証はしない。"""
    with socket.create_connection((host, port), timeout=timeout) as s:
        s.settimeout(timeout)
        buf, banner = b"", ""
        for _ in range(20):  # バナーの前に、ほかの行を送ってくるサーバーがある
            while b"\n" not in buf:
                data = s.recv(4096)
                if not data or len(buf) > 65536:
                    raise NotSsh()
                buf += data
            line, _, buf = buf.partition(b"\n")
            if line.startswith(b"SSH-"):
                banner = line.decode("ascii", "replace").strip()
                break
        if not banner:
            raise NotSsh()
        s.sendall(b"SSH-2.0-pqc_litmus\r\n")

        def need(n):
            nonlocal buf
            while len(buf) < n:
                data = s.recv(65536)
                if not data:
                    raise NotSsh()
                buf += data

        need(5)
        length, padding = struct.unpack(">IB", buf[:5])
        if not 2 <= length <= 262144 or padding >= length:
            raise NotSsh()
        need(4 + length)
        return banner, buf[5:4 + length - padding]


def judge_ssh(kex, hostkey):
    """SSH の一覧から、耐量子暗号との組み合わせの鍵交換と、P-256 のサーバーの鍵を拾う。"""
    kex = [k for k in kex if k not in SSH_MARKERS]
    return {"kex": kex, "hostkey": hostkey,
            "pq_kex": [k for k in kex if k in SSH_PQ_KEX],
            "p256_hostkey": any("nistp256" in k for k in hostkey)}


def check_ssh(host, port, timeout):
    result = {"port": port, "banner": "", "kex": [], "hostkey": [], "pq_kex": [], "p256_hostkey": False,
              "error": ""}
    try:
        banner, payload = read_ssh_kexinit(host, port, timeout)
    except socket.timeout:
        result["error"] = "時間内に返事がありませんでした"
        return result
    except OSError:
        result["error"] = "つながりませんでした"
        return result
    except NotSsh:
        result["error"] = "SSH のサーバーの返事ではありませんでした"
        return result
    lists = parse_kexinit(payload)
    if not lists:
        result["error"] = "SSH のサーバーの返事ではありませんでした"
        return result
    result["banner"] = banner
    result.update(judge_ssh(*lists))
    return result


def check_http3(openssl, tool, host, port, timeout=8):
    """HTTP/3（QUIC）でつないで、鍵交換が耐量子暗号との組み合わせになるかを確かめる。

    openssl は、QUIC でつないだときには、決まった鍵交換の名前を出さない。そこで X25519MLKEM768 だけを
    申し出て、つながれば対応していると見る。つながらなければ、従来の方式だけを申し出てもう一度試す。
    """
    result = {"status": "untested", "error": ""}
    if not tool["can_pq"]:
        return result

    def attempt(groups):
        code, out, err = run([openssl, "s_client", "-quic", "-alpn", "h3", "-connect", "%s:%d" % (host, port),
                              "-servername", host, "-groups", groups], timeout=timeout)
        if re.search(r"unknown option|unrecognized", err, re.I):
            return "unsupported"
        if code == 0 and "QUICv1" in out and re.search(r"Cipher is TLS_", out):
            return "ok"
        return "timeout" if code == 124 else "failed"

    first = attempt("X25519MLKEM768")
    if first == "unsupported":
        return result
    if first == "ok":
        result["status"] = "pq"
        return result
    second = attempt("X25519:P-256:P-384")
    if second == "ok":
        result["status"] = "classical"
    elif first == "timeout" and second == "timeout":
        result["status"] = "none"
    else:
        result["status"] = "failed"
    return result


def jwk_info(key):
    """JWKS の鍵 1 つから、鍵の種類を取り出す。"""
    def text(name):
        value = key.get(name)
        return value[:32] if isinstance(value, str) else ""

    kty, crv, alg, bits = text("kty"), text("crv"), text("alg"), 0
    if kty == "RSA" and isinstance(key.get("n"), str):
        try:
            n = key["n"].rstrip("=")
            bits = int.from_bytes(base64.urlsafe_b64decode(n + "=" * (-len(n) % 4)), "big").bit_length()
        except (ValueError, binascii.Error):
            bits = 0
    if kty == "EC":
        label = crv or "楕円曲線（種類はわからない）"
    elif kty == "RSA":
        label = "RSA %d ビット" % bits if bits else "RSA"
    else:
        label = crv or kty or "わからない"
    return {"kty": kty, "crv": crv, "alg": alg, "use": text("use"), "bits": bits, "label": label,
            "p256": (kty == "EC" and crv == "P-256") or alg == "ES256"}


def parse_jwks(obj):
    """JWKS（鍵の一覧）を読む。JWKS の形でなければ None。"""
    keys = obj.get("keys") if isinstance(obj, dict) else None
    if not isinstance(keys, list):
        return None
    return [jwk_info(k) for k in keys[:100] if isinstance(k, dict)]


def check_keys(host, port=443, timeout=8, get=http_get):
    """サイトが決まった場所で公開している署名用の鍵（JWKS）を読む。"""
    result = {"found": False, "p256": False, "signing_algs": [], "sources": [], "error": ""}
    base = "https://%s%s" % (host, "" if port == 443 else ":%d" % port)
    urls, reached = [], False

    status, body, err = get(base + "/.well-known/openid-configuration", timeout=timeout)
    reached = reached or status > 0
    conf = load_json(body) if not err and status == 200 else None
    if isinstance(conf, dict):
        algs = conf.get("id_token_signing_alg_values_supported")
        if isinstance(algs, list):
            result["signing_algs"] = [a[:32] for a in algs[:20] if isinstance(a, str)]
        uri = conf.get("jwks_uri")
        if isinstance(uri, str) and uri.lower().startswith("https://") and len(uri) <= 2000:
            urls.append(uri)
    urls.append(base + "/.well-known/jwks.json")

    for url in dict.fromkeys(urls):
        status, body, err = get(url, timeout=timeout)
        reached = reached or status > 0
        keys = parse_jwks(load_json(body)) if not err and status == 200 else None
        if keys:
            result["sources"].append({"url": url, "keys": keys})
    result["found"] = bool(result["sources"])
    result["p256"] = any(k["p256"] for src in result["sources"] for k in src["keys"])
    if not reached:
        result["error"] = "つながりませんでした"
    return result


def summarize_ct(domain, entries):
    """crt.sh の答えを、名前ごとと、認証局ごとにまとめる。"""
    names, issuers, seen = {}, {}, set()
    for e in entries:
        if not isinstance(e, dict):
            continue
        issuer = cn_of(str(e.get("issuer_name") or "")) or "わからない"
        info = issuers.setdefault(issuer, {"name": issuer, "certs": 0, "sample_ids": []})
        # 同じ証明書が、発行の前と後の 2 回記録されている。通し番号で 1 枚と数える。
        serial = (e.get("issuer_ca_id"), e.get("serial_number") or e.get("id"))
        if serial not in seen:
            seen.add(serial)
            info["certs"] += 1
        cert_id = e.get("id")
        if isinstance(cert_id, int) and cert_id not in info["sample_ids"]:
            # 鍵を推定するために取ってくる証明書の候補。新しいものから 3 枚まで覚えておく。
            info["sample_ids"] = sorted(info["sample_ids"] + [cert_id], reverse=True)[:3]
        for name in str(e.get("name_value") or "").split("\n"):
            name = dns_name(name)
            bare = name[2:] if name.startswith("*.") else name
            if not HOST_RE.match(bare) or not is_under(bare, domain):  # メールアドレスなどは外す
                continue
            if issuer not in names.setdefault(name, []):
                names[name].append(issuer)
    ordered = sorted(names, key=lambda n: (n.startswith("*."), n[2:] if n.startswith("*.") else n))
    return ([{"name": n, "issuers": names[n]} for n in ordered],
            sorted(issuers.values(), key=lambda i: (-i["certs"], i["name"])))


def fetch_ct_cert(ids, get, pause, deadline):
    """crt.sh から証明書を 1 枚取ってくる。答えないことが多いので、候補を替えながら 3 回まで試す。"""
    for attempt in range(3):
        if not ids or time.monotonic() > deadline:
            break
        if attempt:
            time.sleep(pause)
        status, body, err = get("%s?d=%d" % (CRT_SH, ids[attempt % len(ids)]), timeout=20,
                                accept="application/x-pem-file, */*")
        pems = PEM_RE.findall(body.decode("ascii", "replace")) if not err and status == 200 else []
        if pems:
            return pems[0]
    return None


def check_ct(openssl, domain, timeout=60, get=http_get, pause=3, budget=120):
    """証明書の発行記録（CT ログ）を crt.sh で引いて、名前と認証局を一覧にする。

    budget は、認証局の鍵を推定するための証明書を取ってくるのに使う時間の上限（秒）。
    """
    result = {"domain": domain, "names": [], "issuers": [], "error": ""}
    url = "%s?q=%s&output=json&exclude=expired" % (CRT_SH, urllib.parse.quote(domain))
    entries, status = None, 0
    for attempt in range(2):  # crt.sh は時間切れになることがあるので、1 回だけやり直す
        if attempt:
            time.sleep(pause)
        status, body, err = get(url, timeout=timeout, limit=64 * 1024 * 1024)
        data = load_json(body) if not err and status == 200 else None
        if isinstance(data, list):
            entries = data
            break
    if entries is None:
        result["error"] = "%s。時間をおいて、もう一度試してください" % (
            "crt.sh が答えを返しませんでした（HTTP %d）" % status if status else "crt.sh から返事がありませんでした")
        return result
    result["names"], issuers = summarize_ct(domain, entries)
    deadline = time.monotonic() + budget
    for i, info in enumerate(issuers):
        # 認証局ごとに証明書を 1 枚取ってきて、付いている署名から認証局の鍵を推定する。
        pem = fetch_ct_cert(info["sample_ids"], get, min(pause, 1), deadline) if i < CT_ISSUERS_MAX else None
        cert = describe_cert(openssl, pem) if pem else None
        key = issuer_key_from_signature(cert["sig_alg"]) if cert else None
        result["issuers"].append({"name": info["name"], "certs": info["certs"],
                                  "key": key_label(key) if cert else "調べられなかった",
                                  "p256": is_p256(key), "inferred": key is not None})
    return result


CA_TEXT = {"hit": "当てはまる", "clear": "当てはまらない", "unknown": "わからない"}


def kex_text(site, tool):
    kex = site["kex"]
    if not kex:
        return "わからない"
    if kex["pq"] or tool["can_pq"]:
        return kex["name"]
    return "%s（この openssl では新しい方式を調べられない）" % kex["name"]


def label(text, indent=2):
    """行の見出しを、全角を 2 文字ぶんと数えて、ほかの行と同じ幅にそろえる。"""
    width = sum(2 if unicodedata.east_asian_width(c) in "WF" else 1 for c in text)
    return " " * indent + text + " " * max(2, 22 - width)


def host_text(site):
    return site["host"] if site["port"] == 443 else "%s:%d" % (site["host"], site["port"])


def tls_parts(site, tool):
    """Web ではない TLS の相手（メールのサーバーなど）の結果を、項目ごとの文にする。

    日付が決まっているのは Web の証明書だけなので、P-256 や従来の鍵交換には「期限は決まっていない」と添える。
    """
    v = site["verdict"]
    issuer = site["issuer"] or {"name": "わからない", "key": "わからない", "inferred": False}
    ca = "%s（鍵は %s" % (issuer["name"], issuer["key"])
    if issuer["inferred"]:
        ca += "。署名から推定"
    if v["ca"] == "hit":
        if issuer["name"] not in site["p256_cas"]:
            ca += "。上位の認証局（%s）の鍵が P-256" % "、".join(site["p256_cas"])
        ca += "。期限は決まっていない"
    return {
        "ca": ca + "）",
        "leaf": site["leaf"]["key"] + ("（期限は決まっていない）" if v["leaf"] == "advise" else ""),
        "kex": kex_text(site, tool) + ("（従来の方式。期限は決まっていない）" if v["kex"] == "advise" else ""),
        "not_after": site["leaf"]["not_after"][:10] or "わからない",
    }


def tls_lines(site, tool, indent):
    if site["error"]:
        return [" " * indent + "確かめられませんでした（%s）" % site["error"]]
    p = tls_parts(site, tool)
    return [label("証明書を出した認証局", indent) + p["ca"],
            label("サーバー証明書の鍵", indent) + p["leaf"],
            label("鍵交換", indent) + p["kex"],
            label("証明書の有効期限", indent) + p["not_after"]]


def dnssec_text(d):
    if d["error"]:
        return "わからない（%s）" % d["error"]
    if not d["signed"]:
        return "使っていない"
    parts = ["%s%s は %s" % ("上位の " if i else "", z["zone"], z["label"]) for i, z in enumerate(d["zones"])]
    text = "、".join(parts) or "使っている（方式はわからない）"
    if any(z["p256"] for z in d["zones"]):
        text += "。P-256 の署名に、期限は決まっていない"
    return text


def caa_text(c):
    if c["error"]:
        return "わからない（%s）" % c["error"]

    def values(items):
        return "、".join("発行を許していない" if v in ("", ";") else v for v in items)

    parts = []
    if c["issue"]:
        parts.append(values(c["issue"]))
    if c["issuewild"] and c["issuewild"] != c["issue"]:  # 同じ指定なら、くり返さない
        parts.append("ワイルドカードの証明書は %s" % values(c["issuewild"]))
    if not parts:
        return "指定なし"
    return "%s（%s の指定）" % ("。".join(parts), c["name"])


def https_record_text(h):
    if h["error"]:
        return "わからない（%s）" % h["error"]
    if not h["present"]:
        return "なし"
    if h["h3"]:
        return "HTTP/3 を案内している（alpn=%s）" % ",".join(h["alpn"])
    return "あり（HTTP/3 の案内はない）"


HTTP3_TEXT = {
    "pq": "X25519MLKEM768",
    "classical": "従来の方式だけ（X25519MLKEM768 ではつながらない。期限は決まっていない）",
    "none": "HTTP/3 では返事がない",
    "failed": "HTTP/3 ではつながらなかった",
    "untested": "調べられない（この openssl は、HTTP/3 か新しい鍵交換に対応していない）",
}


def keys_text(k):
    if k["error"]:
        return "確かめられませんでした（%s）" % k["error"]
    if not k["found"]:
        return "見つかりませんでした"
    parts = []
    for src in k["sources"]:
        counts = {}
        for key in src["keys"]:
            counts[key["label"]] = counts.get(key["label"], 0) + 1
        kinds = "、".join("%s%sが %d 本" % (name, " " if name[-1:].isascii() else "", n)
                         for name, n in counts.items())
        parts.append("%s（%s）" % (kinds, src["url"]))
    text = "。".join(parts)
    if k["p256"]:
        text += "。P-256 の鍵に、期限は決まっていない"
    return text


def ssh_texts(s):
    """SSH の結果を、鍵交換の文と、サーバーの鍵の文にする。"""
    if s["error"]:
        return "確かめられませんでした（%s）" % s["error"], ""
    if s["pq_kex"]:
        kex = "耐量子暗号との組み合わせを申し出ている（%s）" % "、".join(s["pq_kex"])
    else:
        kex = "従来の方式だけを申し出ている（期限は決まっていない）"
    keys = "、".join(k + "（P-256。期限は決まっていない）" if "nistp256" in k else k for k in s["hostkey"])
    return kex, keys or "わからない"


def mail_head(m):
    if m["error"]:
        return m["error"]
    if m.get("same_as"):
        return "%s あてのメール（%s のところに出した）" % (m["domain"], m["same_as"])
    done = len(m["servers"])
    if m["total"] > done:
        return "%s あてのメール（サーバーは %d つ。優先度の高い %d つを確かめた）" % (m["domain"], m["total"], done)
    return "%s あてのメール（サーバーは %d つ）" % (m["domain"], m["total"])


def extra_lines(s, tool):
    """ほかの経路の結果を、サイトの下に続ける行にする。"""
    lines = []
    if "dns" in s:
        lines.append(label("DNSSEC の署名") + dnssec_text(s["dns"]["dnssec"]))
        lines.append(label("CAA の指定") + caa_text(s["dns"]["caa"]))
        lines.append(label("HTTPS レコード") + https_record_text(s["dns"]["https"]))
    if "http3" in s:
        lines.append(label("HTTP/3 の鍵交換") + HTTP3_TEXT[s["http3"]["status"]])
    if "keys" in s:
        lines.append(label("公開している署名用の鍵") + keys_text(s["keys"]))
    if "ssh" in s:
        kex, keys = ssh_texts(s["ssh"])
        lines.append(label("SSH の鍵交換") + kex)
        if keys:
            lines.append(label("SSH のサーバーの鍵") + keys)
    if "mail" in s:
        lines.append(label("メールを受けるサーバー") + mail_head(s["mail"]))
        for server in s["mail"]["servers"]:
            lines.append("    %s" % server["host"])
            lines.extend(tls_lines(server, tool, 6))
    return lines


def footnotes(report):
    """ほかの経路を調べたときに、結果の最後に添える説明。"""
    routes = report.get("routes") or []
    if not routes:
        return []
    notes = ["日付が決まっているのは、Web の証明書を出した認証局の鍵が P-256 の場合だけです。"
             "ほかの場所の P-256 と、従来の方式の鍵交換には、期限が決まっていません。"]
    if "ssh" in routes:
        notes.append("SSH の一覧は、サーバーが申し出ている方式です。実際にどれを使うかは、つなぐ側との組み合わせで決まります。")
    if "dns" in routes or "mail" in routes:
        notes.append("DNS は %s に問い合わせました。" % report["doh"])
    return notes


def print_text(report, tool):
    for s in report["sites"]:
        print(host_text(s))
        if s["error"] or s.get("starttls"):
            for line in tls_lines(s, tool, 2) + extra_lines(s, tool):
                print(line)
            print()
            continue
        v = s["verdict"]
        issuer = s["issuer"] or {"name": "わからない", "key": "わからない", "inferred": False}
        ca_note = {
            "hit": "当てはまる。証明書がこのままなら、2027年3月15日から Chrome で警告画面が出る",
            "clear": "当てはまらない",
            "unknown": "わからない",
        }[v["ca"]]
        if v["ca"] == "hit" and issuer["name"] not in s["p256_cas"]:
            ca_note += "（P-256 の鍵を使っているのは上位の認証局：%s）" % "、".join(s["p256_cas"])
        print("  証明書を出した認証局  %s（鍵は %s%s）" % (
            issuer["name"], issuer["key"], "。署名から推定" if issuer["inferred"] else ""))
        print("  2027年3月15日の変更   %s" % ca_note)
        print("  サーバー証明書の鍵    %s%s" % (
            s["leaf"]["key"], "（期限なし。Chrome は移すことを強く勧めている）" if v["leaf"] == "advise" else ""))
        print("  鍵交換                %s%s" % (
            kex_text(s, tool), "（期限なし。Chrome と Mozilla は X25519MLKEM768 を勧めている）" if v["kex"] == "advise" else ""))
        print("  証明書の有効期限      %s" % (s["leaf"]["not_after"][:10] or "わからない"))
        for line in extra_lines(s, tool):
            print(line)
        print()
    print("使ったもの：%s" % report["tool"])
    if not tool["can_pq"]:
        print("この openssl は新しい鍵交換（X25519MLKEM768）を申し出ないので、鍵交換の対応は判定していません。"
              "OpenSSL 3.5 以上で調べ直してください。")
    for note in footnotes(report):
        print(note)


def md(text):
    """表のセルに入れる文字から、列の区切りと改行を外す。"""
    return str(text).replace("|", "\\|").replace("\n", " ")


def print_extra_markdown(report, tool):
    """ほかの経路の結果を、経路ごとの小さな表で出す。"""
    sites = report["sites"]
    if any("dns" in s for s in sites):
        print("\nDNS\n")
        print("| サイト | DNSSEC の署名 | CAA の指定 | HTTPS レコード |")
        print("| --- | --- | --- | --- |")
        for s in sites:
            if "dns" in s:
                d = s["dns"]
                print("| %s | %s | %s | %s |" % (s["host"], md(dnssec_text(d["dnssec"])), md(caa_text(d["caa"])),
                                                 md(https_record_text(d["https"]))))
    if any("http3" in s for s in sites):
        print("\nHTTP/3\n")
        print("| サイト | HTTP/3 の鍵交換 |")
        print("| --- | --- |")
        for s in sites:
            if "http3" in s:
                print("| %s | %s |" % (s["host"], HTTP3_TEXT[s["http3"]["status"]]))
    if any("keys" in s for s in sites):
        print("\n公開している署名用の鍵\n")
        print("| サイト | 公開している署名用の鍵 |")
        print("| --- | --- |")
        for s in sites:
            if "keys" in s:
                print("| %s | %s |" % (s["host"], md(keys_text(s["keys"]))))
    if any("ssh" in s for s in sites):
        print("\nSSH\n")
        print("| サイト | SSH の鍵交換 | SSH のサーバーの鍵 |")
        print("| --- | --- | --- |")
        for s in sites:
            if "ssh" in s:
                print("| %s | %s | %s |" % ((s["host"],) + tuple(md(t) for t in ssh_texts(s["ssh"]))))
    if any("mail" in s for s in sites):
        print("\nメール\n")
        print("| サイト | メールを受けるサーバー | 証明書を出した認証局 | サーバー証明書の鍵 | 鍵交換 |")
        print("| --- | --- | --- | --- | --- |")
        for s in sites:
            if "mail" not in s:
                continue
            m = s["mail"]
            if not m["servers"]:
                print("| %s | %s | | | |" % (s["host"], md(mail_head(m))))
            for server in m["servers"]:
                if server["error"]:
                    print("| %s | %s | 確かめられませんでした（%s） | | |" % (s["host"], server["host"], server["error"]))
                else:
                    p = tls_parts(server, tool)
                    print("| %s | %s | %s | %s | %s |" % (s["host"], server["host"], md(p["ca"]), md(p["leaf"]),
                                                          md(p["kex"])))


def print_markdown(report, tool):
    print("| サイト | 証明書を出した認証局 | その認証局の鍵 | サーバー証明書の鍵 | 鍵交換 | 2027年3月15日の変更 |")
    print("| --- | --- | --- | --- | --- | --- |")
    for s in report["sites"]:
        if s["error"]:
            print("| %s | 確かめられませんでした（%s） | | | | |" % (s["host"], s["error"]))
            continue
        issuer = s["issuer"] or {"name": "わからない", "key": "わからない"}
        print("| %s | %s | %s | %s | %s | %s |" % (
            s["host"], issuer["name"], issuer["key"], s["leaf"]["key"], kex_text(s, tool),
            "Web の証明書ではない" if s.get("starttls") else CA_TEXT[s["verdict"]["ca"]]))
    print_extra_markdown(report, tool)
    print("\n確かめた日時：%s　使ったもの：%s" % (report["checked_at"], report["tool"]))
    for note in footnotes(report):
        print("\n%s" % note)


def print_ct_text(report):
    for c in report["ct"]:
        print("%s の証明書の発行記録（crt.sh にある、有効期限内の証明書）" % c["domain"])
        if c["error"]:
            print("  確かめられませんでした（%s）\n" % c["error"])
            continue
        if not c["names"]:
            print("  見つかりませんでした\n")
            continue
        print("  名前と、証明書を出した認証局")
        for n in c["names"]:
            print("    %s  %s" % (n["name"], "、".join(n["issuers"])))
        print("  認証局の鍵（証明書に付いた署名から推定）")
        for i in c["issuers"]:
            print("    %s  %s%s  %d 枚" % (i["name"], i["key"], "（期限は決まっていない）" if i["p256"] else "", i["certs"]))
        print()
    print("使ったもの：%s、crt.sh" % report["tool"])
    print("ここに出るのは発行の記録です。いまサーバーに入っている証明書は、名前を 1 つずつ渡して確かめてください。")
    if any(i["key"] == "調べられなかった" for c in report["ct"] for i in c["issuers"]):
        print("「調べられなかった」は、crt.sh が証明書を返さなかった認証局です。時間をおいて、もう一度試してください。")


def print_ct_markdown(report):
    for c in report["ct"]:
        print("%s の証明書の発行記録（crt.sh にある、有効期限内の証明書）\n" % c["domain"])
        if c["error"] or not c["names"]:
            print("%s\n" % ("確かめられませんでした（%s）" % c["error"] if c["error"] else "見つかりませんでした"))
            continue
        print("| 名前 | 証明書を出した認証局 |")
        print("| --- | --- |")
        for n in c["names"]:
            print("| %s | %s |" % (md(n["name"]).replace("*", "\\*"), md("、".join(n["issuers"]))))
        print("\n| 認証局 | 鍵（署名から推定） | 枚数 |")
        print("| --- | --- | --- |")
        for i in c["issuers"]:
            print("| %s | %s | %d |" % (md(i["name"]), i["key"], i["certs"]))
        print()
    print("確かめた日時：%s　使ったもの：%s、crt.sh" % (report["checked_at"], report["tool"]))


def print_ct_names(report):
    """名前だけを 1 行に 1 つ出す。ワイルドカードの名前は、つなぐ相手にならないので # を付ける。"""
    for c in report["ct"]:
        for n in c["names"]:
            print(("# %s" if n["name"].startswith("*.") else "%s") % n["name"])


def read_hosts(args):
    items = list(args.hosts)
    if args.file:
        with open(args.file, encoding="utf-8") as f:
            for line in f:
                line = line.split("#")[0].strip()
                if line:
                    items.append(line)
    return items


def save_report(report, path):
    if path:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(report, f, ensure_ascii=False, indent=2)
            f.write("\n")


def main():
    ap = argparse.ArgumentParser(
        description="サイトの証明書と鍵交換を調べて、日付の決まった変更（Chrome が 2027年3月15日から、"
                    "P-256 の鍵を使う認証局を信頼しない予定）に当てはまるかを出す")
    ap.add_argument("hosts", nargs="*", help="サイトのアドレス（example.com や https://example.com/ の形）")
    ap.add_argument("-f", "--file", help="サイトのアドレスを 1 行に 1 つ書いたファイル（# より後ろは読まない）")
    ap.add_argument("--json", action="store_true", help="JSON で出す")
    ap.add_argument("--markdown", action="store_true", help="Markdown の表で出す")
    ap.add_argument("--save-json", metavar="PATH", help="画面に出すのとは別に、JSON をファイルに保存する")
    ap.add_argument("--openssl", default="openssl", help="使う openssl コマンド（既定は openssl）")
    ap.add_argument("--timeout", type=int, default=20, help="1 サイトあたりの待ち時間（秒）")
    ap.add_argument("--strict", action="store_true", help="当てはまるサイトが 1 つでもあれば、終了コードを 2 にする")
    more = ap.add_argument_group("Web の証明書のほかの経路（どれにも、日付の決まった期限はない）")
    more.add_argument("--dns", action="store_true", help="DNSSEC の署名の方式、CAA の指定、HTTPS レコードを調べる")
    more.add_argument("--mail", action="store_true", help="メールを受けるサーバー（MX）の証明書と鍵交換を、25番ポートで調べる")
    more.add_argument("--ssh", action="store_true", help="SSH のサーバーが申し出ている鍵交換と、サーバーの鍵を調べる")
    more.add_argument("--http3", action="store_true", help="HTTP/3 の鍵交換を調べる（OpenSSL 3.5 以上が要る）")
    more.add_argument("--keys", action="store_true", help="サイトが公開している署名用の鍵（JWKS）を調べる")
    more.add_argument("--all", action="store_true", help="--dns --mail --ssh --http3 --keys をまとめて指定する")
    more.add_argument("--starttls", choices=sorted(STARTTLS_PORTS),
                      help="渡したアドレスを、メールのサーバーとして STARTTLS でつないで調べる")
    more.add_argument("--ssh-port", type=int, default=22, metavar="PORT", help="SSH のポート（既定は 22）")
    more.add_argument("--doh", default=DOH_DEFAULT, metavar="URL",
                      help="DNS を引くのに使う DNS over HTTPS のサーバー（既定は %s）" % DOH_DEFAULT)
    more.add_argument("--ct", action="store_true",
                      help="渡したドメインの証明書の発行記録（CT ログ）を crt.sh で引いて、名前と認証局を一覧にする")
    more.add_argument("--names-only", action="store_true", help="--ct のときに、見つかった名前だけを 1 行に 1 つ出す")
    args = ap.parse_args()

    if args.all:
        args.dns = args.mail = args.ssh = args.http3 = args.keys = True
    routes = [r for r in ("dns", "mail", "ssh", "http3", "keys", "starttls") if getattr(args, r)]
    if args.names_only and not args.ct:
        ap.error("--names-only は --ct と一緒に使います")
    if args.ct and routes:
        ap.error("--ct は、ほかの経路の指定と一緒には使えません")
    if not args.doh.lower().startswith("https://"):
        ap.error("--doh には https:// で始まる URL を渡してください")
    if not 0 < args.ssh_port < 65536:
        ap.error("--ssh-port には 1 から 65535 の数を渡してください")

    items = read_hosts(args)
    if not items and not args.file:
        ap.error("サイトのアドレスを渡してください")
    if not shutil.which(args.openssl):
        sys.exit("openssl コマンドが見つかりません: %s" % args.openssl)

    tool = tool_info(args.openssl)
    report = {
        "checked_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "tool": tool["label"],
        "tool_can_pq": tool["can_pq"],
        "chrome_date": CHROME_DATE,
        "sites": [],
    }

    if args.ct:
        report["ct"] = []
        for item in items:
            domain, _ = parse_host(item)
            if domain:
                report["ct"].append(check_ct(args.openssl, domain, timeout=max(args.timeout, 60)))
            else:
                report["ct"].append({"domain": item, "names": [], "issuers": [], "error": "アドレスとして読めませんでした"})
        save_report(report, args.save_json)
        if args.json:
            json.dump(report, sys.stdout, ensure_ascii=False, indent=2)
            print()
        elif args.names_only:
            print_ct_names(report)
            for c in report["ct"]:
                if c["error"]:
                    print("%s：%s" % (c["domain"], c["error"]), file=sys.stderr)
        elif args.markdown:
            print_ct_markdown(report)
        else:
            print_ct_text(report)
        if any(c["error"] for c in report["ct"]):
            sys.exit(1)
        return

    short = max(1, min(args.timeout, 8))  # DNS、SSH、HTTP/3、署名用の鍵は、短い待ち時間で切る

    def query(name, rtype, do=False):
        return doh_query(args.doh, name, rtype, do, short)

    sites, mail_seen = report["sites"], {}
    for item in items:
        host, port = parse_host(item, STARTTLS_PORTS[args.starttls] if args.starttls else 443)
        if not host:
            sites.append(empty_site(item, 443, "アドレスとして読めませんでした"))
            continue
        site = check_site(args.openssl, tool, host, port, args.timeout, starttls=args.starttls)
        web_port = 443 if args.starttls else port
        if args.dns:
            site["dns"] = check_dns(query, host)
        if args.http3:
            site["http3"] = check_http3(args.openssl, tool, host, web_port, short)
        if args.keys:
            site["keys"] = check_keys(host, web_port, short)
        if args.ssh:
            site["ssh"] = check_ssh(host, args.ssh_port, short)
        if args.mail:
            mail = check_mail(args.openssl, tool, query, host, args.timeout, seen=mail_seen)
            site["mail"] = mail
        sites.append(site)

    if routes:
        report["routes"] = routes
        if args.dns or args.mail:
            report["doh"] = args.doh
    save_report(report, args.save_json)
    if args.json:
        json.dump(report, sys.stdout, ensure_ascii=False, indent=2)
        print()
    elif args.markdown:
        print_markdown(report, tool)
    else:
        print_text(report, tool)

    # 終了コードを 2 にするのは、日付の決まった変更（Web の証明書）に当てはまるときだけ。
    if args.strict and any(s["verdict"]["ca"] == "hit" and not s.get("starttls") for s in sites):
        sys.exit(2)


if __name__ == "__main__":
    main()
