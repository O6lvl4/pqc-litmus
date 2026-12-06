#!/usr/bin/env python3
"""サイトの証明書と鍵交換を openssl で調べて、Chrome の変更に当てはまるかを出す。

使い方:
  pqc_litmus.py example.com www.example.co.jp
  pqc_litmus.py -f domains.txt --markdown
  pqc_litmus.py -f domains.txt --markdown --save-json docs/report.json

Python の標準ライブラリと openssl コマンドだけを使う。
鍵交換（X25519MLKEM768）まで調べるには、OpenSSL 3.5 以上が要る。
"""
import argparse
import datetime
import json
import re
import shutil
import subprocess
import sys

CHROME_DATE = "2027-03-15"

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


def parse_host(text):
    """入力からホスト名とポートを取り出す。openssl に渡すので、使える文字を絞る。"""
    s = text.strip().lower()
    s = re.sub(r"^[a-z][a-z0-9+.-]*://", "", s)
    s = s.split("/")[0].split("?")[0]
    port = 443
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


def fetch_site(openssl, host, port, timeout, connect_to=None):
    """サイトにつないで、openssl s_client の出力を返す。

    connect_to に IP アドレスを渡すと、名前を引き直さずにそのアドレスへつなぐ（SNI は host のまま）。
    """
    target = connect_to or host
    if ":" in target:  # IPv6
        target = "[%s]" % target
    code, out, _ = run(
        [openssl, "s_client", "-connect", "%s:%d" % (target, port), "-servername", host, "-showcerts"],
        timeout=timeout)
    return code, out


def check_site(openssl, tool, host, port, timeout, connect_to=None):
    code, out = fetch_site(openssl, host, port, timeout, connect_to)
    return judge_site(openssl, tool, host, port, code, out)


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


CA_TEXT = {"hit": "当てはまる", "clear": "当てはまらない", "unknown": "わからない"}


def kex_text(site, tool):
    kex = site["kex"]
    if not kex:
        return "わからない"
    if kex["pq"] or tool["can_pq"]:
        return kex["name"]
    return "%s（この openssl では新しい方式を調べられない）" % kex["name"]


def print_text(report, tool):
    for s in report["sites"]:
        print(s["host"] if s["port"] == 443 else "%s:%d" % (s["host"], s["port"]))
        if s["error"]:
            print("  確かめられませんでした（%s）\n" % s["error"])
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
        print("  証明書の有効期限      %s\n" % (s["leaf"]["not_after"][:10] or "わからない"))
    print("使ったもの：%s" % report["tool"])
    if not tool["can_pq"]:
        print("この openssl は新しい鍵交換（X25519MLKEM768）を申し出ないので、鍵交換の対応は判定していません。"
              "OpenSSL 3.5 以上で調べ直してください。")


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
            CA_TEXT[s["verdict"]["ca"]]))
    print("\n確かめた日時：%s　使ったもの：%s" % (report["checked_at"], report["tool"]))


def read_hosts(args):
    items = list(args.hosts)
    if args.file:
        with open(args.file, encoding="utf-8") as f:
            for line in f:
                line = line.split("#")[0].strip()
                if line:
                    items.append(line)
    return items


def main():
    ap = argparse.ArgumentParser(description="サイトの証明書と鍵交換を調べて、Chrome の 2027年3月15日の変更に当てはまるかを出す")
    ap.add_argument("hosts", nargs="*", help="サイトのアドレス（example.com や https://example.com/ の形）")
    ap.add_argument("-f", "--file", help="サイトのアドレスを 1 行に 1 つ書いたファイル（# より後ろは読まない）")
    ap.add_argument("--json", action="store_true", help="JSON で出す")
    ap.add_argument("--markdown", action="store_true", help="Markdown の表で出す")
    ap.add_argument("--save-json", metavar="PATH", help="画面に出すのとは別に、JSON をファイルに保存する")
    ap.add_argument("--openssl", default="openssl", help="使う openssl コマンド（既定は openssl）")
    ap.add_argument("--timeout", type=int, default=20, help="1 サイトあたりの待ち時間（秒）")
    ap.add_argument("--strict", action="store_true", help="当てはまるサイトが 1 つでもあれば、終了コードを 2 にする")
    args = ap.parse_args()

    items = read_hosts(args)
    if not items and not args.file:
        ap.error("サイトのアドレスを渡してください")
    if not shutil.which(args.openssl):
        sys.exit("openssl コマンドが見つかりません: %s" % args.openssl)

    tool = tool_info(args.openssl)
    sites = []
    for item in items:
        host, port = parse_host(item)
        if not host:
            sites.append({"host": item, "port": 443, "error": "アドレスとして読めませんでした", "tls": "",
                          "issuer": None, "leaf": None, "kex": None, "p256_cas": [], "chain": [],
                          "verdict": {"ca": "unknown", "leaf": "unknown", "kex": "unknown"}})
            continue
        sites.append(check_site(args.openssl, tool, host, port, args.timeout))

    report = {
        "checked_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "tool": tool["label"],
        "tool_can_pq": tool["can_pq"],
        "chrome_date": CHROME_DATE,
        "sites": sites,
    }
    if args.save_json:
        with open(args.save_json, "w", encoding="utf-8") as f:
            json.dump(report, f, ensure_ascii=False, indent=2)
            f.write("\n")
    if args.json:
        json.dump(report, sys.stdout, ensure_ascii=False, indent=2)
        print()
    elif args.markdown:
        print_markdown(report, tool)
    else:
        print_text(report, tool)

    if args.strict and any(s["verdict"]["ca"] == "hit" for s in sites):
        sys.exit(2)


if __name__ == "__main__":
    main()
