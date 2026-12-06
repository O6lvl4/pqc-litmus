"""skills/pqc-litmus/scripts/pqc_litmus.py のテスト。

外へはつながない。DNS や HTTP の答えは、実際に返ってきた形をここに書いて渡している。

  python3 -m unittest tests/test_script.py
"""
import base64
import contextlib
import importlib.util
import io
import pathlib
import shutil
import socket
import struct
import threading
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("pqc_litmus", ROOT / "skills/pqc-litmus/scripts/pqc_litmus.py")
pl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pl)

SAMPLE = (ROOT / "tests/samples/ossl35-example.com.txt").read_text(encoding="utf-8")
OPENSSL = shutil.which("openssl")
TOOL = {"label": "OpenSSL 3.5.9", "can_pq": True}


def rr(name, rtype, data):
    return {"name": name, "type": rtype, "TTL": 300, "data": data}


def fake_dns(table):
    """(名前, 型) ごとの答えを返す、DoH の代わり。表にない問い合わせは、答えが空。"""
    calls = []

    def query(name, rtype, do=False):
        calls.append((name, rtype))
        return table.get((name, rtype), {"Status": 0})

    query.calls = calls
    return query


def output_of(func, *args):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        func(*args)
    return out.getvalue()


class HostTest(unittest.TestCase):
    def test_default_port_follows_the_protocol(self):
        self.assertEqual(pl.parse_host("https://Example.com/path"), ("example.com", 443))
        self.assertEqual(pl.parse_host("smtp.example.com", 25), ("smtp.example.com", 25))
        self.assertEqual(pl.parse_host("smtp.example.com:587", 25), ("smtp.example.com", 587))
        self.assertEqual(pl.parse_host("-oProxyCommand=x"), (None, None))

    def test_label_keeps_the_width_of_the_existing_lines(self):
        self.assertEqual(pl.label("証明書を出した認証局"), "  証明書を出した認証局  ")
        self.assertEqual(pl.label("2027年3月15日の変更"), "  2027年3月15日の変更   ")
        self.assertEqual(pl.label("鍵交換"), "  鍵交換                ")
        self.assertEqual(pl.label("鍵交換", 6), "      鍵交換                ")


class DnssecTest(unittest.TestCase):
    def test_signed_zone_and_its_parents(self):
        query = fake_dns({
            ("www.example.co.jp", "A"): {"Status": 0, "AD": True, "Answer": [
                rr("www.example.co.jp", 1, "192.0.2.1"),
                rr("www.example.co.jp", 46, "A 13 4 300 1796621515 1796441515 34505 example.co.jp. 3+wz=="),
            ]},
            ("example.co.jp", "DNSKEY"): {"Status": 0, "Answer": [
                rr("example.co.jp", 48, "256 3 13 vBLL=="), rr("example.co.jp", 48, "257 3 13 tx8E=="),
            ]},
            # co.jp はゾーンではないので、DNSKEY は返らない（上位の SOA が Authority に入る）
            ("co.jp", "DNSKEY"): {"Status": 0, "Authority": [rr("jp", 6, "z.dns.jp. root.dns.jp. 1 2 3 4 5")]},
            ("jp", "DNSKEY"): {"Status": 0, "Answer": [rr("jp", 48, "257 3 8 AwEA==")]},
        })
        d = pl.check_dnssec(query, "www.example.co.jp")
        self.assertTrue(d["signed"])
        self.assertTrue(d["validated"])
        self.assertEqual([(z["zone"], z["algs"], z["p256"]) for z in d["zones"]],
                         [("example.co.jp", [13], True), ("jp", [8], False)])
        self.assertEqual(pl.dnssec_text(d),
                         "example.co.jp は P-256（方式 13）、上位の jp は RSA（方式 8）。P-256 の署名に、期限は決まっていない")

    def test_other_resolver_writes_names_and_types_differently(self):
        # dns.google は、型を小文字で、名前を末尾の点つきで返す
        query = fake_dns({
            ("example.com", "A"): {"Status": 0, "AD": True, "Answer": [
                rr("example.com.", 1, "192.0.2.1"),
                rr("example.com.", 46, "a 8 2 300 1796621695 1796441695 34505 example.com. 0diZ"),
            ]},
        })
        d = pl.check_dnssec(query, "example.com")
        # DNSKEY を引けなかったゾーンは、答えに付いていた署名の方式を使う
        self.assertEqual([(z["zone"], z["algs"]) for z in d["zones"]], [("example.com", [8])])
        self.assertEqual(pl.dnssec_text(d), "example.com は RSA（方式 8）")

    def test_unsigned_name(self):
        query = fake_dns({("www.github.com", "A"): {"Status": 0, "AD": False, "Answer": [
            rr("www.github.com", 5, "github.com."), rr("github.com", 1, "192.0.2.1")]}})
        d = pl.check_dnssec(query, "www.github.com")
        self.assertIs(d["signed"], False)
        self.assertEqual(pl.dnssec_text(d), "使っていない")

    def test_signature_of_another_name_does_not_count(self):
        # 署名のないゾーンの名前が、署名のあるゾーンの名前を指している
        query = fake_dns({("www.example.com", "A"): {"Status": 0, "Answer": [
            rr("www.example.com", 5, "edge.example.net."),
            rr("edge.example.net", 1, "192.0.2.1"),
            rr("edge.example.net", 46, "A 13 3 300 1 2 3 example.net. sig"),
        ]}})
        self.assertIs(pl.check_dnssec(query, "www.example.com")["signed"], False)

    def test_name_without_address_uses_the_authority_section(self):
        query = fake_dns({("mail.example.com", "A"): {"Status": 0, "Authority": [
            rr("example.com", 6, "ns. host. 1 2 3 4 5"),
            rr("example.com", 46, "SOA 14 2 300 1 2 3 example.com. sig"),
        ]}})
        d = pl.check_dnssec(query, "mail.example.com")
        self.assertTrue(d["signed"])
        self.assertEqual(d["zones"][0]["label"], "P-384（方式 14）")

    def test_missing_name_and_failed_lookup(self):
        gone = fake_dns({("nope.example.invalid", "A"): {"Status": 3, "Authority": [
            rr("", 46, "SOA 8 0 86400 1 2 3 . sig")]}})
        self.assertEqual(pl.check_dnssec(gone, "nope.example.invalid")["error"], "この名前は DNS にありません")
        d = pl.check_dnssec(lambda name, rtype, do=False: None, "example.com")
        self.assertEqual(pl.dnssec_text(d), "わからない（DNS を引けませんでした）")

    def test_unknown_algorithm_is_shown_by_number(self):
        self.assertEqual(pl.dnssec_alg_label(13), "P-256（方式 13）")
        self.assertEqual(pl.dnssec_alg_label(99), "方式 99")
        self.assertIsNone(pl.parse_rrsig("A x 2 300"))
        self.assertIsNone(pl.parse_dnskey_alg("257 3"))


class CaaAndHttpsRecordTest(unittest.TestCase):
    def test_caa_climbs_to_the_parent_but_not_to_the_tld(self):
        query = fake_dns({
            ("www.google.com", "CAA"): {"Status": 0, "Authority": [rr("google.com", 6, "ns1. dns. 1 2 3 4 5")]},
            ("google.com", "CAA"): {"Status": 0, "Answer": [rr("google.com", 257, '0 issue "pki.goog"')]},
        })
        c = pl.check_caa(query, "www.google.com")
        self.assertEqual((c["name"], c["issue"], c["issuewild"]), ("google.com", ["pki.goog"], []))
        self.assertEqual(pl.caa_text(c), "pki.goog（google.com の指定）")

        # 認証局の名前のあとの条件は落とす。ワイルドカードの指定が同じなら、くり返さない。
        same = fake_dns({("example.com", "CAA"): {"Status": 0, "Answer": [
            rr("example.com", 257, '0 issue "pki.goog; cansignhttpexchanges=yes"'),
            rr("example.com", 257, '0 issuewild "pki.goog"')]}})
        c = pl.check_caa(same, "example.com")
        self.assertEqual((c["issue"], c["issuewild"]), (["pki.goog"], ["pki.goog"]))
        self.assertEqual(pl.caa_text(c), "pki.goog（example.com の指定）")

        none = fake_dns({})
        self.assertEqual(pl.caa_text(pl.check_caa(none, "www.example.co.jp")), "指定なし")
        self.assertEqual(none.calls, [("www.example.co.jp", "CAA"), ("example.co.jp", "CAA"), ("co.jp", "CAA")])

    def test_caa_values(self):
        self.assertEqual(pl.parse_caa('0 issuewild "letsencrypt.org; validationmethods=dns-01"'),
                         ("issuewild", "letsencrypt.org; validationmethods=dns-01"))
        self.assertEqual(pl.parse_caa('128 ISSUE ";"'), ("issue", ";"))
        # 型を知らないサーバーが返す 16 進の形
        self.assertEqual(pl.parse_caa("\\# 15 00 05 69 73 73 75 65 70 6b 69 2e 67 6f 6f 67"), ("issue", "pki.goog"))
        self.assertIsNone(pl.parse_caa("garbage"))
        c = {"name": "example.com", "issue": [";"], "issuewild": ["pki.goog"], "error": ""}
        self.assertEqual(pl.caa_text(c), "発行を許していない。ワイルドカードの証明書は pki.goog（example.com の指定）")

    def test_failed_caa_lookup_is_not_reported_as_unset(self):
        c = pl.check_caa(lambda name, rtype, do=False: None, "example.com")
        self.assertEqual(pl.caa_text(c), "わからない（DNS を引けませんでした）")

    def test_https_record(self):
        query = fake_dns({
            ("cloudflare.com", "HTTPS"): {"Status": 0, "Answer": [
                rr("cloudflare.com", 65, "1 . alpn=h3,h2 ipv4hint=104.16.132.229 ipv6hint=2606:4700::6810:84e5")]},
            ("quoted.example", "HTTPS"): {"Status": 0, "Answer": [rr("quoted.example", 65, '1 . alpn="h2"')]},
        })
        h = pl.check_https_record(query, "cloudflare.com")
        self.assertEqual((h["present"], h["alpn"], h["h3"]), (True, ["h3", "h2"], True))
        self.assertEqual(pl.https_record_text(h), "HTTP/3 を案内している（alpn=h3,h2）")
        self.assertEqual(pl.https_record_text(pl.check_https_record(query, "quoted.example")), "あり（HTTP/3 の案内はない）")
        self.assertEqual(pl.https_record_text(pl.check_https_record(query, "example.org")), "なし")


class MailTest(unittest.TestCase):
    def test_zone_apex_ignores_the_zone_a_cname_points_to(self):
        query = fake_dns({
            ("www.github.com", "SOA"): {"Status": 0, "Answer": [
                rr("www.github.com", 5, "github.com."), rr("github.com", 6, "ns. host. 1 2 3 4 5")]},
            ("github.com", "SOA"): {"Status": 0, "Answer": [rr("github.com", 6, "ns. host. 1 2 3 4 5")]},
            ("www.edge.example", "SOA"): {"Status": 0, "Answer": [rr("www.edge.example", 5, "cdn.example.net.")],
                                          "Authority": [rr("example.net", 6, "ns. host. 1 2 3 4 5")]},
            ("edge.example", "SOA"): {"Status": 0, "Answer": [rr("edge.example", 6, "ns. host. 1 2 3 4 5")]},
            ("www.google.com", "SOA"): {"Status": 0, "Authority": [rr("google.com", 6, "ns1. dns. 1 2 3 4 5")]},
            ("www.example.co.jp", "SOA"): {"Status": 3, "Authority": [rr("jp", 6, "z.dns.jp. root. 1 2 3 4 5")]},
        })
        self.assertEqual(pl.zone_apex(query, "www.github.com"), "github.com")
        self.assertEqual(pl.zone_apex(query, "www.edge.example"), "edge.example")
        self.assertEqual(pl.zone_apex(query, "www.google.com"), "google.com")
        self.assertEqual(pl.zone_apex(query, "www.example.co.jp"), "jp")
        self.assertIsNone(pl.zone_apex(lambda name, rtype, do=False: None, "example.com"))

    def test_mx_is_sorted_by_priority(self):
        query = fake_dns({("gmail.com", "MX"): {"Status": 0, "Answer": [
            rr("gmail.com", 15, "10 alt1.gmail-smtp-in.l.google.com."),
            rr("gmail.com", 15, "5 gmail-smtp-in.l.google.com."),
            rr("gmail.com", 15, "broken"),
        ]}})
        self.assertEqual(pl.lookup_mx(query, "gmail.com"),
                         [(5, "gmail-smtp-in.l.google.com"), (10, "alt1.gmail-smtp-in.l.google.com")])
        self.assertIsNone(pl.lookup_mx(lambda name, rtype, do=False: None, "gmail.com"))

    def mail_table(self, mx):
        return {
            ("www.example.com", "SOA"): {"Status": 0, "Authority": [rr("example.com", 6, "ns. host. 1 2 3 4 5")]},
            ("example.com", "SOA"): {"Status": 0, "Answer": [rr("example.com", 6, "ns. host. 1 2 3 4 5")]},
            ("example.com", "MX"): {"Status": 0, "Answer": [rr("example.com", 15, data) for data in mx]},
        }

    def test_blocked_port_25_is_said_plainly(self):
        query = fake_dns(self.mail_table(["10 mx1.example.com.", "20 mx2.example.com.", "30 mx3.example.com.",
                                          "40 mx4.example.com.", "5 -bad-.example.com."]))
        seen = {}
        m = pl.check_mail("openssl", TOOL, query, "www.example.com", 20, connect=lambda *a: False, seen=seen)
        self.assertEqual((m["domain"], m["total"], m["error"]), ("example.com", 5, ""))
        # DNS から来た名前のうち、ホスト名の形でないものは openssl に渡さない
        self.assertEqual([(s["host"], s["priority"], s["error"]) for s in m["servers"]], [
            ("-bad-.example.com", 5, "サーバーの名前を読めませんでした"),
            ("mx1.example.com", 10, pl.MAIL_BLOCKED),
            ("mx2.example.com", 20, pl.MAIL_BLOCKED),
        ])
        self.assertEqual(pl.mail_head(m), "example.com あてのメール（サーバーは 5 つ。優先度の高い 3 つを確かめた）")
        self.assertIn("      確かめられませんでした（つながりませんでした。25番ポートは、家庭や会社の回線では出口でふさがれていることがあります）",
                      pl.extra_lines({"mail": m}, TOOL))

        # 同じドメインのサイトが続いたら、つなぎ直さない
        again = pl.check_mail("openssl", TOOL, query, "example.com", 20, connect=lambda *a: self.fail("again"), seen=seen)
        self.assertEqual(pl.mail_head(again), "example.com あてのメール（www.example.com のところに出した）")

    def test_domains_without_mail(self):
        null_mx = pl.check_mail("openssl", TOOL, fake_dns(self.mail_table(["0 ."])), "example.com", 20)
        self.assertEqual(null_mx["error"], "メールを受けない設定になっています（example.com の MX が「.」）")
        no_mx = pl.check_mail("openssl", TOOL, fake_dns(self.mail_table([])), "example.com", 20)
        self.assertEqual(no_mx["error"], "メールを受けるサーバーが登録されていません（example.com に MX がない）")
        tld = fake_dns({("nope.example.jp", "SOA"): {"Status": 3, "Authority": [rr("jp", 6, "z. root. 1 2 3 4 5")]}})
        self.assertEqual(pl.check_mail("openssl", TOOL, tld, "nope.example.jp", 20)["error"],
                         "メールのドメインを見つけられませんでした")


def kexinit(kex, hostkey, extra=b""):
    """SSH の KEXINIT の中身を作る。"""
    body = bytes([20]) + bytes(16)
    for names in (kex, hostkey):
        text = ",".join(names).encode("ascii")
        body += struct.pack(">I", len(text)) + text
    return body + extra


GITHUB_KEX = ["mlkem768x25519-sha256", "sntrup761x25519-sha512", "curve25519-sha256", "ecdh-sha2-nistp256",
              "kex-strict-s-v00@openssh.com"]
GITHUB_HOSTKEY = ["ssh-ed25519", "ecdsa-sha2-nistp256", "rsa-sha2-512"]


class SshTest(unittest.TestCase):
    def test_kexinit_lists(self):
        kex, hostkey = pl.parse_kexinit(kexinit(GITHUB_KEX, GITHUB_HOSTKEY, extra=b"\x00" * 30))
        s = pl.judge_ssh(kex, hostkey)
        self.assertEqual(s["pq_kex"], ["mlkem768x25519-sha256", "sntrup761x25519-sha512"])
        self.assertNotIn("kex-strict-s-v00@openssh.com", s["kex"])  # 方式ではない目印は外す
        self.assertTrue(s["p256_hostkey"])
        s["error"] = ""
        self.assertEqual(pl.ssh_texts(s), (
            "耐量子暗号との組み合わせを申し出ている（mlkem768x25519-sha256、sntrup761x25519-sha512）",
            "ssh-ed25519、ecdsa-sha2-nistp256（P-256。期限は決まっていない）、rsa-sha2-512"))

    def test_classical_only_server(self):
        s = pl.judge_ssh(["curve25519-sha256", "ecdh-sha2-nistp256"], ["ssh-ed25519"])
        s["error"] = ""
        self.assertEqual(pl.ssh_texts(s), ("従来の方式だけを申し出ている（期限は決まっていない）", "ssh-ed25519"))

    def test_broken_packets_are_refused(self):
        whole = kexinit(GITHUB_KEX, GITHUB_HOSTKEY)
        self.assertIsNone(pl.parse_kexinit(whole[:30]))
        self.assertIsNone(pl.parse_kexinit(bytes([21]) + whole[1:]))
        self.assertIsNone(pl.parse_kexinit(bytes([20]) + bytes(16) + struct.pack(">I", 9999) + b"abc"))

    def serve_once(self, data):
        server = socket.socket()
        server.bind(("127.0.0.1", 0))
        server.listen(1)

        def run():
            conn, _ = server.accept()
            with conn:
                conn.sendall(data)
                conn.recv(256)
            server.close()

        threading.Thread(target=run, daemon=True).start()
        return server.getsockname()[1]

    def test_reads_the_list_from_a_server_without_logging_in(self):
        payload = kexinit(GITHUB_KEX, GITHUB_HOSTKEY)
        padding = 6
        packet = struct.pack(">IB", len(payload) + padding + 1, padding) + payload + bytes(padding)
        port = self.serve_once(b"hello from a jump host\r\nSSH-2.0-test_server\r\n" + packet)
        s = pl.check_ssh("127.0.0.1", port, 5)
        self.assertEqual((s["error"], s["banner"]), ("", "SSH-2.0-test_server"))
        self.assertEqual(s["pq_kex"], ["mlkem768x25519-sha256", "sntrup761x25519-sha512"])

    def test_something_else_on_the_port(self):
        port = self.serve_once(b"220 mail.example.com ESMTP\r\n" * 30)
        self.assertEqual(pl.check_ssh("127.0.0.1", port, 5)["error"], "SSH のサーバーの返事ではありませんでした")
        port = self.serve_once(b"SSH-2.0-test_server\r\n" + struct.pack(">IB", 12, 4) + bytes([21]) + bytes(10))
        self.assertEqual(pl.check_ssh("127.0.0.1", port, 5)["error"], "SSH のサーバーの返事ではありませんでした")
        closed = socket.socket()
        closed.bind(("127.0.0.1", 0))
        port = closed.getsockname()[1]
        closed.close()
        self.assertEqual(pl.check_ssh("127.0.0.1", port, 2)["error"], "つながりませんでした")


QUIC_OK = "New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\nProtocol: QUICv1\nALPN protocol: h3\n"
QUIC_REFUSED = "New, (NONE), Cipher is (NONE)\nProtocol: QUICv1\nNo ALPN negotiated\n"


class Http3Test(unittest.TestCase):
    def status(self, answers, tool=TOOL):
        """answers は、申し出た鍵交換ごとの（終了コード、出力、エラー出力）。"""
        calls = []

        def fake_run(cmd, data=b"", timeout=20):
            groups = cmd[cmd.index("-groups") + 1]
            calls.append(groups)
            return answers[groups]

        with mock.patch.object(pl, "run", fake_run):
            return pl.check_http3("openssl", tool, "example.com", 443)["status"], calls

    def test_post_quantum_group_connects(self):
        self.assertEqual(self.status({"X25519MLKEM768": (0, QUIC_OK, "")}), ("pq", ["X25519MLKEM768"]))

    def test_classical_only(self):
        status, calls = self.status({"X25519MLKEM768": (1, QUIC_REFUSED, "error"),
                                     "X25519:P-256:P-384": (0, QUIC_OK, "")})
        self.assertEqual((status, calls), ("classical", ["X25519MLKEM768", "X25519:P-256:P-384"]))

    def test_no_answer_and_refused(self):
        timeout = (124, "", "時間切れ")
        self.assertEqual(self.status({"X25519MLKEM768": timeout, "X25519:P-256:P-384": timeout})[0], "none")
        refused = (1, QUIC_REFUSED, "error")
        self.assertEqual(self.status({"X25519MLKEM768": refused, "X25519:P-256:P-384": refused})[0], "failed")

    def test_tools_that_cannot_check(self):
        self.assertEqual(self.status({}, {"label": "LibreSSL 3.3.6", "can_pq": False}), ("untested", []))
        no_quic = (1, "", "s_client: Unknown option: -quic")
        self.assertEqual(self.status({"X25519MLKEM768": no_quic}), ("untested", ["X25519MLKEM768"]))
        self.assertEqual(set(pl.HTTP3_TEXT), {"pq", "classical", "none", "failed", "untested"})


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


JWKS = {"keys": [
    {"kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig", "kid": "a", "x": "x", "y": "y"},
    {"kty": "EC", "crv": "P-256", "use": "sig", "kid": "b", "x": "x", "y": "y"},
    {"kty": "RSA", "alg": "RS256", "use": "sig", "kid": "c", "n": b64(b"\xc3" + bytes(255)), "e": "AQAB"},
    {"kty": "OKP", "crv": "Ed25519", "kid": "d", "x": "x"},
    "not a key",
]}


def fake_web(pages):
    """URL ごとの（HTTP の状態、本文）を返す、http_get の代わり。"""
    calls = []

    def get(url, timeout=8, **kwargs):
        calls.append(url)
        if url not in pages:
            return 404, b"", "HTTP 404"
        status, body = pages[url]
        if not isinstance(body, bytes):
            body = pl.json.dumps(body).encode("utf-8")
        return status, body, "" if status == 200 else "HTTP %d" % status

    get.calls = calls
    return get


class KeysTest(unittest.TestCase):
    def test_key_kinds(self):
        keys = pl.parse_jwks(JWKS)
        self.assertEqual([k["label"] for k in keys], ["P-256", "P-256", "RSA 2048 ビット", "Ed25519"])
        self.assertEqual([k["p256"] for k in keys], [True, True, False, False])
        self.assertIsNone(pl.parse_jwks({"issuer": "x"}))
        self.assertIsNone(pl.parse_jwks(["keys"]))

    def test_follows_jwks_uri_of_the_openid_configuration(self):
        get = fake_web({
            "https://login.example.com/.well-known/openid-configuration": (200, {
                "jwks_uri": "https://keys.example.net/certs", "id_token_signing_alg_values_supported": ["ES256"]}),
            "https://keys.example.net/certs": (200, JWKS),
        })
        k = pl.check_keys("login.example.com", get=get)
        self.assertEqual((k["found"], k["p256"], k["signing_algs"], k["error"]), (True, True, ["ES256"], ""))
        self.assertEqual(get.calls, ["https://login.example.com/.well-known/openid-configuration",
                                     "https://keys.example.net/certs",
                                     "https://login.example.com/.well-known/jwks.json"])
        self.assertEqual(pl.keys_text(k), "P-256 が 2 本、RSA 2048 ビットが 1 本、Ed25519 が 1 本（https://keys.example.net/certs）"
                                          "。P-256 の鍵に、期限は決まっていない")

    def test_plain_http_jwks_uri_is_not_followed(self):
        get = fake_web({"https://login.example.com/.well-known/openid-configuration": (
            200, {"jwks_uri": "http://keys.example.net/certs"})})
        pl.check_keys("login.example.com", get=get)
        self.assertNotIn("http://keys.example.net/certs", get.calls)

    def test_site_without_published_keys_is_not_an_error(self):
        # どの場所にも HTML を返すサイト
        get = fake_web({"https://example.com/.well-known/openid-configuration": (200, b"<!doctype html>"),
                        "https://example.com/.well-known/jwks.json": (200, b"<!doctype html>")})
        k = pl.check_keys("example.com", get=get)
        self.assertEqual((k["found"], k["error"]), (False, ""))
        self.assertEqual(pl.keys_text(k), "見つかりませんでした")
        self.assertEqual(pl.keys_text(pl.check_keys("example.com", get=fake_web({}))), "見つかりませんでした")

    def test_unreachable_site_and_other_port(self):
        calls = []

        def get(url, timeout=8, **kwargs):
            calls.append(url)
            return 0, b"", "つながりませんでした"

        self.assertEqual(pl.keys_text(pl.check_keys("example.com", 8443, get=get)), "確かめられませんでした（つながりませんでした）")
        self.assertEqual(calls[0], "https://example.com:8443/.well-known/openid-configuration")

    def test_redirects_to_plain_http_are_not_followed(self):
        handler = pl._HttpsOnly()
        req = pl.urllib.request.Request("https://example.com/.well-known/jwks.json")
        self.assertIsNone(handler.redirect_request(req, None, 302, "Found", {}, "http://example.com/"))
        self.assertIsNotNone(handler.redirect_request(req, None, 302, "Found", {}, "https://www.example.com/x"))
        self.assertEqual(pl.http_get("http://example.com/")[2], "https ではない")


CT_ENTRIES = [
    {"issuer_ca_id": 1, "issuer_name": "C=US, O=Let's Encrypt, CN=E7", "common_name": "example.co.jp",
     "name_value": "example.co.jp\n*.example.co.jp", "id": 100, "serial_number": "0a"},
    # 同じ証明書の、発行の前の記録
    {"issuer_ca_id": 1, "issuer_name": "C=US, O=Let's Encrypt, CN=E7", "common_name": "example.co.jp",
     "name_value": "example.co.jp\n*.example.co.jp", "id": 99, "serial_number": "0a"},
    {"issuer_ca_id": 2, "issuer_name": "C=US, O=Let's Encrypt, CN=R12", "common_name": "www.example.co.jp",
     "name_value": "WWW.example.co.jp\nadmin@example.co.jp\nother.example.net", "id": 50, "serial_number": "0b"},
    {"issuer_ca_id": 2, "issuer_name": "C=US, O=Let's Encrypt, CN=R12", "common_name": "example.co.jp",
     "name_value": "example.co.jp", "id": 51, "serial_number": "0c"},
    "junk",
]


class CtTest(unittest.TestCase):
    def test_names_and_issuers(self):
        names, issuers = pl.summarize_ct("example.co.jp", CT_ENTRIES)
        self.assertEqual(names, [
            {"name": "example.co.jp", "issuers": ["E7", "R12"]},
            {"name": "www.example.co.jp", "issuers": ["R12"]},
            {"name": "*.example.co.jp", "issuers": ["E7"]},
        ])
        self.assertEqual(issuers, [{"name": "R12", "certs": 2, "sample_ids": [51, 50]},
                                   {"name": "E7", "certs": 1, "sample_ids": [100, 99]}])

    def test_no_answer_is_said_plainly(self):
        calls = []

        def down(url, timeout=8, **kwargs):
            calls.append(url)
            return 502, b"", "HTTP 502"

        c = pl.check_ct("openssl", "example.co.jp", get=down, pause=0)
        self.assertEqual(calls, ["https://crt.sh/?q=example.co.jp&output=json&exclude=expired"] * 2)  # 1 回だけやり直す
        self.assertEqual(c["error"], "crt.sh が答えを返しませんでした（HTTP 502）。時間をおいて、もう一度試してください")
        c = pl.check_ct("openssl", "example.co.jp", get=lambda url, **kw: (0, b"", "つながりませんでした"), pause=0)
        self.assertEqual(c["error"], "crt.sh から返事がありませんでした。時間をおいて、もう一度試してください")

    @unittest.skipUnless(OPENSSL, "openssl コマンドが要る")
    def test_ca_key_is_inferred_from_one_certificate_per_issuer(self):
        leaf = pl.PEM_RE.findall(SAMPLE)[0]  # ecdsa-with-SHA256 で署名された証明書
        calls = []

        def get(url, timeout=8, **kwargs):
            calls.append(url)
            if "output=json" in url:
                return 200, pl.json.dumps(CT_ENTRIES).encode("utf-8"), ""
            if url == "https://crt.sh/?d=50":  # 1 枚目（51）は返さず、次の候補で返す
                return 200, leaf.encode("ascii"), ""
            return 502, b"", "HTTP 502"

        c = pl.check_ct(OPENSSL, "example.co.jp", get=get, pause=0)
        self.assertEqual(c["issuers"], [
            {"name": "R12", "certs": 2, "key": "P-256", "p256": True, "inferred": True},
            {"name": "E7", "certs": 1, "key": "調べられなかった", "p256": False, "inferred": False},
        ])
        self.assertEqual(calls[1:], ["https://crt.sh/?d=51", "https://crt.sh/?d=50",
                                     "https://crt.sh/?d=100", "https://crt.sh/?d=99", "https://crt.sh/?d=100"])
        report = {"ct": [c], "tool": "OpenSSL 3.5.9", "checked_at": "2026-12-06T00:00:00Z"}
        text = output_of(pl.print_ct_text, report)
        self.assertIn("    www.example.co.jp  R12\n", text)
        self.assertIn("    R12  P-256（期限は決まっていない）  2 枚\n", text)
        self.assertIn("    E7  調べられなかった  1 枚\n", text)
        self.assertTrue(text.endswith("crt.sh が証明書を返さなかった認証局です。時間をおいて、もう一度試してください。\n"))

        # 時間の上限を過ぎたら、証明書を取りにいかない
        calls.clear()
        late = pl.check_ct(OPENSSL, "example.co.jp", get=get, pause=0, budget=-1)
        self.assertEqual(len(calls), 1)
        self.assertEqual([i["key"] for i in late["issuers"]], ["調べられなかった", "調べられなかった"])
        # 名前だけの出力は、そのままサイトの一覧のファイルにできる
        self.assertEqual(output_of(pl.print_ct_names, report), "example.co.jp\nwww.example.co.jp\n# *.example.co.jp\n")
        self.assertIn("| \\*.example.co.jp | E7 |", output_of(pl.print_ct_markdown, report))


BASE_TEXT = """example.com
  証明書を出した認証局  Cloudflare TLS Issuing ECC CA 3（鍵は P-256）
  2027年3月15日の変更   当てはまる。証明書がこのままなら、2027年3月15日から Chrome で警告画面が出る
  サーバー証明書の鍵    P-256（期限なし。Chrome は移すことを強く勧めている）
  鍵交換                X25519MLKEM768
  証明書の有効期限      2027-02-22
"""


@unittest.skipUnless(OPENSSL, "openssl コマンドが要る")
class OutputTest(unittest.TestCase):
    def site(self):
        return pl.judge_site(OPENSSL, TOOL, "example.com", 443, 0, SAMPLE)

    def report(self, site, routes=()):
        report = {"checked_at": "2026-12-06T00:00:00Z", "tool": TOOL["label"], "tool_can_pq": True,
                  "chrome_date": pl.CHROME_DATE, "sites": [site]}
        if routes:
            report.update(routes=list(routes), doh=pl.DOH_DEFAULT)
        return report

    def test_output_without_new_flags_is_unchanged(self):
        report = self.report(self.site())
        self.assertEqual(output_of(pl.print_text, report, TOOL), BASE_TEXT + "\n使ったもの：OpenSSL 3.5.9\n")
        self.assertEqual(output_of(pl.print_markdown, report, TOOL), (
            "| サイト | 証明書を出した認証局 | その認証局の鍵 | サーバー証明書の鍵 | 鍵交換 | 2027年3月15日の変更 |\n"
            "| --- | --- | --- | --- | --- | --- |\n"
            "| example.com | Cloudflare TLS Issuing ECC CA 3 | P-256 | P-256 | X25519MLKEM768 | 当てはまる |\n"
            "\n確かめた日時：2026-12-06T00:00:00Z　使ったもの：OpenSSL 3.5.9\n"))
        failed = self.report(pl.empty_site("example.invalid", 443, "つながりませんでした"))
        self.assertEqual(output_of(pl.print_text, failed, TOOL),
                         "example.invalid\n  確かめられませんでした（つながりませんでした）\n\n使ったもの：OpenSSL 3.5.9\n")

    def test_other_routes_follow_the_site(self):
        site = self.site()
        site["dns"] = {
            "dnssec": {"signed": True, "validated": True, "error": "", "zones": [
                {"zone": "example.com", "algs": [13], "label": "P-256（方式 13）", "p256": True}]},
            "caa": {"name": "", "issue": [], "issuewild": [], "error": ""},
            "https": {"present": True, "alpn": ["h3", "h2"], "h3": True, "error": ""},
        }
        site["http3"] = {"status": "pq", "error": ""}
        site["keys"] = {"found": False, "p256": False, "signing_algs": [], "sources": [], "error": ""}
        site["ssh"] = dict(pl.judge_ssh(GITHUB_KEX, GITHUB_HOSTKEY), port=22, banner="SSH-2.0-x", error="")
        report = self.report(site, ["dns", "ssh", "http3", "keys"])
        self.assertEqual(output_of(pl.print_text, report, TOOL), BASE_TEXT + (
            "  DNSSEC の署名         example.com は P-256（方式 13）。P-256 の署名に、期限は決まっていない\n"
            "  CAA の指定            指定なし\n"
            "  HTTPS レコード        HTTP/3 を案内している（alpn=h3,h2）\n"
            "  HTTP/3 の鍵交換       X25519MLKEM768\n"
            "  公開している署名用の鍵  見つかりませんでした\n"
            "  SSH の鍵交換          耐量子暗号との組み合わせを申し出ている（mlkem768x25519-sha256、sntrup761x25519-sha512）\n"
            "  SSH のサーバーの鍵    ssh-ed25519、ecdsa-sha2-nistp256（P-256。期限は決まっていない）、rsa-sha2-512\n"
            "\n使ったもの：OpenSSL 3.5.9\n"
            "日付が決まっているのは、Web の証明書を出した認証局の鍵が P-256 の場合だけです。"
            "ほかの場所の P-256 と、従来の方式の鍵交換には、期限が決まっていません。\n"
            "SSH の一覧は、サーバーが申し出ている方式です。実際にどれを使うかは、つなぐ側との組み合わせで決まります。\n"
            "DNS は https://cloudflare-dns.com/dns-query に問い合わせました。\n"))
        markdown = output_of(pl.print_markdown, report, TOOL)
        self.assertIn("\nDNS\n\n| サイト | DNSSEC の署名 | CAA の指定 | HTTPS レコード |\n", markdown)
        self.assertIn("| example.com | X25519MLKEM768 |\n", markdown)
        self.assertLess(markdown.index("\nSSH\n"), markdown.index("確かめた日時"))

    def test_mail_server_has_no_dated_change(self):
        site = self.site()
        site.update(host="mx.example.com", port=25, starttls="smtp")
        text = output_of(pl.print_text, self.report(site, ["starttls"]), TOOL)
        self.assertEqual(text.split("\n")[:5], [
            "mx.example.com:25",
            "  証明書を出した認証局  Cloudflare TLS Issuing ECC CA 3（鍵は P-256。期限は決まっていない）",
            "  サーバー証明書の鍵    P-256（期限は決まっていない）",
            "  鍵交換                X25519MLKEM768",
            "  証明書の有効期限      2027-02-22",
        ])
        self.assertNotIn("Chrome", text.split("使ったもの")[0])
        self.assertIn("| Web の証明書ではない |", output_of(pl.print_markdown, self.report(site, ["starttls"]), TOOL))

    def test_table_cells_cannot_break_the_table(self):
        self.assertEqual(pl.md("a|b\nc"), "a\\|b c")


if __name__ == "__main__":
    unittest.main()
