#!/usr/bin/env python3
"""Tests for pure_lounge_server.py.

Run:  python3 -m pytest tests/ (from the repo root)
Requires no third-party packages. Requests are replayed from the shapes
captured in re/Siesta-Flow-after-coldboot-play-lounge.pcap.
"""

import base64
import hashlib
import hmac
import os
import re
import sys
import tempfile
import threading
import time
import unittest
from http.client import HTTPConnection
from urllib.parse import quote, unquote

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import pure_lounge_server as pls

CRED_PHASE_1 = (
    "K2qBkol3P%2BDtHCvM0ikO6x4tzLmwJDft%2FrcRScMDBAjQdF8A0Tul06DfmKg9HVrY8mum"
    "hAM9CO0ZBD1kJvM7He9VcY4rjaxMqAFgsZafdpuS%2F7qLFuJPos94aAeQBN38"
)
CRED_PHASE_2 = (
    "IUV2wh1r0GUbHpJhkhn%2Fr1qi6qeoJzf2ZZHnl7yq%2FHJZudYlfwHruVbKNYLvDzklPF46s4"
    "tsetNs6VjAvDf0odAVoLfJ2Any%2F2uaxy2lb0qiiltoqQHxIUdmOcNU0D2fTMKon0xIMCY%3D"
)
# The 88-char credential an unregistered radio posts after X_RegisterDevice.
# 86 base64 chars plus "==" decode to 64 bytes; quote the padding because the
# login helper interpolates the value straight into the form body.
CRED_POST_REGISTER = "A" * 86 + "%3D%3D"
# The 76-char session login sent once the register ack is accepted; 74 base64
# chars plus "==" decode to 56 bytes.
CRED_SESSION = "A" * 74 + "%3D%3D"
# Any other real-sized session credential must also get the cookie; this
# guards against a new firmware state producing a different length.
CRED_OTHER_SESSION = "A" * 96
# A real DeviceObject from the field radio (2026-12-14 pi2 log), URL-encoded as
# the radio sends it. Decodes to
# "Siesta Flow&0021E887D63D&080805171A311F270100280DFFFFA3FF&2.53.1.65.0.0.001&My Siesta Flow".
DEVICE_OBJECT = (
    "Qky0BUMBr4dFNl%2FBSr3VzIf82YPRgLVl6aFcfuquaQ1PS8RRTpD90LLH7P0SobTF60Ad2Ttlh"
    "cPYN14hedvWb5cHraw96bmifOQw38YCq%2BdfowO8t1%2FwxgV%2BnXN4cbg0ivmmZScWuGQZyEIk7"
    "50VziSitj3C%2B%2FOb%2FKKzPP7BCWTLp4O16W4QUA%3D%3D"
)
HOST = "radio.thelounge.com"
# The MAC the captured DEVICE_OBJECT below decodes to. The per-radio
# register/session state is keyed under the MAC (normalised, uppercase), so a
# login must send this same MAC as pure:MAC to reach the slot its register made.
DEVICE_MAC = "0021E887D63D"
# A second radio's MAC, for the two-radio tests.
DEVICE_MAC_B = "AABBCCDDEEFF"


def verify_response_blob(value: str, key: bytes) -> bytes:
    """Check a pure:Response blob and return its decrypted plaintext.

    Mirrors the firmware's check: base64-decode, verify the trailing
    HMAC-SHA256(key, IV||ct), then Blowfish-CBC-decrypt with the same key.
    """
    raw = base64.b64decode(value + "=" * (-len(value) % 4))
    body, sig = raw[:-32], raw[-32:]
    assert hmac.new(key, body, hashlib.sha256).digest() == sig, "bad HMAC"
    iv, ct = body[:8], body[8:]
    return pls.lc.Blowfish(key).decrypt_cbc(ct, iv)


def make_credential(
    key: bytes, mac: bytes = b"001122334455", plain_len: int = 48
) -> str:
    """Build a CredentialObject as the radio does, URL-encoded for the body.

    base64(IV(8) || Blowfish-CBC(key, IV, "1&<MAC>" + padding/nonce)); plain_len
    48 -> 76-char credential, 56 -> 88-char, 80 -> 120-char.
    """
    pt = (b"1&" + mac).ljust(plain_len, b"\x00")
    iv = bytes(range(8))
    raw = iv + pls.lc.Blowfish(key).encrypt_cbc(pt, iv)
    return quote(base64.b64encode(raw).decode())


def make_device_object(mac: str, build: bytes = b"2.53.1.65.0.0.001") -> str:
    """Build a pure:DeviceObject for an arbitrary MAC, URL-encoded for the body.

    Mirrors what the radio sends: base64(Blowfish-CBC(zero IV, LOUNGE_KEY,
    8-byte preamble + "model&MAC&build&version&name")). _device_mac finds the
    MAC via the ``&<12 hex>&`` delimiters. Lets a test stand up a second radio
    with a MAC distinct from the captured DEVICE_OBJECT.
    """
    pt = b"\x00" * 8 + b"Siesta Flow&" + mac.encode() + b"&0100280D&" + build + b"&My Siesta Flow"
    pt = pt.ljust((len(pt) + 7) // 8 * 8, b"\x00")
    raw = pls.lc.Blowfish(pls.LOUNGE_KEY).encrypt_cbc(pt)
    return quote(base64.b64encode(raw).decode())


class ServerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lounge = pls.Lounge(
            radio_url="http://192.168.0.10:8000/live.mp3", stream_name="Test FM"
        )
        cls.httpd = pls.build_server(cls.lounge, "127.0.0.1", 0)
        cls.port = cls.httpd.server_address[1]
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    def setUp(self):
        # Each test starts without a registered session key, without a
        # register-key override, and with the register-key rotation reset.
        with self.lounge._lock:
            self.lounge._radio_states.clear()
            self.lounge._mac_by_ip.clear()
            self.lounge.extra_register_keys = ()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def request(self, method, path, body=None, host=HOST, headers=None):
        conn = HTTPConnection("127.0.0.1", self.port, timeout=5)
        hdrs = {"Host": host}
        if headers:
            hdrs.update(headers)
        if body is not None:
            hdrs["Content-Type"] = "application/x-www-form-urlencoded"
        conn.request(method, path, body=body, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        return resp, data

    def login(self, cred, mac=DEVICE_MAC):
        return self.request(
            "POST",
            "/radioportal/content.cds",
            body=f"action=X_Login&pure:CredentialObject={cred}"
            f"&pure:MAC={mac}&pure:PV=221Nd",
        )

    def register(self, device_object=DEVICE_OBJECT):
        return self.request(
            "POST",
            "/radioportal/content.cds",
            body=f"action=X_RegisterDevice&pure:DeviceObject={device_object}"
            "&pure:PV=2",
        )

    # --- handshake --------------------------------------------------------

    def test_phase1_returns_session_key(self):
        resp, data = self.login(CRED_PHASE_1)
        self.assertEqual(resp.status, 200)
        self.assertIn(pls.SESSION_KEY.encode(), data)
        self.assertIn(b"X_LoginResponse", data)

    def test_phase2_returns_cookie_and_ok(self):
        resp, data = self.login(CRED_PHASE_2)
        self.assertEqual(resp.status, 200)
        self.assertIn(b"X_LoginResponse", data)
        cookie = resp.getheader("Set-Cookie", "")
        self.assertIn("sdata=", cookie)
        # Format mirrors the captured portal: expires=…; path=/
        self.assertIn("expires=", cookie)
        self.assertIn("path=/", cookie)
        # Captured phase-2 body is the self-closing empty X_LoginResponse
        # (312 bytes); a non-self-closing form changes the length.
        self.assertEqual(len(data), 312, data)

    def test_cookie_matches_captured_portal_shape(self):
        # The captured portal's Set-Cookie is
        #   sdata=<base64, URL-encoded, no '=' padding>; expires=Mon, 01-May-2023 09:13:22 GMT; path=/
        # A raw base64 value (with '+', '/' or '=') or a space-containing
        # expires date is not stored by the radio: it then keeps sending
        # "Cookie: sdata=" empty and the login loops (field log 2026-12-13).
        resp, _ = self.login(CRED_PHASE_2)
        cookie = resp.getheader("Set-Cookie", "")
        m = re.fullmatch(
            r"sdata=([^;]+); expires=([A-Z][a-z]{2}, \d{2}-[A-Z][a-z]{2}-\d{4}"
            r" \d{2}:\d{2}:\d{2} GMT); path=/",
            cookie,
        )
        self.assertIsNotNone(m, cookie)
        value = m.group(1)
        # URL-encoded base64: no raw '+', '/' or '=' may appear in the value.
        self.assertNotIn("+", value)
        self.assertNotIn("/", value)
        self.assertNotIn("=", value)
        decoded = unquote(value)
        self.assertEqual(len(decoded), 192)  # 144 bytes of base64, unpadded
        base64.b64decode(decoded + "=" * (-len(decoded) % 4))  # valid base64

    def test_register_hands_out_verifiable_session_key(self):
        # The register success path decrypts the Response blob under the
        # register key and copies decrypted-plaintext[0:0x20] onto
        # session+0x1924 — the key later login replies' Response blobs must
        # verify under (emulation-verified: val005u/v/x). A blob that does not
        # verify leaves +0x1924 stale and the radio re-registers forever.
        resp, data = self.register()
        self.assertEqual(resp.status, 200)
        self.assertIn(b"<pure:NetworkId>1</pure:NetworkId>", data)
        m = re.search(rb"<pure:Response>([^<]+)</pure:Response>", data)
        self.assertIsNotNone(m, data)
        # Response must come BEFORE NetworkId: the register validator's element
        # walk short-circuits on NetworkId, so only a leading Response triggers
        # the decrypt that installs session+0x1924 (emulation val005y/z; live
        # proof: the 76-char credential decrypts under 32 zero bytes when it
        # does not). With NetworkId first the radio loops forever.
        self.assertLess(data.index(b"<pure:Response>"), data.index(b"<pure:NetworkId>"))
        # The register reply is keyed under REGISTER_KEY (LOUNGE_KEY).
        plain = verify_response_blob(m.group(1).decode(), pls.REGISTER_KEY)
        # The session key sits at plaintext[0:0x20] (-> session+0x1924).
        self.assertEqual(plain[:0x20], self.lounge.portal_key_for_mac(DEVICE_MAC))
        self.assertEqual(plain[0x20:0x21], b"&")
        self.assertIn("sdata=", resp.getheader("Set-Cookie", ""))

    def test_register_key_rotates_and_locks(self):
        # The register blob rotates candidates per register request until one
        # verifies on the radio: fresh-boot LOUNGE_KEY first, then the device
        # MAC (a previously-registered radio's "mac_<MAC>" NVS record overrides
        # session+0x1718 — observed live 2026-12-15: 00:57 worked under
        # LOUNGE_KEY, 01:00 only under the MAC). Once any polling request
        # arrives the radio is past the login, so the candidate locks.
        _, data = self.register()
        m = re.search(rb"<pure:Response>([^<]+)</pure:Response>", data)
        verify_response_blob(m.group(1).decode(), pls.REGISTER_KEY)  # candidate #0
        _, data = self.register()
        m = re.search(rb"<pure:Response>([^<]+)</pure:Response>", data)
        verify_response_blob(m.group(1).decode(), b"0021E887D63D")  # candidate #1: MAC
        # A polling request locks the working candidate.
        self.request("GET", "/radioportal/simple.cds?action=GetTime")
        _, data = self.register()
        m = re.search(rb"<pure:Response>([^<]+)</pure:Response>", data)
        verify_response_blob(m.group(1).decode(), b"0021E887D63D")  # still locked
        # --register-key overrides join the rotation after the MAC.
        with self.lounge._lock:
            st = self.lounge._radio_state(DEVICE_MAC)
            st.locked = False
            st.register_key_idx = 2
            self.lounge.extra_register_keys = (b"override-key",)
        _, data = self.register()
        m = re.search(rb"<pure:Response>([^<]+)</pure:Response>", data)
        verify_response_blob(m.group(1).decode(), b"override-key")

    def test_two_radios_keep_independent_state(self):
        # Regression (unit level): register/session state is keyed per radio by
        # MAC, and the MAC-less GET lock is routed by the IP->MAC bridge, so two
        # radios never clobber each other's rotation, lock or session key.
        # Before this a single global slot meant radio B's register overwrote
        # radio A's installed key and A's lock froze B's rotation.
        lounge = self.lounge
        with lounge._lock:
            lounge._radio_states.clear()
            lounge._mac_by_ip.clear()
        a, b = DEVICE_MAC, DEVICE_MAC_B
        ip_a = "192.168.0.100"
        lounge.note_session_mac(ip_a, a)  # A's register/login bridged A's IP->MAC
        # A rotates from its own 0 and then locks (past login) at that index. The
        # lock comes from a MAC-less GET poll, routed to A through the bridge.
        self.assertEqual(lounge.register_key_index(a, 3), 0)
        lounge.install_portal_key(a, b"A" * 32)
        lounge.lock_register_key_for_ip(ip_a)
        # A's lock does NOT freeze B: B rotates independently from its own 0.
        self.assertEqual(lounge.register_key_index(b, 3), 0)
        self.assertEqual(lounge.register_key_index(b, 3), 1)
        # B's rotation did NOT advance A, which stays locked at 0.
        self.assertEqual(lounge.register_key_index(a, 3), 0)
        # Session keys are per radio: B's register does not overwrite A's.
        lounge.install_portal_key(b, b"B" * 32)
        self.assertEqual(lounge.portal_key_for_mac(a), b"A" * 32)
        self.assertEqual(lounge.portal_key_for_mac(b), b"B" * 32)

    def test_two_radios_same_ip_different_mac_over_http(self):
        # Integration: two radios sharing ONE source IP (the worst case — a
        # reverse proxy / NAT / container collapses every radio onto one IP) but
        # with different MACs still get independent session keys over the real
        # HTTP server. This is what MAC-keying buys and a transport-IP key could
        # not: both loopback requests arrive from 127.0.0.1, so an IP key would
        # merge them into one slot and B's register would clobber A's key.
        with self.lounge._lock:
            self.lounge._radio_states.clear()
            self.lounge._mac_by_ip.clear()
        obj_a = make_device_object(DEVICE_MAC)
        obj_b = make_device_object(DEVICE_MAC_B)
        # Both register from the same (loopback) IP, interleaved A then B.
        self.register(device_object=obj_a)
        self.register(device_object=obj_b)
        key_a = self.lounge.portal_key_for_mac(DEVICE_MAC)
        key_b = self.lounge.portal_key_for_mac(DEVICE_MAC_B)
        self.assertIsNotNone(key_a)
        self.assertIsNotNone(key_b)
        # Independent session keys: B's register did not overwrite A's slot.
        self.assertNotEqual(key_a, key_b)
        # Each radio logs in under its own installed key and MAC and gets its own
        # crafted reply, verifiable only under its own key.
        for mac, key in ((DEVICE_MAC, key_a), (DEVICE_MAC_B, key_b)):
            resp, data = self.login(make_credential(key, plain_len=56), mac=mac)
            self.assertEqual(resp.status, 200)
            self.assertIn(b"<pure:NetworkId>1</pure:NetworkId>", data)
            m = re.search(rb"<pure:Response>([^<]+)</pure:Response>", data)
            self.assertIsNotNone(m, data)
            verify_response_blob(m.group(1).decode(), key)  # raises under wrong key
            self.assertIn("sdata=", resp.getheader("Set-Cookie", ""))

    def test_register_key_log_does_not_leak_mac(self):
        # The device MAC is a register-key candidate but must never be logged
        # (AGENTS.md); the debug line carries a label, not the raw key.
        with self.assertLogs("pure-lounge", level="DEBUG") as cm:
            self.register()
            self.register()  # rotates to the MAC candidate
        out = "\n".join(cm.output)
        self.assertNotIn("0021E887D63D", out)
        self.assertIn("device MAC", out)

    def test_register_accepts_every_conwy_build(self):
        # 001 (v5.1), 005 (v5.1a) and 008 (v5.1_US) differ only in the version
        # string (whole-binary diff, re/FIRMWARE-RE-NOTES.md) and the server never
        # branches on the build: the DeviceObject version is used for the
        # "recognised radio" log line only, the register/log-in crypto keys are
        # build-independent constants. So a radio of any build must register
        # and get a verifiable Response blob identically.
        with self.lounge._lock:
            st = self.lounge._radio_state(DEVICE_MAC)
            st.locked = False
            st.register_key_idx = 0
        # Rotation order: LOUNGE_KEY, device MAC, "50501212" (see Lounge).
        candidates = [pls.REGISTER_KEY, b"0021E887D63D", b"50501212"]
        for version, key in zip(
            ("2.53.1.65.0.0.001", "2.53.1.65.0.0.005", "2.53.1.65.0.0.008"), candidates
        ):
            plain = (
                f"Siesta Flow&0021E887D63D&080805171A311F270100280DFFFFA3FF&{version}"
                "&My Siesta Flow"
            ).encode()
            obj = quote(
                base64.b64encode(
                    pls.lc.Blowfish(pls.LOUNGE_KEY).encrypt_cbc(plain)
                ).decode()
            )
            resp, data = self.register(obj)
            self.assertEqual(resp.status, 200, version)
            self.assertIn(b"X_RegisterDeviceResponse", data)
            blob = re.search(rb"<pure:Response>([^<]+)</pure:Response>", data)
            self.assertIsNotNone(blob)
            # The blob verifies under the rotated candidate, whatever the build.
            verify_response_blob(blob.group(1).decode(), key)
            device = pls.decode_device_object(unquote(obj))
            self.assertEqual(device["firmware"], version)

    def test_register_user_accepts_any_code(self):
        # "Register with the Lounge" (manual §2.2): a clean device posts
        # X_RegisterUser with pure:RegisterKey=<code from connect.pure.com>.
        # We cannot validate the code (no outbound calls), so any code is
        # acknowledged -- the reply must carry a non-empty <pure:Response>, a
        # NetworkId and a Set-Cookie or the firmware retries.
        resp, data = self.request(
            "POST",
            "/radioportal/content.cds",
            body="action=X_RegisterUser&pure:RegisterKey=QPZKE&pure:PV=2",
        )
        self.assertEqual(resp.status, 200)
        self.assertIn(b"X_RegisterUserResponse", data)
        self.assertIn(b"<pure:NetworkId>1</pure:NetworkId>", data)
        m = re.search(rb"<pure:Response>([^<]+)</pure:Response>", data)
        self.assertIsNotNone(m)
        self.assertTrue(m.group(1))
        self.assertIn("sdata=", resp.getheader("Set-Cookie", ""))

    def test_post_register_login_returns_cookie_and_ok(self):
        # After X_RegisterDevice the radio sends an 88-char credential. The
        # firmware has more than one completion path for this login: an empty
        # X_LoginResponse + Set-Cookie, or a non-empty NetworkId/Response
        # verifiable under the session key. Supply all of them, otherwise the
        # radio falls back to registration.
        self.register()
        key = self.lounge.portal_key_for_mac(DEVICE_MAC)
        # 88-char credential encrypted under the installed session key.
        resp, data = self.login(make_credential(key, plain_len=56))
        self.assertEqual(resp.status, 200)
        self.assertIn(b"X_LoginResponse", data)
        self.assertIn(b"<pure:NetworkId>1</pure:NetworkId>", data)
        m = re.search(rb"<pure:Response>([^<]+)</pure:Response>", data)
        self.assertIsNotNone(m, data)
        verify_response_blob(m.group(1).decode(), key)  # raises if invalid
        cookie = resp.getheader("Set-Cookie", "")
        self.assertIn("sdata=", cookie)
        self.assertIn("expires=", cookie)
        self.assertIn("path=/", cookie)

    def test_session_login_after_registration_uses_crafted_reply(self):
        # Once the register ack is accepted the radio sends a 76-char
        # credential. Which validator judges it depends on uninitialised
        # session state (session+0x1e9c), so the reply must satisfy both:
        # the session validator (X_LoginResponse element + Set-Cookie header)
        # and the phase-1 validator (Response blob verifiable under the
        # session key handed out at register). The combined reply does.
        self.register()
        key = self.lounge.portal_key_for_mac(DEVICE_MAC)
        # 76-char credential encrypted under the installed session key.
        resp, data = self.login(make_credential(key))
        self.assertEqual(resp.status, 200)
        self.assertIn(b"X_LoginResponse", data)
        self.assertIn(b"<pure:NetworkId>1</pure:NetworkId>", data)
        m = re.search(rb"<pure:Response>([^<]+)</pure:Response>", data)
        self.assertIsNotNone(m, data)
        verify_response_blob(m.group(1).decode(), key)
        # Same element-order rule as the register reply: Response first.
        self.assertLess(data.index(b"<pure:Response>"), data.index(b"<pure:NetworkId>"))
        self.assertIn("sdata=", resp.getheader("Set-Cookie", ""))

    def test_session_login_with_zero_session_key_uses_zero_blob(self):
        # Live-proven fresh-boot state: the 76-char credential decrypts under
        # 32 zero bytes, so session+0x1924 is zeros and the login Response blob
        # must be keyed under zeros (validator 0x100b447c reads +0x1924).
        self.register()
        resp, data = self.login(make_credential(b"\x00" * 32))
        self.assertEqual(resp.status, 200)
        m = re.search(rb"<pure:Response>([^<]+)</pure:Response>", data)
        self.assertIsNotNone(m, data)
        verify_response_blob(m.group(1).decode(), b"\x00" * 32)

    def test_other_session_credential_gets_cookie(self):
        # The server must not need to know every credential length the
        # firmware can produce. Anything at least one Blowfish block long and
        # not phase 1/2 is treated as a session-completing login.
        resp, data = self.login(CRED_OTHER_SESSION)
        self.assertEqual(resp.status, 200)
        self.assertIn(b"X_LoginResponse", data)
        self.assertIn(b"<pure:NetworkId>1</pure:NetworkId>", data)
        self.assertIn(
            f"<pure:Response>{pls.SESSION_KEY}</pure:Response>".encode(), data
        )
        self.assertIn("sdata=", resp.getheader("Set-Cookie", ""))

    def test_phase1_matches_captured_portal_exactly(self):
        # The radio's old libneon HTTP client rejects a phase-1 reply that does
        # not look like the captured portal's: it needs Connection: keep-alive
        # and the nginx/ASP.NET header set, and the captured phase-1 reply had
        # NO Set-Cookie. Getting this wrong makes the radio retry phase 1
        # forever and never send phase 2.
        resp, _ = self.login(CRED_PHASE_1)
        self.assertEqual(resp.status, 200)
        self.assertEqual(resp.getheader("Connection"), "keep-alive")
        self.assertEqual(resp.getheader("Cache-Control"), "private")
        self.assertEqual(resp.getheader("Accept-Ranges"), "bytes")
        self.assertEqual(resp.getheader("X-Powered-By"), "ASP.NET")
        self.assertIsNotNone(resp.getheader("Ext"))
        self.assertIsNone(resp.getheader("Set-Cookie"))

    def test_unknown_credential_still_acked_without_cookie(self):
        resp, _ = self.login("short")
        self.assertEqual(resp.status, 200)
        self.assertIsNone(resp.getheader("Set-Cookie"))

    def test_plus_in_credential_not_double_decoded(self):
        # The radio URL-encodes '+' and '/' in pure:CredentialObject as %2B/%2F.
        # The server must percent-decode exactly once: decoding the body before
        # parse_qs made a literal '+' become a space, corrupting the base64 and
        # breaking the (debug) decode of otherwise-valid credentials.
        cred = CRED_PHASE_1  # contains %2B and %2F
        body = f"action=X_Login&pure:CredentialObject={cred}&pure:MAC=00&pure:PV=2"
        parsed = pls.parse_qs(body, keep_blank_values=True)
        got = pls._first(parsed, "pure:CredentialObject")
        self.assertNotIn(" ", got)
        self.assertEqual(got, unquote(cred))
        self.assertIsNotNone(pls.decode_credential(got))

    def test_unknown_post_action_acknowledged(self):
        # Non-login POSTs are answered with a valid SOAP ack (never 400) so the
        # radio can't fall into a retry loop.
        resp, data = self.request(
            "POST", "/radioportal/content.cds", body="action=SomethingElse"
        )
        self.assertEqual(resp.status, 200)
        self.assertIn(b"</s:Envelope>", data)

    def test_posted_action_in_query_gets_matching_root(self):
        # The radio POSTs actions like X_RegisterDevice with action= in the
        # *query string* (not the body). The reply root must still match the
        # action, or the firmware rejects it and re-posts (the observed loop).
        for action in ("X_RegisterDevice", "X_RegisterUser", "X_UnregisterDevice"):
            resp, data = self.request(
                "POST",
                f"/radioportal/content.cds?action={action}",
                body="",
            )
            self.assertEqual(resp.status, 200, action)
            self.assertIn(f"<u:{action}Response".encode(), data, action)
            self.assertNotIn(b"<u:X_Response", data, action)

    def test_posted_action_carries_response_element_and_cookie(self):
        # The firmware's x*.c handlers (e.g. xregisterdevice.c) walk the reply's
        # elements and only accept a <pure:Response> whose value is NON-EMPTY
        # (it is then decrypted with the register key). An empty element, or a
        # missing Set-Cookie, makes the radio re-post forever.
        for method, path, body in (
            ("POST", "/radioportal/content.cds?action=X_RegisterDevice", ""),
            ("POST", "/radioportal/content.cds", "action=X_RegisterDevice"),
        ):
            resp, data = self.request(method, path, body=body)
            self.assertEqual(resp.status, 200, path)
            self.assertNotIn(b"<pure:Response></pure:Response>", data, path)
            m = re.search(rb"<pure:Response>([^<]+)</pure:Response>", data)
            self.assertIsNotNone(m, data)
            # The register success path decrypts this blob under the current
            # register-key candidate (REGISTER_KEY first; with an empty body
            # there is no device MAC, so the second post rotates to
            # "50501212") and stores plaintext[0:0x20] as the session key.
            blob = m.group(1).decode()
            for key in (pls.REGISTER_KEY, b"50501212"):
                try:
                    verify_response_blob(blob, key)
                    break
                except AssertionError:
                    continue
            else:
                self.fail(f"blob verifies under no register-key candidate: {path}")
            # The register validator accepts a non-empty NetworkId as an
            # alternative to the (session-dependent) Response decrypt.
            self.assertIn(b"<pure:NetworkId>1</pure:NetworkId>", data, path)
            self.assertIn("sdata=", resp.getheader("Set-Cookie", ""), path)
        # A GET with action=X_RegisterDevice (not a real radio behaviour) is
        # still acked with the generic completion elements.
        resp, data = self.request(
            "GET", "/radioportal/content.cds?action=X_RegisterDevice", None
        )
        self.assertEqual(resp.status, 200)
        self.assertIn(b"<pure:NetworkId>1</pure:NetworkId>", data)
        self.assertIn(
            f"<pure:Response>{pls.SESSION_KEY}</pure:Response>".encode(), data
        )

    def test_oversized_body_rejected(self):
        conn = HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.putrequest("POST", "/radioportal/content.cds", skip_host=True)
        conn.putheader("Host", HOST)
        conn.putheader("Content-Length", str(pls.MAX_CONTENT_LENGTH + 1))
        conn.endheaders()
        resp = conn.getresponse()
        self.assertEqual(resp.status, 413)
        conn.close()

    # --- portal endpoints -------------------------------------------------

    def test_content_actions(self):
        # Root element follows the firmware's own response names: most are
        # X_<action>Response, but GetSystemUpdateID/Browse/Search are not.
        unprefixed = {"GetSystemUpdateID", "Browse", "Search"}
        for action in (
            "GetSystemUpdateID",
            "X_GetNameList",
            "X_GetInfo",
            "X_DMDUserInfo",
            "X_GetUserInfo",
            "Browse",
            "X_GetFilterList",
            "X_DMDGetSecurityNonce",
        ):
            resp, data = self.request(
                "GET", f"/radioportal/content.cds?action={action}"
            )
            self.assertEqual(resp.status, 200, action)
            base = action.removeprefix("X_")
            root = f"{base}Response" if base in unprefixed else f"X_{base}Response"
            self.assertIn(f"u:{root}".encode(), data, action)

    def test_getinfo_has_no_third_party_endpoints(self):
        _, data = self.request("GET", "/radioportal/content.cds?action=X_GetInfo")
        for dead in (
            b"thelounge.com/adverts",
            b"img.co",
            b"editorial",
            b"media.thelounge.com",
        ):
            self.assertNotIn(dead, data)

    def test_firmware_update_advertises_nothing(self):
        # Online update goes through the portal only; we must never offer a
        # build (no <SoftwareUpgrade>, no download Url) so the radio won't try
        # to fetch firmware.
        resp, data = self.request(
            "GET",
            "/radioportal/content.cds?action=X_GetSoftwareUpgradeList&pure:SwBuild=64",
        )
        self.assertEqual(resp.status, 200)
        self.assertIn(b"X_GetSoftwareUpgradeListResponse", data)
        # The empty element must be PRESENT, byte-for-byte as the live Pure
        # server answered SwBuild=64 (see the 2022/2023 captures). A bare
        # <...Response/> without it makes the radio's post-flash upgrade check
        # report "please check the service status".
        self.assertIn(b"<pure:SoftwareUpgrades />", data)
        self.assertNotIn(b"SoftwareUpgrade>", data)  # no entry element
        self.assertNotIn(b"Url", data)
        # X_GetInfo must also carry an empty <pure:SoftwareUpgrades />.
        _, info = self.request("GET", "/radioportal/content.cds?action=X_GetInfo")
        self.assertIn(b"<pure:SoftwareUpgrades />", info)
        self.assertNotIn(b"InternalBuild", info)

    def test_browse_points_at_local_stream(self):
        _, data = self.request(
            "GET", "/radioportal/content.cds?action=Browse&ObjectID=F388286"
        )
        # Browse <res> points at our per-station playlist on p.flowlive.com
        # (a host the radio fetches m3u from and that DNS redirects here), not
        # the raw stream URL; the station title is shown in the menu.
        self.assertIn(b"/station/0.m3u", data)
        self.assertIn(b"Test FM", data)

    def test_browse_item_always_has_res(self):
        # The pcap proves the portal ALWAYS includes <res> in an item. An item
        # without it (e.g. when no --radio-url is configured) makes the radio
        # fail to resolve the stream and reboot after closing the connection
        # (seen live 2026-12-15 with the alarms|...|C<n> alarm item). So even
        # with an empty station URL the res must point at our /station m3u.
        with self.lounge._lock:
            saved = self.lounge.radio_url
            self.lounge.radio_url = ""
        try:
            _, data = self.request(
                "GET",
                "/radioportal/content.cds?action=Browse&ObjectID=alarms%7CGI40633"
                "%7CC354398&BrowseFlag=BrowseMetadata",
            )
        finally:
            with self.lounge._lock:
                self.lounge.radio_url = saved
        # Alarm items point at /alarm/0.m3u, which itself falls back to the main
        # station when no alarm stream is configured.
        self.assertIn(b"/alarm/0.m3u", data)
        self.assertIn(b"res protocolInfo=", data)

    def test_alarm_item_uses_alarm_url(self):
        # The radio's alarm item (alarms|…|C<n>, stored in NVS) must point at
        # the --alarm-url stream (/alarm/0.m3u), not the main station list.
        with self.lounge._lock:
            saved_url, saved_name = self.lounge.alarm_url, self.lounge.alarm_name
            self.lounge.alarm_url = "http://alarm.example:8000/wakeup.mp3"
            self.lounge.alarm_name = "Wakeup call"
        try:
            _, data = self.request(
                "GET",
                "/radioportal/content.cds?action=Browse&ObjectID=alarms%7CGI40633"
                "%7CC354398&BrowseFlag=BrowseMetadata",
            )
            self.assertIn(b"/alarm/0.m3u", data)
            self.assertIn(b"Wakeup call", data)
            self.assertNotIn(b"/station/0.m3u</res>", data)
            # The alarm playlist endpoint serves the alarm stream.
            resp, pl = self.request("GET", "/alarm/0.m3u", host="p.flowlive.com")
            self.assertEqual(resp.status, 200)
            self.assertIn(b"http://alarm.example:8000/wakeup.mp3", pl)
        finally:
            with self.lounge._lock:
                self.lounge.alarm_url, self.lounge.alarm_name = saved_url, saved_name

    def test_alarm_dir_lists_alarm_streams(self):
        # With --alarms-dir, browsing the "alarms" container lists the alarm
        # streams as /alarm/<i>.m3u, each serving its own stream.
        with self.lounge._lock:
            saved = self.lounge.alarm_stations
            self.lounge.alarm_stations = [
                pls.Station("Morning", "http://a.example/m.mp3"),
                pls.Station("Noon", "http://b.example/n.mp3"),
            ]
        try:
            handler = type("H", (pls.PureHandler,), {"lounge": self.lounge})
            browse = handler._browse_results(
                handler, "Browse", {"ObjectID": ["alarms"]}
            )
            self.assertIn("<NumberReturned>2</NumberReturned>", browse)
            self.assertIn("/alarm/0.m3u", browse)
            self.assertIn("/alarm/1.m3u", browse)
            self.assertIn("Noon", browse)
            resp, pl = self.request("GET", "/alarm/1.m3u", host="p.flowlive.com")
            self.assertEqual(resp.status, 200)
            self.assertIn(b"http://b.example/n.mp3", pl)
            self.assertNotIn(b"http://a.example", pl)
        finally:
            with self.lounge._lock:
                self.lounge.alarm_stations = saved

    def test_alarm_falls_back_to_main_stations(self):
        # With no alarm options configured, an alarm item points at /alarm/0.m3u,
        # and that endpoint serves the first main station (historical behaviour).
        _, data = self.request(
            "GET",
            "/radioportal/content.cds?action=Browse&ObjectID=alarms%7CGI40633"
            "%7CC354398&BrowseFlag=BrowseMetadata",
        )
        self.assertIn(b"/alarm/0.m3u", data)
        resp, pl = self.request("GET", "/alarm/0.m3u", host="p.flowlive.com")
        self.assertEqual(resp.status, 200)
        self.assertIn(b"192.168.0.10:8000/live.mp3", pl)

    def test_simple_gettime(self):
        resp, data = self.request(
            "GET", "/radioportal/simple.cds?action=GetTime&Timezone=Europe%2FBerlin"
        )
        self.assertEqual(resp.status, 200)
        # Real portal returns plain `time=DD/MM/YYYY HH:MM:SS+HH:MM` (text/html).
        self.assertTrue(data.startswith(b"time="), data)
        self.assertIn(b"+", data)
        self.assertIn("text/html", resp.getheader("Content-Type", ""))
        # The capture shows the time-sync endpoints are no-cache + Pragma.
        self.assertEqual(resp.getheader("Cache-Control"), "no-cache")
        self.assertEqual(resp.getheader("Pragma"), "no-cache")

    def test_gettime_honours_requested_timezone(self):
        # RAF (UTC+0/1) vs Berlin (+1/+2) must differ by roughly an hour.
        _, de = self.request(
            "GET", "/radioportal/simple.cds?action=GetTime&Timezone=Europe%2FBerlin"
        )
        _, utc = self.request(
            "GET", "/radioportal/simple.cds?action=GetTime&Timezone=UTC"
        )
        # Extract the trailing offset; they should not be identical strings.
        self.assertNotEqual(de, utc)
        self.assertTrue(de.endswith((b"+01:00", b"+02:00")), de)
        self.assertTrue(utc.endswith(b"+00:00"), utc)

    def test_getsystemupdateid_uses_plain_id(self):
        _, data = self.request(
            "GET", "/radioportal/content.cds?action=GetSystemUpdateID"
        )
        self.assertIn(b"<Id>", data)
        self.assertNotIn(b"<pure:Id>", data)

    FW_ACTIONS = (
        "Browse",
        "GetSystemUpdateID",
        "Search",
        "X_AddFav",
        "X_BrowseByLetter",
        "X_ClearFav",
        "X_DMDGetSecurityNonce",
        "X_DMDGetTopupAmounts",
        "X_DMDGetTrackPrice",
        "X_DMDPurchaseTrack",
        "X_DMDTopup",
        "X_DMDUserInfo",
        "X_DeviceAttributeChanged",
        "X_GetAppletPrefs",
        "X_GetFilterList",
        "X_GetInfo",
        "X_GetNameList",
        "X_GetSoftwareUpgradeList",
        "X_GetUserInfo",
        "X_InstallApplet",
        "X_RegisterDevice",
        "X_RegisterUser",
        "X_RemoveFav",
        "X_SetAppletPrefs",
        "X_Status",
        "X_UninstallApplet",
        "X_UnregisterDevice",
    )

    def test_every_firmware_action_handled(self):
        # Every action the firmware can emit must get a 200 with a well-formed
        # SOAP body carrying the correct <u:...Response> root.
        for action in self.FW_ACTIONS:
            resp, data = self.request(
                "GET", f"/radioportal/content.cds?action={action}"
            )
            self.assertEqual(resp.status, 200, action)
            root = pls._response_element(action)
            self.assertIn(f"<u:{root}".encode(), data, action)
            self.assertIn(b"</s:Envelope>", data, action)

    def test_login_accepted_requires_cookie(self):
        # The cookie-issuing X_Login replies (phase 2 and the 88-char
        # post-registration fallback) must contain both an X_LoginResponse and
        # a Set-Cookie header (0x100b574c/0x100b600c). The 76-char session
        # login is the phase-1 predicate (Response, no cookie).
        for cred in (
            CRED_PHASE_2,
            CRED_POST_REGISTER,
            CRED_OTHER_SESSION,
        ):
            resp, data = self.login(cred)
            self.assertIn(b"X_LoginResponse", data)
            self.assertIn("sdata=", resp.getheader("Set-Cookie", ""))

    def test_playlist_endpoints(self):
        for path, ctype in (
            ("/r/27/84/8427.m3u", b"#EXTM3U"),
            ("/radio/330.asx", b"<ASX"),
        ):
            resp, data = self.request("GET", path, host="p.flowlive.com")
            self.assertEqual(resp.status, 200)
            self.assertIn(ctype, data)
            self.assertIn(b"192.168.0.10:8000/live.mp3", data)

    def test_playlist_and_browse_when_no_stream(self):
        # With no --radio-url the server still answers: an empty (header-only,
        # valid) m3u, an ASX without <REF>, and a Browse item whose <res> still
        # points at our own /station m3u (an item without <res> makes the radio
        # fail to resolve the stream and reboot — seen live 2026-12-15).
        lounge = pls.Lounge(radio_url="")
        self.assertTrue(lounge.playlist().startswith(b"#EXTM3U\n"))
        self.assertNotIn(b"http", lounge.playlist())
        self.assertIn(b"<ASX", lounge.asx())
        self.assertNotIn(b"<REF", lounge.asx())
        handler = type("H", (pls.PureHandler,), {"lounge": lounge})
        browse = handler._browse_results(handler, "Browse")
        # DIDL is escaped into <Result>; the item keeps its <res> and title.
        self.assertIn("&lt;res", browse)
        self.assertIn("/station/0.m3u", browse)
        self.assertIn("dc:title", browse)

    def test_retired_advert_endpoint_is_blank(self):
        resp, data = self.request(
            "GET", "/adverts/advert.php", host="media.thelounge.com"
        )
        self.assertEqual(resp.status, 200)
        self.assertEqual(data, b"")

    # --- hardening --------------------------------------------------------

    def test_unknown_host_rejected(self):
        resp, _ = self.request("GET", "/r/27/84/8427.m3u", host="evil.example")
        self.assertEqual(resp.status, 421)

    def test_unknown_path_404(self):
        resp, _ = self.request("GET", "/etc/passwd")
        self.assertEqual(resp.status, 404)

    def test_traversal_rejected(self):
        resp, _ = self.request("GET", "/r/../../etc/passwd.m3u")
        # Must never resolve to a file; either 404 or a local playlist is fine.
        self.assertIn(resp.status, (404, 200))
        if resp.status == 200:
            resp, data = self.request("GET", "/r/../../etc/passwd.m3u")
            self.assertIn(b"#EXTM3U", data)

    def test_default_bind_is_all_interfaces(self):
        # The radio is a separate device, so the default must be reachable.
        self.assertEqual(pls.DEFAULT_HOST, "0.0.0.0")

    def test_client_abort_does_not_break_server(self):
        # Radio-style: open a socket, send a login, close without reading.
        import socket as _socket

        for _ in range(5):
            s = _socket.create_connection(("127.0.0.1", self.port), timeout=5)
            body = (
                f"action=X_Login&pure:CredentialObject={CRED_PHASE_2}"
                "&pure:MAC=001122334455&pure:PV=231Nd"
            ).encode()
            s.sendall(
                b"POST /radioportal/content.cds HTTP/1.1\r\nHost: radio.thelounge.com\r\n"
                b"Content-Type: application/x-www-form-urlencoded\r\n"
                b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body
            )
            s.close()
        # Server still answers a normal request afterwards.
        resp, _ = self.request(
            "GET", "/radioportal/content.cds?action=GetSystemUpdateID"
        )
        self.assertEqual(resp.status, 200)


class LoggingTests(unittest.TestCase):
    """The log should be readable by default and detailed under --debug."""

    @classmethod
    def setUpClass(cls):
        cls.lounge = pls.Lounge(radio_url="http://x/live.mp3")
        cls.httpd = pls.build_server(cls.lounge, "127.0.0.1", 0)
        cls.port = cls.httpd.server_address[1]
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def _get(self, action):
        c = HTTPConnection("127.0.0.1", self.port, timeout=5)
        c.request(
            "GET",
            f"/radioportal/content.cds?action={action}",
            headers={"Host": "radio.thelounge.com"},
        )
        c.getresponse().read()
        c.close()

    def test_info_logs_readable_request_line(self):
        with self.assertLogs("pure-lounge", level="INFO") as cm:
            self._get("GetSystemUpdateID")
        joined = "\n".join(cm.output)
        self.assertIn("GetSystemUpdateID", joined)
        self.assertIn("-> 200", joined)
        # Should be human-readable, mentioning what it is.
        self.assertIn("check whether the portal data changed", joined)

    def test_debug_adds_detail(self):
        with self.assertLogs("pure-lounge", level="DEBUG") as cm:
            self._get("X_GetInfo")
        joined = "\n".join(cm.output)
        self.assertIn("request from", joined)
        self.assertIn("Host: radio.thelounge.com", joined)
        self.assertIn("response 200", joined)

    def test_describe_request(self):
        self.assertIn(
            "GetTime",
            pls.describe_request(
                "GET", "/radioportal/simple.cds", {"action": ["GetTime"]}
            ),
        )
        self.assertIn(
            "posted action",
            pls.describe_request("POST", "/radioportal/content.cds", {}),
        )
        self.assertIn(
            "X_RegisterDevice",
            pls.describe_request(
                "POST", "/radioportal/content.cds", {"action": ["X_RegisterDevice"]}
            ),
        )
        self.assertIn("m3u", pls.describe_request("GET", "/r/27/84/8427.m3u", {}))

    def test_decode_device_object(self):
        # A real X_RegisterDevice pure:DeviceObject from a Siesta Flow. It is
        # Blowfish-CBC under the constant device key and reveals model, build
        # and firmware version — but the MAC must not be exposed or logged.
        obj = unquote(
            "olzWdSLyMILd2%2Bgvxsz0ZGQPPyeLERQeZ4QktUWI62CwzXMmJ8SyZ804GTOgcWfW"
            "Wmhqu7NlYJZm%2BSccr1owltnP7COpnLXHbpz37poaNp%2BqqUTDd9erNCGQl5h4p4"
            "miWblN7akHyueNw%2BEHlk6YsmTtsZ6x60FNwTwkFOPZCnhMga2bBkPoYg%3D%3D"
        )
        device = pls.decode_device_object(obj)
        self.assertEqual(device["model"], "Siesta Flow")
        self.assertEqual(device["firmware"], "2.53.1.65.0.0.001")
        self.assertEqual(device["name"], "My Siesta Flow")
        self.assertNotIn("0021E887D63D", str(device))

    def test_decode_device_object_rejects_junk(self):
        self.assertIsNone(pls.decode_device_object(""))
        self.assertIsNone(pls.decode_device_object("not base64!!"))

    def test_decode_device_object_printable_preamble(self):
        # The 8-byte binary preamble can end in a printable byte; that byte
        # must not merge into the model (seen live: "nSiesta Flow").
        plain = (
            b"Siesta Flow&0021E887D63D&080805171A311F270100280DFFFFA3FF"
            b"&2.53.1.65.0.0.005&My Siesta Flow"
        )
        blob = base64.b64encode(
            pls.lc.Blowfish(pls.LOUNGE_KEY).encrypt_cbc(b"\x00" * 7 + b"n" + plain)
        ).decode()
        device = pls.decode_device_object(blob)
        self.assertEqual(device["model"], "Siesta Flow")
        self.assertEqual(device["firmware"], "2.53.1.65.0.0.005")


class ResponseBlobTests(unittest.TestCase):
    """The crafted pure:Response blobs must match the firmware's format:
    base64( IV(8) || Blowfish-CBC(key, IV, plaintext) || HMAC-SHA256(key, …) ).
    """

    def test_response_blob_round_trip(self):
        key = b"01234567"
        blob = pls._response_blob(key, b"hello world, this is the plaintext")
        plain = verify_response_blob(blob, key)
        self.assertEqual(
            plain[: len(b"hello world, this is the plaintext")],
            b"hello world, this is the plaintext",
        )

    def test_response_blob_rejects_wrong_key(self):
        blob = pls._response_blob(b"rightkey", b"secret")
        with self.assertRaises(AssertionError):
            verify_response_blob(blob, b"wrongkey")

    def test_register_response_layout(self):
        # The session key must not contain '&' (the firmware splits the
        # plaintext there), so use a URL-safe base64 key like the server does.
        # It must sit at plaintext[0:0x20]: the register-success path copies
        # plaintext[0:0x20] onto session+0x1924, the key the login reply's
        # Response blob must verify under.
        key = base64.urlsafe_b64encode(os.urandom(24)).rstrip(b"=")[:32]
        self.assertNotIn(b"&", key)
        blob = pls._register_response(key)
        plain = verify_response_blob(blob, pls.REGISTER_KEY)
        self.assertEqual(plain[:0x20], key)
        self.assertEqual(plain[0x20:0x21], b"&")

    def test_login_response_verifiable_under_session_key(self):
        key = os.urandom(32)
        blob = pls._login_response(key)
        verify_response_blob(blob, key)


class MultiStationTests(unittest.TestCase):
    """--stations-dir turns several .m3u/.pls files into selectable stations."""

    def _dir(self, files):
        import os
        import shutil
        import tempfile

        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        for fn, content in files.items():
            with open(os.path.join(d, fn), "w", encoding="utf-8") as fh:
                fh.write(content)
        return d

    def test_load_names_urls_and_order(self):
        d = self._dir(
            {
                "01_a.m3u": "#EXTM3U\n#EXTINF:-1,Station A\nhttp://a.example/s.mp3\n",
                "02_b.m3u": "http://b.example/radio.mp3\n",
                "03_c.pls": "[playlist]\nFile1=http://c.example/live\n",
                "notes.txt": "ignored, not a playlist\n",
            }
        )
        st = pls.load_stations_dir(d)
        self.assertEqual([s.name for s in st], ["Station A", "02_b", "03_c"])
        self.assertEqual(st[0].url, "http://a.example/s.mp3")
        self.assertEqual(st[2].url, "http://c.example/live")

    def test_browse_lists_every_station(self):
        lounge = pls.Lounge(
            stations=[
                pls.Station("Station A", "http://a.example/s.mp3"),
                pls.Station("Station B", "http://b.example/radio.mp3"),
            ]
        )
        handler = type("H", (pls.PureHandler,), {"lounge": lounge})
        # The root (ObjectID=0, the Lounge home screen the radio fetches when
        # the source is selected) lists the station items directly — the
        # "favourites shown by default" behaviour — keeping the
        # FT2|ALLITEMS|C<i> ids the radio may already have cached, with
        # parentID=0 and the required <pure:X_ParentID>.
        root = handler._browse_results(handler, "Browse", {"ObjectID": ["0"]})
        self.assertIn("<NumberReturned>2</NumberReturned>", root)
        self.assertIn('id="FT2|ALLITEMS|C0"', root)
        self.assertIn('parentID="0"', root)
        self.assertIn("/station/0.m3u", root)
        self.assertIn("/station/1.m3u", root)
        self.assertIn("Station B", root)
        self.assertIn("<pure:X_ParentID>0</pure:X_ParentID>", root)
        # Browsing a container lists every station as a selectable item with
        # parentID == the browsed id.
        browse = handler._browse_results(
            handler, "Browse", {"ObjectID": ["FT2|ALLITEMS"]}
        )
        self.assertIn("<NumberReturned>2</NumberReturned>", browse)
        self.assertIn("/station/0.m3u", browse)
        self.assertIn("/station/1.m3u", browse)
        self.assertIn("Station B", browse)
        self.assertIn("<pure:X_ParentID>FT2|ALLITEMS</pure:X_ParentID>", browse)
        # Each /station/<i>.m3u serves that station's own stream.
        self.assertIn(b"http://b.example/radio.mp3", lounge.playlist(1))
        self.assertNotIn(b"http://a.example", lounge.playlist(1))

    def test_browse_metadata_container_echoes_browsed_id(self):
        # pcap: BrowseMetadata on ObjectID=F388286 replies with
        # <container id="F388286" parentID="FT2"> and X_ParentID=FT2 -- the
        # radio matches the reply by id, so the browsed ObjectID must be
        # echoed back, not replaced with our own folder id. Seen live
        # 2026-12-15: browsing the radio's own alarms|GI40633 container while
        # we replied id="FT2|ALLITEMS" made the Lounge source menu render
        # empty until the user scrolled (which triggers BrowseDirectChildren).
        lounge = pls.Lounge(
            stations=[pls.Station("Station A", "http://a.example/s.mp3")]
        )
        handler = type("H", (pls.PureHandler,), {"lounge": lounge})
        meta = handler._browse_results(
            handler,
            "Browse",
            {"ObjectID": ["alarms|GI40633"], "BrowseFlag": ["BrowseMetadata"]},
        )
        self.assertIn('id="alarms|GI40633"', meta)
        self.assertIn('parentID="alarms"', meta)
        self.assertIn("<pure:X_ParentID>alarms</pure:X_ParentID>", meta)
        self.assertIn("favourites.radioHome", meta)
        self.assertNotIn('id="FT2|ALLITEMS"', meta)
        # A container id without a "|" falls back to parent "0".
        meta2 = handler._browse_results(
            handler,
            "Browse",
            {"ObjectID": ["lounge"], "BrowseFlag": ["BrowseMetadata"]},
        )
        self.assertIn('id="lounge"', meta2)
        self.assertIn('parentID="0"', meta2)


class UpgradeLedgerTests(unittest.TestCase):
    """The OTA ledger: a radio that has pulled the advertised image in full is
    not offered that build again (so no re-flash loop, no manual restart)."""

    BUILD = "2.53.1.66.0.0.005"

    def _lounge(self, state_file=None, readvertise=False, build=None, image=None,
                auto=False):
        # These ledger-mechanism tests pin an explicit advertised build
        # (upgrade_build_override) so the ledger is exercised independently of
        # per-radio variant derivation. auto=True leaves the override off
        # (--upgrade-build unset), so the advertised build is derived from each
        # radio's registered firmware variant instead (remember_fw).
        override = None if auto else (build or self.BUILD)
        return pls.Lounge(
            radio_url="http://x/live.mp3",
            software_upgrade={
                "internal_build": override or "",
                "build_number": override or "",
                "user_version": override or "",
                "level": "1",
                "url": "http://radio.thelounge.com/fw/u.dfu",
                "description": "Firmware update",
            },
            software_upgrade_image=image,
            upgrade_state_file=state_file,
            readvertise=readvertise,
            upgrade_build_override=override,
        )

    def _offered(self, lg, ip):
        """Whether the server would advertise an upgrade to the radio at ``ip``
        (the offer dict is non-None)."""
        return lg.upgrade_offer_for(ip) is not None

    def test_offered_until_download_then_withheld(self):
        lg = self._lounge()
        ip = "192.0.2.50"
        lg.remember_mac(ip, "0021E887D63D")
        self.assertTrue(self._offered(lg, ip))  # before the download
        lg.mark_upgraded(ip)
        self.assertFalse(self._offered(lg, ip))  # after a full download

    def test_other_radio_still_offered(self):
        lg = self._lounge()
        lg.remember_mac("192.0.2.1", "AAAAAAAAAAAA")
        lg.mark_upgraded("192.0.2.1")
        lg.remember_mac("192.0.2.2", "BBBBBBBBBBBB")
        self.assertFalse(self._offered(lg, "192.0.2.1"))  # flashed -> withheld
        self.assertTrue(self._offered(lg, "192.0.2.2"))  # other radio -> offered

    def test_build_change_alone_does_not_re_offer(self):
        # Bumping ONLY the advertised build (same served image) must NOT re-offer:
        # the ledger keys on (MAC, image), not the build string. A genuinely new
        # firmware has a different image -> test_new_image_re_offers_at_same_build.
        lg = self._lounge()
        lg.remember_mac("192.0.2.1", "0021E887D63D")
        lg.mark_upgraded("192.0.2.1")
        self.assertFalse(self._offered(lg, "192.0.2.1"))
        lg.upgrade_build_override = "2.53.1.67.0.0.005"
        self.assertFalse(self._offered(lg, "192.0.2.1"))

    def test_new_image_re_offers_at_same_build(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "ledger.json")
            lg = self._lounge(state_file=path, image=b"image-A")
            lg.remember_mac("192.0.2.1", "0021E887D63D")
            lg.mark_upgraded("192.0.2.1")
            self.assertFalse(self._offered(lg, "192.0.2.1"))
            # Same build, but a different served image -> different key -> the
            # offer comes back without touching --upgrade-build.
            lg2 = self._lounge(state_file=path, image=b"image-B")
            lg2.load_upgraded()
            lg2.remember_mac("192.0.2.1", "0021E887D63D")
            self.assertTrue(self._offered(lg2, "192.0.2.1"))
            # The original image is still remembered (not re-offered).
            lg3 = self._lounge(state_file=path, image=b"image-A")
            lg3.load_upgraded()
            lg3.remember_mac("192.0.2.1", "0021E887D63D")
            self.assertFalse(self._offered(lg3, "192.0.2.1"))

    def test_readvertise_always_offers(self):
        lg = self._lounge(readvertise=True)
        lg.remember_mac("192.0.2.1", "0021E887D63D")
        lg.mark_upgraded("192.0.2.1")
        self.assertTrue(self._offered(lg, "192.0.2.1"))

    def test_unknown_radio_not_offered(self):
        # A radio we have not identified (no MAC from a register/login this
        # session — e.g. right after a restart, before it re-registers) is NOT
        # offered: the ledger cannot be consulted, so an already-flashed radio
        # must not be re-offered. This is the restart-window fix.
        lg = self._lounge()
        self.assertFalse(self._offered(lg, "192.0.2.9"))

    # -- AUTO mode: advertise each radio a build of its own variant -----------
    def test_auto_variant_matches_radio_001(self):
        lg = self._lounge(auto=True)
        ip = "192.0.2.100"
        lg.remember_mac(ip, "0021E887D63D")
        lg.remember_fw(ip, "2.53.1.65.0.0.001")
        offer = lg.upgrade_offer_for(ip)
        self.assertIsNotNone(offer)
        for key in ("internal_build", "build_number", "user_version"):
            self.assertEqual(offer[key], "2.53.1.66.0.0.001")

    def test_auto_variant_matches_radio_005(self):
        lg = self._lounge(auto=True)
        ip = "192.0.2.140"
        lg.remember_mac(ip, "AABBCCDDEEFF")
        lg.remember_fw(ip, "2.53.1.65.0.0.005")
        self.assertEqual(
            lg.upgrade_offer_for(ip)["internal_build"], "2.53.1.66.0.0.005"
        )

    def test_auto_variant_requires_registration(self):
        # MAC known (e.g. a login after a restart) but no registered version:
        # the variant is unknown, so AUTO mode makes no offer until the radio
        # re-registers.
        lg = self._lounge(auto=True)
        ip = "192.0.2.140"
        lg.remember_mac(ip, "AABBCCDDEEFF")
        self.assertIsNone(lg.upgrade_offer_for(ip))

    def test_auto_ledger_is_per_radio(self):
        # A flashed radio is suppressed (its MAC+image is in the ledger); a
        # DIFFERENT radio (other MAC) on the same server is still offered the
        # same image, because the ledger key includes the MAC.
        lg = self._lounge(auto=True)
        a = "192.0.2.100"
        lg.remember_mac(a, "0021E887D63D")
        lg.remember_fw(a, "2.53.1.65.0.0.001")
        lg.mark_upgraded(a)
        self.assertFalse(self._offered(lg, a))
        b = "192.0.2.140"
        lg.remember_mac(b, "AABBCCDDEEFF")
        lg.remember_fw(b, "2.53.1.65.0.0.005")
        self.assertTrue(self._offered(lg, b))

    def test_variant_flip_stays_suppressed(self):
        # The 2026-12-23 regression: a .001 radio flashed with the .005-based
        # image later REPORTS .005 (the flashed .005 conwy rewrites its build
        # into NVS). The served image is byte-identical across variants, so the
        # SAME radio must stay suppressed even though its advertised build flips
        # .001 -> .005 (the old (MAC, build, image) key wrongly re-offered it).
        lg = self._lounge(auto=True, image=b"the-v10-image")
        ip = "192.0.2.100"
        lg.remember_mac(ip, "0021E887D63D")
        lg.remember_fw(ip, "2.53.1.65.0.0.001")
        lg.mark_upgraded(ip)                        # pulled as .001
        self.assertFalse(self._offered(lg, ip))
        lg.remember_fw(ip, "2.53.1.65.0.0.005")     # variant flips to .005
        self.assertFalse(self._offered(lg, ip))     # still suppressed (image key)

    def test_no_mac_tracking_when_upgrade_off(self):
        lg = pls.Lounge(radio_url="http://x/live.mp3")  # no software_upgrade
        lg.remember_mac("1.1.1.1", "0021E887D63D")
        with lg._lock:
            self.assertEqual(lg._ip_mac, {})

    def test_persists_across_restart_without_raw_mac(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "ledger.json")
            lg = self._lounge(state_file=path)
            lg.remember_mac("1.1.1.1", "0021E887D63D")
            lg.mark_upgraded("1.1.1.1")
            self.assertTrue(os.path.exists(path))
            # The raw MAC is never written, only a hash.
            with open(path, encoding="utf-8") as fh:
                self.assertNotIn("0021E887D63D", fh.read())
            # A fresh server loads the ledger and still withholds the offer.
            lg2 = self._lounge(state_file=path)
            lg2.load_upgraded()
            lg2.remember_mac("1.1.1.1", "0021E887D63D")
            self.assertFalse(self._offered(lg2, "1.1.1.1"))

    def test_resolve_state_file_anchors_to_script_dir(self):
        here = os.path.dirname(os.path.abspath(pls.__file__))
        # A bare/relative name resolves next to the server script, not the cwd.
        self.assertEqual(
            pls._resolve_state_file("pure_lounge_upgrades.json"),
            os.path.join(here, "pure_lounge_upgrades.json"),
        )
        self.assertEqual(
            pls._resolve_state_file("sub/ledger.json"),
            os.path.join(here, "sub/ledger.json"),
        )
        # An absolute path is used as given; empty/None -> in-memory (None).
        self.assertEqual(pls._resolve_state_file("/tmp/x.json"), "/tmp/x.json")
        self.assertIsNone(pls._resolve_state_file(""))
        self.assertIsNone(pls._resolve_state_file(None))

    def test_normalize_mac(self):
        self.assertEqual(pls._normalize_mac("00:21:E8:87:d6:3d"), "0021E887D63D")
        self.assertEqual(pls._normalize_mac(b"0021e887d63d"), "0021E887D63D")
        self.assertIsNone(pls._normalize_mac("nope"))
        self.assertIsNone(pls._normalize_mac(None))


class UpgradeLedgerHTTPTests(unittest.TestCase):
    """End-to-end over real HTTP: a simulated boot shows the offer, downloads the
    image in full, and the offer is then withheld — persisting across a restart.
    One radio (all requests come from 127.0.0.1)."""

    BUILD = "2.53.1.66.0.0.005"
    IMAGE = b"PURE-DFU-IMAGE-" * 200  # ~3 KB stand-in for the real .dfu
    URL = "http://radio.thelounge.com/fw/update.dfu"

    def _start(self, state_file, readvertise=False, auto=False):
        lounge = pls.Lounge(
            radio_url="http://x/live.mp3",
            software_upgrade={
                "internal_build": self.BUILD,
                "build_number": self.BUILD,
                "user_version": self.BUILD,
                "level": "1",
                "url": self.URL,
                "description": "Firmware update",
            },
            software_upgrade_image=self.IMAGE,
            upgrade_state_file=state_file,
            readvertise=readvertise,
            # By default pin the advertised build (explicit override): this suite
            # exercises the download/ledger flow over HTTP with a login (which
            # carries no firmware version). auto=True leaves the override off so
            # the advertised build is derived from the radio's registered variant.
            upgrade_build_override=None if auto else self.BUILD,
        )
        lounge.load_upgraded()
        httpd = pls.build_server(lounge, "127.0.0.1", 0)
        port = httpd.server_address[1]
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        self.addCleanup(httpd.server_close)
        self.addCleanup(httpd.shutdown)
        return port

    def _register(self, port, device_object):
        return self._req(
            port,
            "POST",
            "/radioportal/content.cds",
            body=f"action=X_RegisterDevice&pure:DeviceObject={device_object}"
            "&pure:PV=2",
        )

    def _upgrade_list(self, port):
        _, data = self._req(
            port,
            "GET",
            "/radioportal/content.cds"
            "?action=X_GetSoftwareUpgradeList&pure:SwBuild=64",
        )
        return data

    def _req(self, port, method, path, body=None):
        conn = HTTPConnection("127.0.0.1", port, timeout=5)
        hdrs = {"Host": HOST}
        if body is not None:
            hdrs["Content-Type"] = "application/x-www-form-urlencoded"
        conn.request(method, path, body=body, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        return resp, data

    def _login(self, port, mac="001122334455"):
        self._req(
            port,
            "POST",
            "/radioportal/content.cds",
            body=f"action=X_Login&pure:CredentialObject={CRED_PHASE_2}"
            f"&pure:MAC={mac}&pure:PV=x",
        )

    def _offered(self, port):
        _, data = self._req(
            port,
            "GET",
            "/radioportal/content.cds"
            "?action=X_GetSoftwareUpgradeList&pure:SwBuild=64",
        )
        return self.BUILD.encode() in data

    def _download(self, port, state):
        """GET the image, then wait until the mark is persisted. The server
        writes the ledger off the request path (after the response is sent), so
        wait for it the way a real restart would — the old process persists
        before the new one reads it."""
        resp, body = self._req(port, "GET", "/fw/update.dfu")
        self.assertEqual(resp.status, 200)
        self.assertEqual(len(body), len(self.IMAGE))  # full image delivered
        for _ in range(200):
            try:
                if os.path.getsize(state) > 2:  # non-empty JSON list written
                    return
            except OSError:
                pass
            time.sleep(0.01)
        self.fail("ledger was not persisted after a full download")

    def test_offer_withheld_after_full_download_and_persists(self):
        with tempfile.TemporaryDirectory() as d:
            state = os.path.join(d, "ledger.json")
            port = self._start(state)
            self._login(port)
            self.assertTrue(self._offered(port))  # offered before the download
            self._download(port, state)
            self.assertFalse(self._offered(port))  # withheld afterwards
            # The decision persists: a fresh server reading the same state file
            # still withholds the offer from the same radio.
            port2 = self._start(state)
            self._login(port2)
            self.assertFalse(self._offered(port2))

    def test_readvertise_offers_again(self):
        with tempfile.TemporaryDirectory() as d:
            state = os.path.join(d, "ledger.json")
            port = self._start(state)
            self._login(port)
            self._download(port, state)
            self.assertFalse(self._offered(port))
            port2 = self._start(state, readvertise=True)
            self._login(port2)
            self.assertTrue(self._offered(port2))  # ledger ignored

    def test_auto_mode_offers_registered_variant_over_http(self):
        # End-to-end AUTO mode: a .001 radio registers (DeviceObject carries its
        # version), then its MAC-less upgrade poll is answered with a .001 build
        # (one above its own), NOT the .005 default — which a .001 radio would
        # reject on screen. Proves register -> remember_fw -> variant offer.
        with tempfile.TemporaryDirectory() as d:
            state = os.path.join(d, "ledger.json")
            port = self._start(state, auto=True)
            # Before registering, the radio is unidentified -> no offer.
            self.assertNotIn(b"SoftwareUpgrade ", self._upgrade_list(port))
            self._register(
                port, make_device_object(DEVICE_MAC, build=b"2.53.1.65.0.0.001")
            )
            data = self._upgrade_list(port)
            self.assertIn(b'InternalBuild="2.53.1.66.0.0.001"', data)
            self.assertNotIn(b"2.53.1.66.0.0.005", data)  # not the .005 default


class SessionStateTests(unittest.TestCase):
    """Per-radio session/portal-key state persists across a restart, so the
    radio's stored session key still verifies and it does not have to
    re-register (which would leave it at "Sender nicht verfügbar")."""

    MAC = "0021E887D63D"  # test constant, not a real device

    def test_portal_key_survives_restart(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "sessions.json")
            key = b"session-key-0123456789abcdef!!"
            # instance 1: a register installs the key, then the radio locks in
            lg1 = pls.Lounge(session_state_file=path)
            lg1.load_session_state()
            lg1.register_key_index(self.MAC, 4)
            lg1.install_portal_key(self.MAC, key)
            lg1.note_session_mac("192.0.2.9", self.MAC)
            lg1.lock_register_key_for_ip("192.0.2.9")
            # instance 2 = a fresh process after a restart: the key is restored
            lg2 = pls.Lounge(session_state_file=path)
            lg2.load_session_state()
            self.assertEqual(lg2.portal_key_for_mac(self.MAC), key)
            st = lg2._radio_state(self.MAC)
            self.assertTrue(st.locked)

    def test_file_never_holds_a_raw_mac(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "sessions.json")
            lg = pls.Lounge(session_state_file=path)
            lg.load_session_state()
            lg.install_portal_key(self.MAC, b"x" * 30)
            raw = open(path, encoding="utf-8").read()
            self.assertNotIn(self.MAC, raw)  # keyed by a hash, not the MAC

    def test_other_radio_entry_is_preserved_on_write(self):
        # Writing radio B's state must not drop radio A's persisted entry, even
        # though A has not been seen again this run (it is only in the loaded
        # buffer, not yet hydrated into the live states).
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "sessions.json")
            lg1 = pls.Lounge(session_state_file=path)
            lg1.install_portal_key("AAAAAAAAAAAA", b"a" * 30)
            lg2 = pls.Lounge(session_state_file=path)  # restart
            lg2.load_session_state()
            lg2.install_portal_key("BBBBBBBBBBBB", b"b" * 30)  # only B seen now
            lg3 = pls.Lounge(session_state_file=path)  # restart again
            lg3.load_session_state()
            self.assertEqual(lg3.portal_key_for_mac("AAAAAAAAAAAA"), b"a" * 30)
            self.assertEqual(lg3.portal_key_for_mac("BBBBBBBBBBBB"), b"b" * 30)

    def test_disabled_writes_nothing(self):
        with tempfile.TemporaryDirectory() as d:
            lg = pls.Lounge(session_state_file=None)
            lg.load_session_state()
            lg.install_portal_key(self.MAC, b"x" * 30)
            self.assertEqual(os.listdir(d), [])  # nothing written when disabled

    def test_corrupt_file_is_ignored(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "sessions.json")
            open(path, "w", encoding="utf-8").write("not json {{")
            lg = pls.Lounge(session_state_file=path)
            lg.load_session_state()  # must not raise
            self.assertIsNone(lg.portal_key_for_mac(self.MAC))


if __name__ == "__main__":
    unittest.main(verbosity=2)
