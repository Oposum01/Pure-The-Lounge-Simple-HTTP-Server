#!/usr/bin/env python3
"""Tests for pure_lounge_server.py.

Run:  python3 -m unittest -v test_pure_lounge_server.py
Requires no third-party packages. Requests are replayed from the shapes
captured in Siesta-Flow-after-coldboot-play-lounge.pcap.
"""

import base64
import os
import re
import sys
import threading
import unittest
from http.client import HTTPConnection
from urllib.parse import unquote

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
HOST = "radio.thelounge.com"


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

    def login(self, cred):
        return self.request(
            "POST",
            "/radioportal/content.cds",
            body=f"action=X_Login&pure:CredentialObject={cred}"
            "&pure:MAC=001122334455&pure:PV=221Nd",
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

    def test_post_register_login_returns_cookie_and_ok(self):
        # After X_RegisterDevice the radio sends an 88-char credential. The
        # firmware has more than one completion path for this login: an empty
        # X_LoginResponse + Set-Cookie, or a non-empty NetworkId/Response.
        # Supply all of them, otherwise the radio falls back to registration.
        resp, data = self.login(CRED_POST_REGISTER)
        self.assertEqual(resp.status, 200)
        self.assertIn(b"X_LoginResponse", data)
        self.assertIn(b"<pure:NetworkId>1</pure:NetworkId>", data)
        self.assertIn(
            f"<pure:Response>{pls.SESSION_KEY}</pure:Response>".encode(), data
        )
        cookie = resp.getheader("Set-Cookie", "")
        self.assertIn("sdata=", cookie)
        self.assertIn("expires=", cookie)
        self.assertIn("path=/", cookie)

    def test_session_login_after_registration_uses_phase2_shape(self):
        # Once the register ack is accepted the radio sends a 76-char
        # credential. Emulating build-001 (emu-harness) shows this login is
        # judged by the session validator (0x100b4328), which accepts an
        # X_LoginResponse element plus a Set-Cookie header and REJECTS a
        # cookie-less reply. So the 76-char login gets exactly the captured
        # phase-2 shape: empty self-closing X_LoginResponse (312 bytes) plus
        # Set-Cookie.
        resp, data = self.login(CRED_SESSION)
        self.assertEqual(resp.status, 200)
        self.assertIn(b"X_LoginResponse", data)
        self.assertNotIn(b"<pure:NetworkId>", data)
        self.assertNotIn(b"<pure:Response>", data)
        self.assertIn("sdata=", resp.getheader("Set-Cookie", ""))
        self.assertEqual(len(data), 312, data)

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
        # (it is then decrypted with the device key). An empty element, or a
        # missing Set-Cookie, makes the radio re-post forever.
        for method, path, body in (
            ("POST", "/radioportal/content.cds?action=X_RegisterDevice", ""),
            ("POST", "/radioportal/content.cds", "action=X_RegisterDevice"),
            ("GET", "/radioportal/content.cds?action=X_RegisterDevice", None),
        ):
            resp, data = self.request(method, path, body=body)
            self.assertEqual(resp.status, 200, path)
            self.assertNotIn(b"<pure:Response></pure:Response>", data, path)
            self.assertIn(
                f"<pure:Response>{pls.SESSION_KEY}</pure:Response>".encode(), data, path
            )
            # The register validator accepts a non-empty NetworkId as an
            # alternative to the (session-dependent) Response decrypt.
            self.assertIn(b"<pure:NetworkId>1</pure:NetworkId>", data, path)
            self.assertIn("sdata=", resp.getheader("Set-Cookie", ""), path)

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

    def test_simple_gettime(self):
        resp, data = self.request(
            "GET", "/radioportal/simple.cds?action=GetTime&Timezone=Europe%2FBerlin"
        )
        self.assertEqual(resp.status, 200)
        # Real portal returns plain `time=DD/MM/YYYY HH:MM:SS+HH:MM` (text/html).
        self.assertTrue(data.startswith(b"time="), data)
        self.assertIn(b"+", data)
        self.assertIn("text/html", resp.getheader("Content-Type", ""))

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
        # valid) m3u, an ASX without <REF>, and a Browse item without <res>.
        lounge = pls.Lounge(radio_url="")
        self.assertTrue(lounge.playlist().startswith(b"#EXTM3U\n"))
        self.assertNotIn(b"http", lounge.playlist())
        self.assertIn(b"<ASX", lounge.asx())
        self.assertNotIn(b"<REF", lounge.asx())
        handler = type("H", (pls.PureHandler,), {"lounge": lounge})
        browse = handler._browse_results(handler, "Browse")
        # DIDL is escaped into <Result>, so an empty station yields an item
        # without a <res> (escaped form) but still a title.
        self.assertNotIn("&lt;res", browse)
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
        # Root browse returns one favourites container; the radio carries the
        # required <pure:X_ParentID> and shows it in the Lounge menu.
        root = handler._browse_results(handler, "Browse", {"ObjectID": ["0"]})
        self.assertIn("<NumberReturned>1</NumberReturned>", root)
        self.assertIn("favourites.radioHome", root)
        self.assertIn("<pure:X_ParentID>0</pure:X_ParentID>", root)
        # Browsing that container lists every station as a selectable item.
        browse = handler._browse_results(
            handler, "Browse", {"ObjectID": ["FT2|ALLITEMS"]}
        )
        self.assertIn("<NumberReturned>2</NumberReturned>", browse)
        self.assertIn("/station/0.m3u", browse)
        self.assertIn("/station/1.m3u", browse)
        self.assertIn("Station B", browse)
        # Each /station/<i>.m3u serves that station's own stream.
        self.assertIn(b"http://b.example/radio.mp3", lounge.playlist(1))
        self.assertNotIn(b"http://a.example", lounge.playlist(1))


if __name__ == "__main__":
    unittest.main(verbosity=2)
