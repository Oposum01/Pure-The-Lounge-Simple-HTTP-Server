#!/usr/bin/env python3
"""Local replacement for Pure's retired "The Lounge" portal.

Pure shut down its Lounge servers (radio.thelounge.com, p.flowlive.com, …) in
May 2023. This process answers the HTTP requests a Pure Siesta Flow / Evoke
Wi-Fi radio still makes, so its internet-radio and alarm "Lounge" source keep
working without contacting Pure. It serves only the radio's own endpoints and
never makes outbound connections itself.

Run it (see README.md for DNS/firewall setup and rationale):

    sudo python3 pure_lounge_server.py \
        --radio-url http://HOST:PORT/stream   # a stream, or a .m3u/.pls playlist
"""

from __future__ import annotations  # PEP 604 "X | None" annotations on Python 3.9

import argparse
import base64
import binascii
import contextlib
import logging
import os
import re
import signal
import socket
import sys
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn
from typing import ClassVar
from urllib.parse import parse_qs, quote, urlparse
from xml.sax.saxutils import escape as xml_escape
from zoneinfo import ZoneInfo

import lounge_crypto as lc

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

# Hostnames the radio asks our DNS (router) to resolve. Requests whose Host
# header is not in this set are refused outright (HTTP 421), so the service
# can only ever be reached under a Pure name and never answers arbitrary
# virtual hosts. The retired (ad/shop/media) hosts are included so that the
# radio's requests to them are absorbed here instead of failing DNS.
SERVICE_HOSTS = frozenset(
    {
        "radio.thelounge.com",  # the portal: login + all polling actions
        "radio.flowworld.com",  # CNAME target the portal host resolves to
        "p.flowlive.com",  # playlist (m3u) delivery
        "media.thelounge.com",  # advert media / album art (retired)
        "i.img.co",  # album-art image host (retired)
        "r.pure.com",  # product search (retired)
        "new.thelounge.com",  # editorial / help (retired)
        "connect.pure.com",  # account web pages (retired)
        "www.thelounge.com",  # account web pages (retired)
        "www.pure.com",  # upgrade info pages (retired)
    }
)

# Largest POST body we will read. The radio only ever sends short
# application/x-www-form-urlencoded login forms, so anything bigger is either
# a bug or an attempt to exhaust memory; reject it with 413.
MAX_CONTENT_LENGTH = 64 * 1024
# The URL we hand the radio in our m3u/asx and Browse result. There is no
# sensible built-in default (it must point at *your* stream), so it is required
# on the command line; this empty default only means "not configured yet".
DEFAULT_RADIO_URL = ""
# Listen on all interfaces by default: the radio is a separate device on the
# LAN and must be able to reach this server. Use --host to pin one interface.
DEFAULT_HOST = "0.0.0.0"
DEFAULT_PORT = 80

# The X_Login handshake is distinguished purely by the length of the base64
# CredentialObject the radio sends:
#   phase 1 -> 128 chars -> reply with the 64-char session key (SESSION_KEY)
#   phase 2 -> 140 chars -> reply with an empty X_LoginResponse + Set-Cookie
# The 76-char (56-byte plaintext) session login that follows an accepted
# register ack gets the same exact 312-byte phase-2 body plus the cookie.
# The 88-char fallback (and any other real size) gets the combined
# X_LoginResponse + NetworkId/Response + Set-Cookie reply, because it may be
# handled by the register-style completion test.
CRED_LEN_PHASE_1 = 128
CRED_LEN_PHASE_2 = 140
CRED_LEN_POST_REGISTER = 88
CRED_LEN_SESSION = 76
# A real credential is at least a few Blowfish blocks; keep junk/short values
# in the no-session branch.
CRED_LEN_MIN_SESSION = 64

# The portal's network id. The firmware stores it as a string, but downstream
# code likely treats it as an integer; a numeric value is safer than a word.
NETWORK_ID = "1"

# The credential is Blowfish-CBC under this constant key, recovered by running
# the firmware's own key-derivation routine (0x100a8f00) in an emulator — it is
# the same on every device. Kept here so we can *decode* what the radio sends
# (for diagnostics); the server does not need it to accept the login. See
# re/emu-harness/ and re/FIRMWARE-RE-NOTES.md.
LOUNGE_KEY = b"super secret key 54321 pure 2007"


def decode_credential(credential: str) -> bytes | None:
    """Decode a `pure:CredentialObject` back to its plaintext (for logs).

    The value is base64 of Blowfish-CBC ciphertext under :data:`LOUNGE_KEY`
    (zero IV). The plaintext is device/session data (a nonce plus a token),
    so it is normally binary — this is only used to show it under ``--debug``.

    Args:
        credential: the raw ``pure:CredentialObject`` string from the radio.

    Returns:
        The decrypted bytes, or ``None`` if the input is empty, not valid
        base64, or not a whole number of 8-byte Blowfish blocks.
    """
    if not credential:
        return None
    # Radio omits '=' padding on some phases; restore it before decoding, and
    # validate=True so junk is rejected rather than silently mis-decoded.
    try:
        raw = base64.b64decode(credential + "=" * (-len(credential) % 4), validate=True)
    except binascii.Error:
        return None
    if not raw or len(raw) % 8:  # Blowfish block size is 64 bits
        return None
    try:
        return lc.Blowfish(LOUNGE_KEY).decrypt_cbc(raw)
    except OSError:
        # conwy.app.elf (source of the Blowfish tables) not present: the
        # credential decode is debug-only, so just skip it. Login still works.
        return None


# Static key returned by the original portal in the phase-1 reply (from the
# pcap). The server does not verify the radio's credential proof — every login
# is accepted locally — so this is simply echoed back exactly as the portal did.
SESSION_KEY = "k+suO3y/h9YhWx9rYsfCNDKh3KXFceUkiSsuGzcf6nW9cfqWVCpPioqGqDOmntTS"

# English day/month abbreviations for the Set-Cookie expires date (the capture
# uses the Netscape format "Mon, 01-May-2023 09:13:22 GMT"); hardcoded so the
# output is locale-independent.
_WEEKDAYS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
_MONTHS = (
    "Jan",
    "Feb",
    "Mar",
    "Apr",
    "May",
    "Jun",
    "Jul",
    "Aug",
    "Sep",
    "Oct",
    "Nov",
    "Dec",
)


def decode_device_object(obj: str) -> dict[str, str] | None:
    """Decode the ``pure:DeviceObject`` a radio posts with ``X_RegisterDevice``.

    The object is ``base64(Blowfish-CBC(zero IV, device key,
    "model&MAC&build&version&name"))`` — the same constant device key as the
    Lounge credential. Only the human-meaningful fields are returned; the MAC
    is deliberately neither returned nor logged (see AGENTS.md).

    Args:
        obj: the ``pure:DeviceObject`` value, already URL-decoded by parse_qs.

    Returns:
        ``{"model": …, "firmware": …, "name": …}``, or ``None`` if the blob
        cannot be decoded (e.g. ``conwy.app.elf`` is absent, so the Blowfish
        tables are unavailable).
    """
    if not obj:
        return None
    try:
        raw = base64.b64decode(obj + "=" * (-len(obj) % 4), validate=True)
    except binascii.Error:
        return None
    if not raw or len(raw) % 8:  # Blowfish block size is 64 bits
        return None
    try:
        plain = lc.Blowfish(LOUNGE_KEY).decrypt_cbc(raw)
    except OSError:
        return None
    # The identity is a printable run "model&MAC&build&version&name", surrounded
    # by an 8-byte binary preamble and trailing padding; take the longest run.
    runs = re.findall(rb"[\x20-\x7e]{8,}", plain)
    if not runs:
        return None
    fields = max(runs, key=len).decode("ascii").split("&")
    if len(fields) < 4:
        return None
    return {
        "model": fields[0],
        "firmware": fields[3],
        "name": fields[4] if len(fields) > 4 else "",
    }


log = logging.getLogger("pure-lounge")

# ---------------------------------------------------------------------------
# SOAP / XML response helpers
# ---------------------------------------------------------------------------
#
# The radio expects every content.cds action reply wrapped in a SOAP envelope
# whose Body holds exactly one <u:...Response> element. The whitespace-free
# layout below matches the original portal's output byte-for-byte (the radio's
# parser is picky about the root element name, hence _response_element()).

SOAP_ENV = (
    '<?xml version="1.0" encoding="utf-8"?>'
    '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
    's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/" '
    'xmlns:pure="http://pure.com/portal/soap"><s:Body>'
    "{body}"
    "</s:Body></s:Envelope>"
)

# Most actions reply with <u:X_<action>Response>, but a few are named without
# the X_ prefix in the firmware's own response tables and in the captured
# portal replies (pcap): GetSystemUpdateID/Browse/Search/GetSearchCapabilities/
# GetSortCapabilities. Sending the wrong root name makes the radio treat the
# reply as invalid and retry, so this distinction matters.
# The DIDL-Lite root with the namespaces the radio's parser expects (verbatim
# from the portal capture). Station <item>s go between this and </DIDL-Lite>,
# and the whole document is then XML-escaped into <Result>.
_DIDL_OPEN = (
    '<DIDL-Lite xmlns:dc="http://purl.org/dc/elements/1.1/" '
    'xmlns:upnp="urn:schemas-upnp-org:metadata-1-0/upnp/" '
    'xmlns="urn:schemas-upnp-org:metadata-1-0/DIDL-Lite/" '
    'xmlns:pure="http://pure.com/portal/didllite">'
)


_NO_X_PREFIX = frozenset(
    {
        "GetSystemUpdateID",
        "Browse",
        "Search",
        "GetSearchCapabilities",
        "GetSortCapabilities",
    }
)


def _response_element(action: str) -> str:
    """Return the exact <u:...Response> root name for an action.

    Callers pass the action either as it appears on the wire (``"X_GetInfo"``,
    ``"Browse"``) or without the prefix (``"Login"``); both forms are accepted.
    """
    base = action.removeprefix("X_")
    if base in _NO_X_PREFIX:
        return f"{base}Response"
    return f"X_{base}Response"


def soap(action: str, inner: str = "") -> bytes:
    """Wrap ``inner`` XML in the SOAP envelope the radio expects.

    Args:
        action: the action name (with or without the ``X_`` prefix), used to
            pick the correct ``<u:...Response>`` root element.
        inner: already-escaped XML for the element's body (may be empty).

    Returns:
        The full envelope encoded as UTF-8 bytes.

    An empty body is written as a self-closing element (``<u:X_LoginResponse
    … />``), exactly as the captured portal did for its empty replies, so the
    reply is byte-for-byte identical (including Content-Length).
    """
    tag = _response_element(action)
    ns = 'xmlns:u="urn:schemas-upnp-org:service:ContentDirectory:1"'
    resp = f"<u:{tag} {ns}>{inner}</u:{tag}>" if inner else f"<u:{tag} {ns} />"
    return SOAP_ENV.format(body=resp).encode("utf-8")


def _esc(text: str) -> str:
    """XML-escape a value (escapes ``&``, ``<``, ``>``) via the stdlib."""
    return xml_escape(text)


# The six children conwy's upgrade handler (0x100b8cd4) requires inside a
# <SoftwareUpgrade>, in the firmware's order (xsoftwareupgrade.c). See
# re/FIRMWARE-RE-NOTES.md ("Why a replacement server can't (yet) make the radio
# offer an update") for the full decompiled detection path.
_UPGRADE_FIELDS = (
    ("InternalBuild", "internal_build"),
    ("BuildNumber", "build_number"),
    ("UserVersion", "user_version"),
    ("Level", "level"),
    ("Url", "url"),
    ("Description", "description"),
)


def _software_upgrade_entry(entry: dict[str, str]) -> str:
    """One ``<SoftwareUpgrade>`` with all six children, XML-escaped.

    The handler runs the element's *text content* through an entity decoder
    (``0x1011bab4``: ``&lt;``->``<`` …) before re-parsing it, so the nested
    markup must be escaped — the same convention this server already uses for
    ConfigData/NameList. Values default to empty for any missing key.
    """
    inner = "".join(
        f"<{tag}>{entry.get(key, '')}</{tag}>" for tag, key in _UPGRADE_FIELDS
    )
    return _esc(f"<SoftwareUpgrade>{inner}</SoftwareUpgrade>")


def software_upgrades(entry: dict[str, str] | None) -> str:
    """``<pure:SoftwareUpgrades>`` body for X_GetInfo / X_GetSoftwareUpgradeList.

    ``None`` -> the self-closing ``<pure:SoftwareUpgrades />`` that means "no
    update" (the safe default). A dict -> a populated list advertising one
    upgrade. NOTE: no on-the-wire form yet observed actually makes the radio
    show the offer (the firmware's offer oracle at 0x101b0aa0 stays empty);
    this exists to keep probing that, and is off unless explicitly enabled.
    """
    if not entry:
        return "<pure:SoftwareUpgrades />"
    return f"<pure:SoftwareUpgrades>{_software_upgrade_entry(entry)}</pure:SoftwareUpgrades>"


def _lounge_time(tz_name: str | None = None) -> str:
    """Current time formatted as the portal's ``DD/MM/YYYY HH:MM:SS±HH:MM``.

    The radio parses the GetTime reply with ``strptime("%d/%m/%Y%n%H:%M:%S")``
    — it does *not* read the offset — and applies its own timezone separately.
    So what actually matters is the *local wall-clock* in the zone the radio
    asked for; the ``±HH:MM`` suffix is cosmetic. If the radio supplied a
    ``Timezone=Area/City`` parameter we render in that zone (via zoneinfo),
    otherwise we fall back to the server's own local time.

    Args:
        tz_name: an IANA timezone name such as ``"Europe/Berlin"``, or None.

    Returns:
        The formatted timestamp string.
    """
    tz = None
    if tz_name:
        try:
            tz = ZoneInfo(tz_name)
        except (KeyError, ValueError):  # unknown/invalid zone -> server-local
            tz = None
    now = datetime.now(tz) if tz else datetime.now().astimezone()
    # strftime("%z") gives "+0200"; the portal used "+02:00", so insert a colon.
    off = now.strftime("%z") or "+0000"
    colon = f"{off[:3]}:{off[3:]}" if len(off) >= 5 else off
    return now.strftime("%d/%m/%Y %H:%M:%S") + colon


# Plain-language description of each action, keyed by the wire action name, so
# a non-expert reading the log understands what the radio is doing.
_ACTION_HELP = {
    "GetSystemUpdateID": "check whether the portal data changed",
    "X_GetNameList": "fetch region/language lists",
    "X_GetInfo": "get server time + configuration",
    "GetTime": "sync its clock",
    "X_DMDUserInfo": "fetch account/music-store info",
    "X_GetUserInfo": "fetch account info",
    "Browse": "browse stations/menus",
    "Search": "search the portal",
    "X_BrowseByLetter": "browse stations by letter",
    "X_GetFilterList": "fetch browse filters",
    "X_GetSoftwareUpgradeList": "check for firmware updates",
    "X_Status": "report its status",
    "X_RegisterDevice": "register the device",
    "X_RegisterUser": "register the user",
    "X_UnregisterDevice": "unregister the device",
    "X_AddFav": "add a favourite",
    "X_RemoveFav": "remove a favourite",
    "X_ClearFav": "clear favourites",
}


def _first(qs: dict[str, list[str]], key: str, default: str = "") -> str:
    """Return the first value of a parsed query parameter, or ``default``.

    ``parse_qs`` maps each key to a list of values (a parameter may repeat);
    the portal only ever sends one, so this is a convenience for ``qs[key][0]``
    that also tolerates a missing key.
    """
    vals = qs.get(key)
    return vals[0] if vals else default


def describe_request(method: str, path: str, qs: dict[str, list[str]]) -> str:
    """Turn a request into a short human-readable phrase for the log.

    Examples: ``"GetSystemUpdateID (check whether the portal data changed)"``,
    ``"clock sync (GetTime)"``, ``"X_Login handshake"``, ``"request playlist (m3u)"``.
    """
    action = _first(qs, "action")
    if path == "/radioportal/simple.cds" and action == "GetTime":
        return "clock sync (GetTime)"
    if action:
        help_txt = _ACTION_HELP.get(action, "portal request")
        return f"{action} ({help_txt})"
    if path == "/radioportal/content.cds" and method == "POST":
        # No action in the query string: it is in the body (X_Login puts it
        # there). The handler logs the concrete action once the body is read.
        return "login or posted action"
    if path.endswith(".m3u"):
        return "request playlist (m3u)"
    if path.endswith(".asx"):
        return "request playlist (asx)"
    return path


# ---------------------------------------------------------------------------
# Service state (created once per process)
# ---------------------------------------------------------------------------


@dataclass
class Station:
    """One selectable station: a display name and the URL the radio plays
    (a direct stream, or a .m3u/.pls playlist it follows)."""

    name: str
    url: str


@dataclass
class Lounge:
    """Configuration and shared state for the whole service.

    One instance is created in :func:`main` and attached to the handler via
    :class:`PureHandler`. It holds what the radio should be told to play plus
    the small pool of session tokens handed out during login.
    """

    # The URL the radio is told to play: either a direct audio stream
    # (http://host:port/stream) or another playlist (Shoutcast/Icecast .m3u/.pls),
    # which the radio then fetches and follows to the actual stream. This is
    # what ends up inside the m3u we serve and in the Browse <res>.
    radio_url: str = DEFAULT_RADIO_URL
    # The station title shown in the radio's menu (single-station fallback).
    stream_name: str = "Local Internet Radio"
    # Multiple selectable stations (from --stations-dir). When non-empty these
    # are what Browse returns and what the per-station playlists serve;
    # otherwise a single station is derived from radio_url/stream_name above.
    stations: list[Station] = field(default_factory=list)
    station_id: str = "local-1"
    # The original portal addressed stations as ObjectID=<container>|<station>;
    # the radio's Browse calls include such ids. Keeping a stable container id
    # means all Browse requests resolve to our single local stream.
    object_id: str = "F388286"
    prefer_local_only: bool = True
    # Optional firmware upgrade to advertise (None = advertise none, the safe
    # default). A dict with the _UPGRADE_FIELDS keys; set via --advertise-upgrade.
    # Known not to trigger the on-screen offer yet — kept for RE probing.
    software_upgrade: dict[str, str] | None = None
    # Login sessions: random token (the `sdata` cookie) -> creation time.
    # Guarded by _lock because each request runs on its own thread.
    _sessions: dict[str, float] = field(default_factory=dict)  # token -> created
    # Firmware versions already reported by the radio, so the "recognised radio"
    # log line is emitted once per build rather than on every register retry.
    _device_versions: set[str] = field(default_factory=set)
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def station_list(self) -> list[Station]:
        """Return the configured stations, or a single one derived from
        --radio-url/--stream-name (whose URL may be empty if nothing was set)."""
        if self.stations:
            return self.stations
        return [Station(self.stream_name, self.radio_url)]

    def playlist(self, index: int = 0) -> bytes:
        """Build the m3u playlist for station ``index`` (default the first).

        The ``#EXT-IMG-INF`` line is what the original p.flowlive.com returned
        and tells the radio the format (SHOUTCAST MP3 @ 128 kbps). With no
        station URL configured the playlist is empty (no entry to play), which
        is still a valid m3u the radio can parse.
        """
        stations = self.station_list()
        url = stations[index].url if 0 <= index < len(stations) else ""
        header = (
            "#EXTM3U\n"
            "#EXT-IMG-INF:IS-PLAYLIST=TRUE,StreamFormat=SHOUTCAST/SHOUTCAST,"
            "AudioFormat=MP3,Bitrate=128\n"
        )
        entry = f"{url}\n" if url else ""
        return (header + entry).encode("utf-8")

    def asx(self) -> bytes:
        """Build the equivalent ASX playlist (used by media.thelounge.com URLs).

        Uses the first station; with no URL configured the entry carries no
        ``<REF>``.
        """
        first = self.station_list()[0]
        ref = f'<REF HREF="{_esc(first.url)}" />\n' if first.url else ""
        body = (
            '<ASX version="3.0">\n'
            "<ENTRY>\n"
            f"<TITLE>{_esc(first.name)}</TITLE>\n"
            f"{ref}"
            "</ENTRY>\n"
            "</ASX>\n"
        )
        return body.encode("utf-8")


# ---------------------------------------------------------------------------
# HTTP handler
# ---------------------------------------------------------------------------


class PureHandler(BaseHTTPRequestHandler):
    """HTTP request handler implementing the parts of the Lounge API we keep.

    Only requests whose ``Host`` is a known Pure hostname are served (see
    :data:`SERVICE_HOSTS`). Routing decides between:

    * ``POST /radioportal/content.cds``  — the X_Login handshake,
    * ``GET  /radioportal/content.cds?action=…`` — the post-login polling API,
    * ``GET  /radioportal/simple.cds?action=GetTime`` — clock sync (plain text),
    * ``*.m3u`` / ``*.asx`` — the local playlist,
    * everything on a retired (ad/shop/media) host — answered blank.

    The class is subclassed per-server by :func:`build_server`, which injects
    the shared :class:`Lounge` instance as the ``lounge`` class attribute.
    """

    protocol_version = "HTTP/1.1"
    # Match the captured portal's Server header exactly. The reply body/header
    # set is otherwise identical; old libneon is picky about the response.
    server_version = "nginx"
    sys_version = ""

    def version_string(self) -> str:
        """Return the Server header value without a trailing space.

        The base class appends ``" " + sys_version``; with an empty sys_version
        that leaves a trailing space, which is a needless difference from the
        captured portal's header.
        """
        return self.server_version

    # Injected as a subclass attribute by build_server() before use.
    lounge: ClassVar[Lounge]
    # Provided by BaseHTTPRequestHandler at runtime; declared for type checkers.
    _headers_buffer: list[bytes]

    # -- connection handling ----------------------------------------------

    def setup(self) -> None:
        """Prepare a connection, bounding how long a stuck client can block us."""
        super().setup()
        # Without a timeout a half-open socket could hold a worker thread
        # (and its file descriptors) forever.
        self.connection.settimeout(30)
        # The radio's old libneon client is sensitive to a reply being split
        # across TCP segments; disable Nagle and write headers+body in one send.
        with contextlib.suppress(OSError):
            self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        # Set by _send(); read by _serve() to log the status code.
        self._status_code = 0
        log.debug(
            "connection opened from %s:%d",
            self.client_address[0],
            self.client_address[1],
        )

    def finish(self) -> None:
        """Log the connection closing (so a capture shows reuse vs. reconnect)."""
        log.debug(
            "connection closed from %s:%d",
            self.client_address[0],
            self.client_address[1],
        )
        super().finish()

    def handle_one_request(self) -> None:
        """Handle one request, tolerating the radio resetting the connection.

        The Siesta Flow closes sockets abruptly (e.g. when it abandons a
        retried login); those must not raise tracebacks in our logs.
        """
        try:
            super().handle_one_request()
        except (ConnectionResetError, BrokenPipeError, TimeoutError):
            self.close_connection = True

    def _read_body(self) -> bytes | None:
        """Read the POST body, enforcing the size limit.

        Returns:
            The body bytes (possibly empty), or ``None`` if the request was
            rejected (a 400/413 has already been sent).
        """
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._status(400)
            return None
        if length < 0 or length > MAX_CONTENT_LENGTH:
            self._status(413)  # Payload Too Large
            return None
        body = self.rfile.read(length) if length else b""
        if body and log.isEnabledFor(logging.DEBUG):
            log.debug(
                "request body (%d bytes): %s",
                len(body),
                body.decode("utf-8", "replace"),
            )
        return body

    # -- response helpers --------------------------------------------------

    def _send(
        self,
        status: int,
        body: bytes,
        ctype: str = "text/plain; charset=utf-8",
        extra: dict[str, str] | None = None,
    ) -> None:
        """Write a complete HTTP response.

        Sends the same header set, in the same order, as the original portal in
        the capture: ``Connection: keep-alive``, ``Cache-Control: private``,
        ``Accept-Ranges: bytes``, ``Ext:`` and ``X-Powered-By: ASP.NET``. The
        radio's HTTP client (an old libneon) is picky; most importantly it needs
        the explicit ``Connection: keep-alive`` or it treats the reply as
        incomplete and retries the request. Records the status for the request
        log and logs the body under ``--debug``; a client that has already hung
        up is tolerated silently.

        Args:
            status: HTTP status code.
            body: response body bytes.
            ctype: Content-Type header value.
            extra: any additional headers (e.g. ``Set-Cookie``), sent after the
                fixed portal headers and before ``X-Powered-By``.
        """
        try:
            self.send_response(status)
            self._status_code = status
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "keep-alive")
            self.send_header("Cache-Control", "private")
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("Ext", "")
            for key, value in (extra or {}).items():
                self.send_header(key, value)
            self.send_header("X-Powered-By", "ASP.NET")
            # Capture the exact header block (status line + Server + Date + the
            # above) before it is cleared, so --debug shows precisely what went
            # on the wire. The trailing CRLF terminates the header block.
            hdr_buf = self._headers_buffer
            raw_headers = b"".join(hdr_buf) + b"\r\n"
            # Write the status line, headers and body in a single send rather
            # than flush_headers() + a second body write: the captured portal
            # sent each reply as one TCP segment, and the radio's client is
            # happier with that.
            hdr_buf.clear()
            payload = raw_headers if self.command == "HEAD" else raw_headers + body
            self.wfile.write(payload)
            self.wfile.flush()
            if log.isEnabledFor(logging.DEBUG):
                log.debug(
                    "response %d raw headers:\n%s",
                    status,
                    raw_headers.decode("latin1"),
                )
                log.debug(
                    "response %d body (%d bytes):\n%s",
                    status,
                    len(body),
                    body.decode("utf-8", "replace"),
                )
        except (ConnectionResetError, BrokenPipeError):
            # The radio hung up before we finished replying; nothing to do.
            self.close_connection = True

    def _status(self, status: int) -> None:
        """Send a status-only response (no body)."""
        self._send(status, b"")

    def _xml(self, body: bytes, extra: dict[str, str] | None = None) -> None:
        """Send a 200 response carrying a SOAP/XML body."""
        self._send(200, body, "text/xml; charset=UTF-8", extra)

    # -- routing -----------------------------------------------------------

    def _host(self) -> str:
        """Return the request's Host header, lower-cased and without the port."""
        host = (self.headers.get("Host") or "").strip().lower()
        return host.split(":", 1)[0]

    # http.server dispatch methods (names fixed by the framework).
    def do_GET(self) -> None:
        """Handle an HTTP GET (used for almost every portal action)."""
        self._serve("GET")

    def do_HEAD(self) -> None:
        """Handle an HTTP HEAD (answered like GET but without a body)."""
        self._serve("HEAD")

    def do_POST(self) -> None:
        """Handle an HTTP POST (used only for the X_Login handshake)."""
        self._serve("POST")

    def _serve(self, method: str) -> None:
        """Dispatch a request and emit its single human-readable log line.

        Under ``--debug`` the raw request line and selected headers are logged
        first; afterwards one INFO line summarises ``<ip> <method> <path> ->
        <status> [<what>]`` so the operator can follow what the radio is doing.
        """
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query, keep_blank_values=True)
        what = describe_request(method, parsed.path, qs)
        if log.isEnabledFor(logging.DEBUG):
            log.debug(
                "request from %s:%d: %s %s",
                self.client_address[0],
                self.client_address[1],
                method,
                self.path,
            )
            for key, value in self.headers.items():
                log.debug("  %s: %s", key, value)
        try:
            self._dispatch(method)
        finally:
            # Always log a line, even if a handler raised: that is the most
            # useful signal when something is wrong.
            status = self._status_code or 0
            log.info(
                "%s %-4s %s -> %d  [%s]",
                self.client_address[0],
                method,
                parsed.path,
                status,
                what,
            )

    def _dispatch(self, method: str) -> None:
        """Route a request to the correct handler by host and path.

        Requests for unknown hosts are refused (421). Everything else is sent
        to the login / content / simple / playlist handlers, or answered blank
        when it targets a retired host.
        """
        host = self._host()
        if host not in SERVICE_HOSTS:
            # Only answer under a known Pure hostname; anything else gets 421.
            log.warning(
                "ignored request for unrecognised Host %r (not a Pure hostname)",
                host,
            )
            self._status(421)  # Misdirected Request
            return

        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query, keep_blank_values=True)

        # POSTs to content.cds: mostly X_Login, but the radio also posts other
        # actions (e.g. X_RegisterDevice) with action= in the query string.
        if method == "POST" and path == "/radioportal/content.cds":
            self._handle_post(qs)
            return

        # The post-login polling API lives under content.cds.
        if method in ("GET", "HEAD") and path == "/radioportal/content.cds":
            self._handle_content(qs)
            return

        # Minimal API: only GetTime is used (clock sync), as plain text.
        if method in ("GET", "HEAD") and path == "/radioportal/simple.cds":
            self._handle_simple(qs)
            return

        # Per-station playlist: /station/<i>.m3u -> that station's stream.
        # The Browse <res> points here when multiple stations are configured.
        if (
            method in ("GET", "HEAD")
            and path.startswith("/station/")
            and path.endswith(".m3u")
        ):
            try:
                idx = int(path[len("/station/") : -len(".m3u")])
            except ValueError:
                idx = 0
            self._send(200, self.lounge.playlist(idx), "audio/x-mpegurl")
            return
        # Pure playlist endpoints on p.flowlive.com (incl. the radio's saved boot
        # source like /r/..): serve the first station's stream.
        if method in ("GET", "HEAD") and path.endswith(".m3u"):
            self._send(200, self.lounge.playlist(), "audio/x-mpegurl")
            return
        if method in ("GET", "HEAD") and path.endswith(".asx"):
            self._send(200, self.lounge.asx(), "video/x-ms-asf")
            return

        # Retired advert/editorial/account/media URLs: answer blank rather than
        # 404, so the radio's UI never has to wait on a dead endpoint.
        if method in ("GET", "HEAD") and _is_retired(path, host):
            self._send(200, b"", "text/plain; charset=utf-8")
            return

        log.warning("unexpected request %s %s (host=%s) -> 404", method, path, host)
        self._status(404)

    # -- POST bodies (X_Login and friends) ---------------------------------

    def _handle_post(self, qs: dict[str, list[str]]) -> None:
        """Handle a POST to ``content.cds``: X_Login, or any other posted action.

        The radio puts ``action=`` either in the query string (as it does for
        e.g. ``X_RegisterDevice``) or in the body (as it does for ``X_Login``),
        so the action is taken from the query string first and the body second.

        Args:
            qs: the parsed query string of the request URL.
        """
        body = self._read_body()
        if body is None:
            return
        try:
            # parse_qs already performs percent-decoding (and +->space); do NOT
            # unquote the body first, or the credential is decoded twice and a
            # '+' becomes a space, corrupting base64 credentials containing '+'.
            form = parse_qs(body.decode("utf-8", "replace"), keep_blank_values=True)
        except Exception:
            self._status(400)
            return

        action = _first(qs, "action") or _first(form, "action")
        if action == "X_Login":
            self._handle_login(form)
            return

        response_inner = f"<pure:Response>{SESSION_KEY}</pure:Response>"
        if action == "X_RegisterDevice":
            self._log_firmware(_first(form, "pure:DeviceObject"))
            # The register validator (0x100b3a98) accepts a non-empty
            # NetworkId as an alternative to a decryptable Response. The
            # Response path depends on a login session that may not exist yet
            # (an unregistered radio), so a NetworkId lets registration
            # complete on its own.
            response_inner = (
                f"<pure:NetworkId>{NETWORK_ID}</pure:NetworkId>" + response_inner
            )

        # Any other POSTed action (e.g. X_RegisterDevice/X_RegisterUser, the
        # favourites edits, music-store calls): acknowledge with the matching
        # root AND the pieces the firmware checks for completion.
        #
        # xregisterdevice.c validates the reply by walking its elements and
        # treating it as success only when a <NetworkId> or <pure:Response>
        # element has a NON-EMPTY value (the Response is decrypted under the
        # device key). An empty element fails and the radio re-posts forever.
        log.info("radio posted %s (acknowledged)", action or "unknown action")
        self._xml(
            soap(action or "Unknown", response_inner),
            {"Set-Cookie": self._session_cookie()},
        )

    def _issue_session(self) -> str:
        """Create and remember a session token; return it for a ``Set-Cookie``."""
        # The captured portal's sdata value is base64 of 144 random bytes
        # (192 chars, no '=' padding), URL-encoded ('+'->%2B, '/'->%2F).
        # Emit exactly that shape: a raw base64 value with '+', '/' and '='
        # is not stored by the radio, which then re-sends "Cookie: sdata="
        # empty forever and the login loops (see re/FIRMWARE-RE-NOTES.md).
        token = base64.b64encode(os.urandom(144)).decode("ascii").rstrip("=")
        token = quote(token, safe="")
        with self.lounge._lock:
            self.lounge._sessions[token] = time.time()
        return token

    def _session_cookie(self) -> str:
        """Return a ``Set-Cookie`` value in the captured portal's format."""
        # The capture uses the old Netscape cookie date with dashes and no
        # spaces ("expires=Mon, 01-May-2023 09:13:22 GMT"); formatdate()
        # would emit the RFC 1123 form with spaces, which the radio's cookie
        # parser does not accept. English names are hardcoded so the output
        # does not depend on the server's locale.
        t = time.gmtime(time.time() + 86400)
        expires = (
            f"{_WEEKDAYS[t.tm_wday]}, {t.tm_mday:02d}-{_MONTHS[t.tm_mon - 1]}-"
            f"{t.tm_year} {t.tm_hour:02d}:{t.tm_min:02d}:{t.tm_sec:02d} GMT"
        )
        return f"sdata={self._issue_session()}; expires={expires}; path=/"

    def _log_firmware(self, device_object: str) -> None:
        """Log the radio's model and firmware version, once per version seen.

        The radio sends its identity (model, MAC, build, firmware, name) in
        ``X_RegisterDevice``; :func:`decode_device_object` extracts everything
        but the MAC. Emitting the firmware version is valuable because the
        Lounge protocol differs between ``conwy`` builds (v5.1 = build 001,
        v5.1a = 005, v5.1_US = 008).

        Args:
            device_object: the ``pure:DeviceObject`` value from the POST body.
        """
        device = decode_device_object(device_object)
        if device is None:
            return
        with self.lounge._lock:
            if device["firmware"] in self.lounge._device_versions:
                return
            self.lounge._device_versions.add(device["firmware"])
        log.info(
            "recognised radio: %s, firmware %s", device["model"], device["firmware"]
        )

    def _handle_login(self, form: dict[str, list[str]]) -> None:
        """Handle the X_Login handshake.

        The radio POSTs ``action=X_Login&pure:CredentialObject=…&pure:MAC=…
        &pure:PV=…``. We do not verify the credential; the phase is inferred
        from its length and answered to match the original portal:

        * phase 1 (128-char credential): reply with :data:`SESSION_KEY`;
        * phase 2 (140-char credential): reply with an empty ``X_LoginResponse``
          and a ``Set-Cookie: sdata=…`` header, exactly as captured;
        * the 76-char session login (post-registration): the exact phase-2
          shape. Emulating build-001 shows this login is judged by the session
          validator (0x100b4328), which ACCEPTS an ``X_LoginResponse`` element
          plus a ``Set-Cookie`` header and REJECTS a cookie-less reply — so the
          cookie is mandatory here, and the empty 312-byte body is the
          capture-proven wire shape;
        * any other real credential (88 or an unrecognised size) at least
          :data:`CRED_LEN_MIN_SESSION` long: the combined reply, because the
          register-style completion test may be in play.

        Args:
            form: the parsed POST body.
        """
        credential = _first(form, "pure:CredentialObject")
        # The phase is identified by credential length alone; the other fields
        # the radio sends (MAC, PV) are not used. See re/FIRMWARE-RE-NOTES.md.
        if len(credential) == CRED_LEN_PHASE_1:
            log.info("login phase 1 (128-char credential) -> sending session key")
        elif len(credential) == CRED_LEN_PHASE_2:
            log.info("login phase 2 (140-char credential) -> establishing session")
        elif len(credential) >= CRED_LEN_MIN_SESSION:
            if len(credential) == CRED_LEN_POST_REGISTER:
                log.info(
                    "post-registration login (88-char credential) -> "
                    "establishing session"
                )
            elif len(credential) == CRED_LEN_SESSION:
                log.info(
                    "post-registration session login (76-char credential) -> "
                    "establishing session"
                )
            else:
                log.info(
                    "login (%d-char credential) -> session-completing reply",
                    len(credential),
                )
        else:
            log.info("login with unexpected credential length %d", len(credential))
        # With the recovered key we can also show the (binary) plaintext.
        plain = decode_credential(credential)
        if plain is not None:
            log.debug("credential plaintext (%d bytes): %s", len(plain), plain.hex())
        else:
            log.debug("credential could not be decoded (len=%d)", len(credential))

        if len(credential) == CRED_LEN_PHASE_1:
            # Phase 1: hand back the fixed session key and NO cookie, exactly as
            # the captured portal did (its phase-1 reply had no Set-Cookie).
            self._xml(soap("Login", f"<pure:Response>{SESSION_KEY}</pure:Response>"))
        elif len(credential) in (CRED_LEN_PHASE_2, CRED_LEN_SESSION):
            # Session established: hand out a local, server-side session token.
            # The 76-char post-registration session login gets the same exact
            # 312-byte body as the captured phase 2; the session validator
            # (0x100b4328 in build-001) requires the Set-Cookie header here.
            self._xml(soap("Login"), {"Set-Cookie": self._session_cookie()})
        elif len(credential) >= CRED_LEN_MIN_SESSION:
            # Every session-completing login is checked by one of the
            # firmware's two predicates (xlogin.c phase 2, or xregisterdevice.c
            # NetworkId/Response). Supply all the completion elements so the
            # radio cannot fall back to X_RegisterDevice again, regardless of
            # which credential length this firmware state produced.
            self._xml(
                soap(
                    "Login",
                    f"<pure:NetworkId>{NETWORK_ID}</pure:NetworkId>"
                    f"<pure:Response>{SESSION_KEY}</pure:Response>",
                ),
                {"Set-Cookie": self._session_cookie()},
            )
        else:
            # Junk/empty credential: still answer so the radio proceeds, but
            # don't hand out a session.
            self._xml(soap("Login"))

    # -- content.cds -------------------------------------------------------

    def _handle_content(self, qs: dict[str, list[str]]) -> None:
        """Serve the post-login polling API (``/radioportal/content.cds``).

        Every request carries ``?action=…``; the reply is a SOAP envelope with
        the matching ``<u:…Response>`` root. The maintainable subset is
        implemented precisely; retired ad/shop/registration actions are
        acknowledged with an empty envelope so the radio is never left waiting.
        """
        action = _first(qs, "action")

        if action == "GetSystemUpdateID":
            # A monotonically changing id; the radio only uses it to notice that
            # the portal data changed. A constant is fine. The inner element is
            # <Id> (not <pure:Id>), matching the original portal.
            self._xml(soap(action, "<Id>1</Id>"))
            return

        if action == "X_GetNameList":
            # Region/language lists the radio uses to build its menus. We offer
            # a single region; the entities are intentionally double-escaped
            # because the radio un-escapes once when parsing the NameList.
            self._xml(
                soap(
                    action,
                    "<pure:NameList>&lt;upnp:region&gt;GB{United Kingdom}"
                    "&lt;/upnp:region&gt;</pure:NameList>",
                )
            )
            return

        if action == "X_GetInfo":
            # Server time + ConfigData. The ConfigData carries only the status
            # poll interval; every original third-party endpoint (adverts,
            # editorial, album art, …) has been removed. The empty
            # <pure:SoftwareUpgrades/> tells the radio there is no firmware
            # update. Time is rendered in the zone the radio asked for.
            tz = _first(qs, "pure:Timezone") or _first(qs, "Timezone") or None
            now = _lounge_time(tz)
            config = (
                '&lt;Entry Key="StatusUpdateInterval" Value="10" UpdateID="1" /&gt;'
            )
            self._xml(
                soap(
                    action,
                    (
                        f"<pure:CurrentTime>{_esc(now)}</pure:CurrentTime>"
                        "<pure:UserInfo>&lt;RegRadioCount&gt;1&lt;/RegRadioCount&gt;"
                        "</pure:UserInfo>"
                        f"{software_upgrades(self.lounge.software_upgrade)}"
                        f"<pure:ConfigData>{config}</pure:ConfigData>"
                    ),
                )
            )
            return

        if action == "X_DMDUserInfo":
            # Music-store user info. We never decrypt the request and answer
            # with an empty Response ("no purchases/credit"), disabling the shop.
            self._xml(soap(action, "<pure:Response></pure:Response>"))
            return

        if action == "X_GetUserInfo":
            # Account info; report one registered radio, nothing else.
            self._xml(
                soap(
                    action,
                    "<pure:UserInfo>&lt;RegRadioCount&gt;1&lt;/RegRadioCount&gt;"
                    "</pure:UserInfo>",
                )
            )
            return

        if action in ("Browse", "X_BrowseByLetter", "Search"):
            # Browse walks a container tree (root -> folder -> stations);
            # Search/X_BrowseByLetter return the flat station list.
            self._xml(soap(action, self._browse_results(action, qs)))
            return

        if action == "X_GetFilterList":
            # The fields the radio may ask for in browse results.
            self._xml(
                soap(
                    action,
                    "<pure:FilterList>dc:title,upnp:class,desc" "</pure:FilterList>",
                )
            )
            return

        if action == "X_GetSoftwareUpgradeList":
            # Firmware update check (xsoftwareupgrade.c). An empty upgrade list
            # is the correct "no upgrade available" answer: the radio only
            # downloads when a <SoftwareUpgrade> entry (InternalBuild /
            # BuildNumber / Version / Url) is present, so we advertise none.
            # There is no separate update host in the firmware — it all goes
            # through this portal call and X_GetInfo's <SoftwareUpgrades/>.
            sw = self.lounge.software_upgrade
            self._xml(soap(action, software_upgrades(sw) if sw else ""))
            return

        if action in ("X_Status", "X_GetAppletPrefs"):
            # Status reports and applet preferences: harmless empty acks.
            self._xml(soap(action))
            return

        if action in (
            "X_AddFav",
            "X_RemoveFav",
            "X_ClearFav",
            "X_DeviceAttributeChanged",
            "X_SetAppletPrefs",
            "X_InstallApplet",
            "X_UninstallApplet",
            "X_RegisterUser",
            "X_RegisterDevice",
            "X_UnregisterDevice",
            "X_DMDGetTrackPrice",
            "X_DMDGetTopupAmounts",
            "X_DMDTopup",
            "X_DMDPurchaseTrack",
            "X_DMDGetSecurityNonce",
        ):
            # Retired features (favourites sync, registration, music-store
            # purchases, applet management): acknowledge, store nothing locally.
            # The reply needs a NON-EMPTY <pure:Response> (see _handle_post)
            # plus a Set-Cookie, or the firmware treats it as incomplete and
            # retries; registration also accepts a NetworkId.
            inner = f"<pure:Response>{SESSION_KEY}</pure:Response>"
            if action == "X_RegisterDevice":
                inner = f"<pure:NetworkId>{NETWORK_ID}</pure:NetworkId>" + inner
            log.debug("ignoring retired action %s (acknowledged)", action)
            self._xml(
                soap(action, inner),
                {"Set-Cookie": self._session_cookie()},
            )
            return

        # Unknown action: still return a well-formed (empty) response so the
        # radio does not treat the portal as broken.
        log.debug("unknown content action %r -> empty response", action)
        self._xml(soap(action or "Unknown"))

    def _browse_results(self, action: str, qs: dict | None = None) -> str:
        """Build a Browse/Search reply as an ESCAPED DIDL-Lite document.

        This reproduces the original portal's shape *exactly* (captured in the
        pcap), because the radio shows "connection could not be established --
        check your service status" if anything is off:

        * The "Lounge" is the device's *favourites* folder. The id prefix the
          radio stored for its saved station is ``FT2|ALLITEMS|C<n>``, so the
          folder is ``FT2|ALLITEMS`` (parent ``FT2``) and the stations are its
          ``FT2|ALLITEMS|C<i>`` children. Browsing the root (``ObjectID=0``)
          returns that one *container*; browsing the container returns the
          station *items*; the user then cycles the items with the up/down keys.
        * Every reply carries ``<pure:X_ParentID>`` (the parentID of the
          returned objects) right after ``</Result>`` -- the real portal always
          sent it and the radio rejects a Browse that lacks it.
        * Items use ``object.item.audioItem.audioBroadcast.netRadio`` with a
          SHOUTCAST ``<res>``; the container uses the portal's
          ``...favourites.radioHome`` class. The whole DIDL is XML-escaped into
          ``<Result>`` (sending it raw makes the radio reject the menu).
        """
        qs = qs or {}
        stations = self.lounge.station_list()
        fav, fav_parent, fav_title = "FT2|ALLITEMS", "FT2", "Internet Radio"
        if action == "Browse":
            object_id = _first(qs, "ObjectID", "0")
            flag = _first(qs, "BrowseFlag", "BrowseDirectChildren")
        else:  # Search / X_BrowseByLetter -> the flat station list
            object_id, flag = fav, "BrowseDirectChildren"

        def item(i, st, parent, oid=None):
            oid = oid or f"{parent}|C{i}"
            res = (
                '<res protocolInfo="SHOUTCAST/SHOUTCAST:*:MP3:*" bitrate="16000">'
                f"http://p.flowlive.com/station/{i}.m3u</res>"
                if st.url
                else ""
            )
            return (
                f'<item id="{oid}" parentID="{parent}" restricted="1" '
                'bookmarked="1">'
                f"<dc:title>{_esc(st.name)}</dc:title>"
                "<upnp:class>object.item.audioItem.audioBroadcast.netRadio"
                "</upnp:class>"
                f"<dc:description>{_esc(st.name)}</dc:description>"
                "<upnp:genre>Internet Radio</upnp:genre>"
                "<upnp:region>DE</upnp:region>"
                "<upnp:recordable>0</upnp:recordable>"
                f"{res}</item>"
            )

        def folder(parent):
            return (
                f'<container id="{fav}" parentID="{parent}" '
                f'childCount="{len(stations)}" restricted="1" searchable="0" '
                'sorted="1">'
                f"<dc:title>{_esc(fav_title)}</dc:title>"
                "<upnp:class>object.container.storageFolder.directory."
                "favourites.radioHome</upnp:class></container>"
            )

        if flag == "BrowseMetadata":
            if object_id in ("0", ""):  # the root container itself
                inner = (
                    '<container id="0" parentID="-1" childCount="1" '
                    'restricted="1" searchable="0"><dc:title>Root</dc:title>'
                    "<upnp:class>object.container</upnp:class></container>"
                )
                x_parent, n = "-1", 1
            elif "|C" in object_id:  # a station item -> echo its id back
                tail = object_id.rsplit("C", 1)[-1]
                idx = int(tail) if tail.isdigit() and int(tail) < len(stations) else 0
                parent = object_id.rsplit("|", 1)[0]
                inner = (
                    item(idx, stations[idx], parent, oid=object_id) if stations else ""
                )
                x_parent, n = parent, 1
            else:  # a container (the favourites folder)
                inner = folder(fav_parent)
                x_parent, n = fav_parent, 1
        elif object_id in ("0", ""):  # root children -> the one favourites folder
            inner = folder("0")
            x_parent, n = "0", 1
        else:  # inside a container -> the station items (parentID == browsed id)
            inner = "".join(item(i, st, object_id) for i, st in enumerate(stations))
            x_parent, n = object_id, len(stations)

        didl = _DIDL_OPEN + inner + "</DIDL-Lite>"
        return (
            f"<Result>{_esc(didl)}</Result>"
            f"<pure:X_ParentID>{_esc(x_parent)}</pure:X_ParentID>"
            f"<NumberReturned>{n}</NumberReturned><TotalMatches>{n}</TotalMatches>"
            "<UpdateID>0</UpdateID>"
        )

    # -- simple.cds --------------------------------------------------------

    def _handle_simple(self, qs: dict[str, list[str]]) -> None:
        """Serve ``/radioportal/simple.cds`` — only GetTime is used.

        The real portal answered GetTime with plain text (``time=…`` as
        ``text/html``), *not* XML; the radio parses that for clock sync, so we
        must reproduce the exact shape rather than a SOAP envelope.
        """
        action = _first(qs, "action")
        if action == "GetTime":
            tz = _first(qs, "Timezone") or None
            body = f"time={_lounge_time(tz)}".encode()
            self._send(200, body, "text/html; charset=utf-8")
            return
        # Anything else on this endpoint: harmless empty ack.
        self._xml(soap(action or "Unknown"))

    # -- logging -----------------------------------------------------------

    def log_message(self, fmt: str, *args) -> None:
        """Route BaseHTTPRequestHandler's own messages to --debug only.

        The default access log is noisy; our own structured line in _serve()
        is what users see at INFO level.
        """
        log.debug("%s - %s", self.address_string(), fmt % args)


def _is_retired(path: str, host: str) -> bool:
    """Return True for endpoints that only existed to advertise/shop/phone home.

    These are answered with an empty 200 so the radio never waits on (or,
    worse, reaches out to) a dead third-party endpoint. Matching is by host or
    by a path prefix, deliberately broad so nothing is missed.
    """
    retired_prefixes = (
        "/adverts/",  # in-app advertisements
        "/defaultobject/",  # default album art
        "/contentsearch/",  # PURE product search
        "/editorial",  # editorial content feed
        "/l/api/",  # short-link / analytics API
        "/uk/api/",  # editorial API
        "/mobile/help",  # help pages
        "/me",  # account web pages
    )
    retired_hosts = {
        "media.thelounge.com",
        "i.img.co",
        "r.pure.com",
        "new.thelounge.com",
        "connect.pure.com",
        "www.thelounge.com",
        "www.pure.com",
    }
    return host in retired_hosts or path.startswith(retired_prefixes)


# ---------------------------------------------------------------------------
# Threaded HTTP server
# ---------------------------------------------------------------------------


class Server(ThreadingMixIn, HTTPServer):
    """Thread-per-connection HTTP server with quiet client-disconnect handling.

    Each request runs on its own daemon thread so a slow client can't block the
    radio's burst of requests. Error handling is trimmed so ordinary resets
    (which the Siesta Flow produces) don't dump tracebacks into the log.
    """

    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 16

    def __init__(
        self,
        addr: tuple[str, int],
        handler: type[BaseHTTPRequestHandler],
    ) -> None:
        """Bind to ``addr``; switch to IPv6 automatically for IPv6 addresses."""
        if ":" in addr[0]:
            self.address_family = socket.AF_INET6
        super().__init__(addr, handler)

    def handle_error(
        self,
        request: socket.socket | tuple[bytes, socket.socket],
        client_address: tuple[str, int],
    ) -> None:
        """Don't spray tracebacks for ordinary client disconnects."""
        exc = sys.exc_info()[1]
        if isinstance(exc, (ConnectionResetError, BrokenPipeError, TimeoutError)):
            log.debug("client %s disconnected", client_address)
            return
        super().handle_error(request, client_address)


def build_server(lounge: Lounge, host: str, port: int) -> Server:
    """Create the threaded server, binding the shared :class:`Lounge` to it.

    The handler class is subclassed per-server so the shared state reaches the
    request threads via a class attribute (httptools instantiate the handler
    themselves, so there is no other injection point).
    """
    handler = type("BoundPureHandler", (PureHandler,), {"lounge": lounge})
    return Server((host, port), handler)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def load_stations_dir(path: str) -> list[Station]:
    """Scan ``path`` for .m3u/.m3u8/.pls files and build an ordered station list.

    Station name = the ``#EXTINF`` title if present, else the file name without
    extension. Station URL = the first stream line (http[s]) in the file, or a
    ``FileN=`` entry for .pls. Files are taken in sorted file-name order, so a
    ``01_``/``02_`` prefix controls the menu order.
    """
    stations: list[Station] = []
    try:
        names = sorted(os.listdir(path))
    except OSError as exc:
        log.error("cannot read --stations-dir %s: %s", path, exc)
        return stations
    for fn in names:
        if not fn.lower().endswith((".m3u", ".m3u8", ".pls")):
            continue
        name = os.path.splitext(fn)[0]
        url = ""
        try:
            with open(os.path.join(path, fn), encoding="utf-8", errors="replace") as fh:
                for raw in fh:
                    line = raw.strip()
                    if not line:
                        continue
                    if line.startswith("#EXTINF:"):
                        if "," in line:
                            name = line.split(",", 1)[1].strip() or name
                    elif line.lower().startswith("file") and "=" in line:
                        url = line.split("=", 1)[1].strip()  # .pls: FileN=URL
                        break
                    elif "://" in line:
                        url = line  # first plain stream/playlist URL
                        break
                    # else: skip [playlist], NumberOfEntries=, Title1=, comments
        except OSError as exc:
            log.warning("skipping %s: %s", fn, exc)
            continue
        if url:
            stations.append(Station(name, url))
    return stations


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse command-line arguments (see the project README for examples)."""
    parser = argparse.ArgumentParser(
        description="Local replacement for Pure's retired 'The Lounge' portal. "
        "Answers only the radio's own service requests and disables "
        "all obsolete third-party (ads/shop/telemetry) behaviour."
    )
    parser.add_argument(
        "--host",
        default=DEFAULT_HOST,
        help=f"Interface to bind (default: {DEFAULT_HOST} = all interfaces; "
        "pin a single address if you prefer)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=DEFAULT_PORT,
        help=f"Port to listen on (default: {DEFAULT_PORT})",
    )
    parser.add_argument(
        "--radio-url",
        "--stream-url",
        dest="radio_url",
        default=DEFAULT_RADIO_URL,
        metavar="URL",
        help="URL the radio should play. Either a direct audio stream "
        "(http://host:port/stream.mp3) or a playlist the radio will follow "
        "(a Shoutcast/Icecast .m3u or .pls). Optional: if omitted the server "
        "serves an empty playlist (you can still use it for the other "
        "endpoints). Placed in the m3u we serve and in the Browse result.",
    )
    parser.add_argument(
        "--stream-name",
        default="Local Internet Radio",
        help="Display name of the station (single-station mode)",
    )
    parser.add_argument(
        "--stations-dir",
        metavar="DIR",
        help="Directory of .m3u/.m3u8/.pls files; each becomes a selectable "
        "station in the radio's Browse menu (name from #EXTINF or the file "
        "name, ordered by file name). When it yields any stations it takes "
        "precedence over --radio-url.",
    )
    parser.add_argument(
        "--debug",
        "-d",
        "--verbose",
        "-v",
        dest="debug",
        action="store_true",
        help="Enable detailed debugging output (raw requests, "
        "headers, bodies, credential plaintext)",
    )
    parser.add_argument(
        "--advertise-upgrade",
        action="store_true",
        help="Advertise a firmware upgrade in X_GetInfo/X_GetSoftwareUpgradeList "
        "(RE probing only; the radio is not known to act on it yet, and no real "
        "image is served unless you point --upgrade-url at one). Off by default.",
    )
    parser.add_argument(
        "--upgrade-build",
        metavar="VER",
        default="2.53.1.66.0.0.005",
        help="Version to advertise when --advertise-upgrade is set "
        "(default: %(default)s, one build above the shipped 2.53.1.65).",
    )
    parser.add_argument(
        "--upgrade-url",
        metavar="URL",
        default="",
        help="Url offered for the advertised upgrade (left empty = no real image).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """Configure logging, start the server and run until interrupted.

    Returns:
        Process exit status (0 on clean shutdown, 1 if the socket could not be
        bound, e.g. port <1024 without privileges).
    """
    args = parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.debug else logging.INFO,
        format=(
            "%(asctime)s  %(message)s"
            if not args.debug
            else "%(asctime)s [%(levelname)s] %(message)s"
        ),
        datefmt="%H:%M:%S" if not args.debug else "%Y-%m-%d %H:%M:%S",
    )

    stations: list[Station] = []
    if args.stations_dir:
        stations = load_stations_dir(args.stations_dir)
        if stations:
            log.info(
                "loaded %d station(s) from %s: %s",
                len(stations),
                args.stations_dir,
                ", ".join(s.name for s in stations),
            )
        else:
            log.warning(
                "no stations found in %s; falling back to --radio-url",
                args.stations_dir,
            )
    upgrade: dict[str, str] | None = None
    if args.advertise_upgrade:
        upgrade = {
            "internal_build": args.upgrade_build,
            "build_number": args.upgrade_build,
            "user_version": args.upgrade_build,
            "level": "1",
            "url": args.upgrade_url,
            "description": "Firmware update",
        }
        log.warning(
            "ADVERTISING firmware upgrade %s (url=%s) -- RE probing; "
            "the radio is not known to act on this yet",
            args.upgrade_build,
            args.upgrade_url or "(none)",
        )
    lounge = Lounge(
        radio_url=args.radio_url,
        stream_name=args.stream_name,
        stations=stations,
        software_upgrade=upgrade,
    )
    if not stations and not args.radio_url.strip():
        log.info("no stations and no --radio-url set: Browse/playlists will be empty")
    try:
        httpd = build_server(lounge, args.host, args.port)
    except PermissionError:
        log.error(
            "permission denied binding %s:%d (port <1024 needs root)",
            args.host,
            args.port,
        )
        return 1
    except OSError as exc:
        log.error("cannot start server: %s", exc)
        return 1

    def _stop(_signum: int, _frame: object) -> None:
        """SIGINT/SIGTERM handler: ask serve_forever() to return cleanly."""
        log.info("shutting down")
        # shutdown() blocks until serve_forever() exits, so call it off-thread
        # to avoid deadlocking against the signal handler.
        threading.Thread(target=httpd.shutdown, daemon=True).start()

    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGTERM, _stop)

    plays = (
        f"{len(lounge.station_list())} station(s)"
        if stations
        else (args.radio_url or "(no stream configured)")
    )
    log.info("serving on http://%s:%d (radio plays: %s)", args.host, args.port, plays)
    log.info(
        "running %s (modified %s)",
        os.path.abspath(__file__),
        time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(os.path.getmtime(__file__))),
    )
    log.info(
        "waiting for the radio; each request will be logged below "
        "(use --debug for detail)"
    )
    try:
        httpd.serve_forever()
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
