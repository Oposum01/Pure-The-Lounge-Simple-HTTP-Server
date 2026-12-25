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
import hashlib
import hmac
import json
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
from urllib.parse import parse_qs, quote, unquote, urlparse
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
        # re/conwy.app.elf (source of the Blowfish tables) not present: the
        # credential decode is debug-only, so just skip it. Login still works.
        return None


# Static key returned by the original portal in the phase-1 reply (from the
# pcap). The server does not verify the radio's credential proof — every login
# is accepted locally — so this is simply echoed back exactly as the portal did.
SESSION_KEY = "k+suO3y/h9YhWx9rYsfCNDKh3KXFceUkiSsuGzcf6nW9cfqWVCpPioqGqDOmntTS"

# Key the firmware uses to verify the <pure:Response> blob in the
# X_RegisterDevice reply: session+0x1718 after the boot KDF (0x100a75f8 ->
# 0x100a7304), which is LOUNGE_KEY (32 bytes, keylen 32 at +0x173c) on a fresh
# boot (emulation val005g/h). BUT once a radio has registered once it writes a
# "mac_<MAC>" record to NVS_AREA_PORTAL and the session loader overwrites
# session+0x1718 with the MAC string (observed live 2026-12-15: the 00:57 run
# verified under LOUNGE_KEY, the 01:00 run only under the MAC) — so the register
# handler rotates candidates (LOUNGE_KEY, device MAC, --register-key overrides,
# "50501212") until one verifies. "50501212" itself is the key the firmware keeps
# at session+0x1740 (the credential/DeviceObject side).
REGISTER_KEY = LOUNGE_KEY

# A <pure:Response> blob on the wire is base64 of:
#     IV(8) || Blowfish-CBC(key, IV, plaintext) || HMAC-SHA256(key, IV||ct)
# (verified against build-005 firmware under emulation: the 0x1011f274
# "transform" is HMAC-SHA256 and the cipher is the same Blowfish as the
# credential). Register replies are keyed with REGISTER_KEY and carry
# plaintext = session_key || '&' || filler; login replies carry a blob keyed
# under the radio's *current* session+0x1924 (detected from the incoming
# credential, default 32 zero bytes). See re/FIRMWARE-RE-NOTES.md.
_RESPONSE_IV = b"\x11\x22\x33\x44\x55\x66\x77\x88"


def _response_blob(key: bytes, plaintext: bytes) -> str:
    """Build a ``pure:Response`` value the firmware's validator will accept.

    Args:
        key: the 8-byte register key or the 32-byte session key.
        plaintext: the data to encrypt (padded to a Blowfish block multiple).

    Returns:
        base64 of ``IV || ciphertext || HMAC-SHA256(key, IV||ciphertext)``.
    """
    pad = plaintext + b"\x00" * (-len(plaintext) % 8)
    body = _RESPONSE_IV + lc.Blowfish(key).encrypt_cbc(pad, _RESPONSE_IV)
    return base64.b64encode(body + hmac.new(key, body, hashlib.sha256).digest()).decode(
        "ascii"
    )


def _device_object_plaintext(device_object: str) -> bytes | None:
    """Decrypt a ``pure:DeviceObject`` value to its plaintext (or ``None``)."""
    cleaned = re.sub(r"[^A-Za-z0-9+/=]", "", device_object)
    try:
        raw = base64.b64decode(cleaned + "=" * (-len(cleaned) % 4), validate=False)
        return lc.Blowfish(LOUNGE_KEY).decrypt_cbc(raw)
    except (OSError, ValueError, binascii.Error):
        return None


def _register_response(session_key: bytes, key: bytes = REGISTER_KEY) -> str:
    """Craft the ``X_RegisterDevice`` reply's ``pure:Response`` blob.

    plaintext = session_key || '&' || filler. Emulation-verified (val005u/v/x):
    the register-success path copies decrypted-plaintext[0:0x20] onto
    session+0x1924, so the session key goes at offset 0. ``key`` is the
    register key (REGISTER_KEY = LOUNGE_KEY unless overridden).
    """
    return _response_blob(key, session_key + b"&" + b"A" * 0x60)


def _login_response(session_key: bytes) -> str:
    """Craft a login-reply ``pure:Response`` blob verifiable under the session key."""
    return _response_blob(session_key, b"login-ok-0123456789abcdef")


# A fresh boot leaves session+0x1924 as 32 zero bytes (proven live: the
# 76-char CredentialObject decrypts under a zero key to "1&<MAC>\0\0"+nonce).
_ZERO_SESSION_KEY = b"\x00" * 32


def _credential_session_key(credential: str, installed: bytes | None) -> bytes:
    """Return the key the radio's ``session+0x1924`` currently holds.

    The CredentialObject is ``base64(IV(8) || Blowfish-CBC(session+0x1924,
    IV, "1&<MAC>" + nonce))`` with no MAC. Decrypting it under the
    register-installed key vs 32 zero bytes and matching the ``1&<12 hex>``
    prefix identifies which one the radio has live (fresh boot: zeros — the
    login reply's Response blob must verify under exactly this key, see the
    phase-1 validator 0x100b447c in re/FIRMWARE-RE-NOTES.md).

    Args:
        credential: the raw ``pure:CredentialObject`` string.
        installed: the session key handed out in our latest register reply.

    Returns:
        The detected 32-byte session key, defaulting to 32 zero bytes.
    """
    try:
        raw = base64.b64decode(credential + "=" * (-len(credential) % 4), validate=True)
    except binascii.Error:
        return _ZERO_SESSION_KEY
    if len(raw) < 16 or len(raw) % 8:
        return _ZERO_SESSION_KEY
    cred_iv, cred_ct = raw[:8], raw[8:]
    for key in (installed, _ZERO_SESSION_KEY):
        if not key:
            continue
        try:
            cred_pt = lc.Blowfish(key).decrypt_cbc(cred_ct, cred_iv)
        except OSError:
            return _ZERO_SESSION_KEY  # no ELF tables: cannot detect
        if re.fullmatch(rb"1&[0-9A-Fa-f]{12}", cred_pt[:14]):
            return key
    return _ZERO_SESSION_KEY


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


def _device_mac(device_object: str) -> bytes | None:
    """Extract the 12-hex-digit MAC from a ``pure:DeviceObject`` (or ``None``).

    On a previously-registered radio the NVS portal record ("mac_<MAC>") can
    override session+0x1718 with the MAC string, so the MAC is a register-key
    candidate alongside LOUNGE_KEY. The MAC is used only as a key candidate —
    never logged (see AGENTS.md).
    """
    plain = _device_object_plaintext(device_object)
    if plain is None:
        return None
    m = re.search(rb"&([0-9A-Fa-f]{12})&", plain)
    return m.group(1).upper() if m else None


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
        cannot be decoded (e.g. ``re/conwy.app.elf`` is absent, so the Blowfish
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
    # The identity is "model&MAC&build&version&name" preceded by an 8-byte
    # binary preamble and followed by padding. Skipping the preamble matters:
    # if its last byte is printable it would merge into the model ("nSiesta
    # Flow", seen live 2026-12-15). Take the longest printable run after it.
    runs = re.findall(rb"[\x20-\x7e]{8,}", plain[8:])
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


def _normalize_mac(value: str | bytes | None) -> str | None:
    """Return a bare 12-hex-uppercase MAC from any separator form, or ``None``.

    Accepts ``00:21:E8:…``, ``0021e8…`` or the ``bytes`` form
    :func:`_device_mac` returns. The MAC is used only as an opaque ledger key
    (hashed before it is stored) and is never logged (see AGENTS.md).
    """
    if value is None:
        return None
    if isinstance(value, bytes):
        value = value.decode("ascii", "ignore")
    hexed = re.sub(r"[^0-9A-Fa-f]", "", value).upper()
    return hexed if len(hexed) == 12 else None


def _upgrade_token(mac: str, image_fp: str) -> str:
    """Opaque OTA-ledger key for a (MAC, image) pair.

    A SHA-256 of ``"<MAC>|<image-fp>"``, so the state file never stores a raw
    device MAC, and so swapping the served image (new ``image_fp``) changes the
    key and re-enables the offer automatically (``image_fp`` is a fingerprint of
    the image bytes; empty when no image).

    The advertised build is deliberately NOT part of the key: the served image
    is byte-identical across regional variants, so a radio that reports a
    different variant after flashing -- e.g. a ``.001`` unit that flips to
    ``.005`` once the flashed ``.005`` conwy rewrites its build into NVS -- must
    stay suppressed, not be re-offered the same image under a new build string.
    """
    return hashlib.sha256(f"{mac}|{image_fp}".encode("ascii")).hexdigest()


def _session_token(mac: str) -> str:
    """Opaque key for the session-state file, so it never stores a raw MAC.

    A SHA-256 of ``"session|<MAC>"``: distinct from :func:`_upgrade_token` so the
    two state files can never share a key, and one-way so the persisted
    per-radio session key (see :meth:`Lounge.load_session_state`) is filed under
    a hash, not the device's address.
    """
    return hashlib.sha256(f"session|{mac}".encode("ascii")).hexdigest()


def _bump_build(version: str | None) -> str | None:
    """The build to advertise to a radio running firmware ``version``.

    The radio only shows an upgrade whose build is strictly newer AND of its
    own variant: a ``.001`` radio rejects a ``.005`` offer ("no update
    available") even though the number is higher (live-confirmed). So we take
    the radio's reported version, bump its 4th dotted field by one, and keep
    everything else -- crucially the trailing ``.001`` / ``.005`` / ``.008``
    variant. ``2.53.1.65.0.0.001`` -> ``2.53.1.66.0.0.001``; ``...005`` ->
    ``...66.0.0.005`` (identical to the historic default, so a radio already in
    the ledger under that build stays suppressed). ``None`` if the version is
    missing or not in the expected dotted form (then the radio is not offered).
    """
    if not version:
        return None
    parts = version.split(".")
    if len(parts) < 4 or not parts[3].isdigit():
        return None
    parts[3] = str(int(parts[3]) + 1)
    return ".".join(parts)


def _resolve_state_file(path: str | None) -> str | None:
    """Resolve the OTA ledger path.

    Empty/None -> None (in-memory only). A bare or relative name is anchored
    next to this server script, not the process's working directory, so the
    ledger is found and written in the same place however the server is
    launched (e.g. ``python3 /opt/pure/pure_lounge_server.py`` from any cwd).
    An absolute path is used as given.
    """
    if not path:
        return None
    if not os.path.isabs(path):
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), path)
    return path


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


_UPGRADE_FIELDS = (
    ("InternalBuild", "internal_build"),
    ("BuildNumber", "build_number"),
    ("UserVersion", "user_version"),
    ("Level", "level"),
    ("Url", "url"),
    ("Description", "description"),
)


def _software_upgrade_entry(entry: dict[str, str]) -> str:
    """One self-closing ``<SoftwareUpgrade .../>`` with the six fields as
    ATTRIBUTES, XML-escaped.

    conwy's upgrade handler (head 0x100b70d8) feeds the element's decoded text
    to an ATTRIBUTE sub-parser (0x1005cbf8): the six recognised fields have to
    be *attributes* of ``<SoftwareUpgrade/>``, NOT child elements. With child
    elements the sub-parser returns NULL, the recognised-field count never
    reaches the required 6, the decision at 0x100b8834 is never called and the
    offer oracle (0x101b0aa0) stays empty -- which is why every earlier
    child-element form was silently rejected. Proven in the qemu-meta emulator
    against a live conwy memory snapshot (attribute form -> oracle 0->1,
    child-element form -> stays 0) and confirmed live on the radio.

    The handler runs the text through an entity decoder (0x10119eb8) before
    re-parsing, so the whole element is XML-escaped (``<``->``&lt;`` ...); the
    attribute quotes stay literal, which is exactly what the decoder yields.
    Values default to empty for any missing key.
    """
    attrs = " ".join(f'{tag}="{entry.get(key, "")}"' for tag, key in _UPGRADE_FIELDS)
    return _esc(f"<SoftwareUpgrade {attrs}/>")


def software_upgrades(entry: dict[str, str] | None) -> str:
    """``<pure:SoftwareUpgrades>`` body for X_GetInfo / X_GetSoftwareUpgradeList.

    ``None`` -> the self-closing ``<pure:SoftwareUpgrades />`` that means "no
    update" (the safe default). A dict -> a populated list advertising one
    upgrade, with the fields as ATTRIBUTES (see _software_upgrade_entry); this
    form makes the firmware's offer oracle fire. Off unless --advertise-upgrade.
    """
    if not entry:
        return "<pure:SoftwareUpgrades />"
    return (
        f"<pure:SoftwareUpgrades>{_software_upgrade_entry(entry)}"
        "</pure:SoftwareUpgrades>"
    )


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


def _status_detail(body: bytes) -> str:
    """Summarise an ``X_Status`` POST for the log.

    The radio reports playback as ``action=X_Status&pure:Status=<value>`` where
    ``<value>`` is a percent-encoded ``ObjectID=…&pure:Action=Start|Stop|Update``
    string (firmware ``xstatus.c``). ``Start`` is "now playing this object",
    ``Stop`` is "stopped" — so after a standby wake, a ``Stop`` (or a missing
    ``Start``) is the radio telling us it did not resume the stream. Returns a
    short ``Action ObjectID`` summary, or ``""`` if nothing useful is present.
    """
    text = body.decode("utf-8", "replace")
    marker = "pure:Status="
    i = text.find(marker)
    if i < 0:
        return ""
    # pure:Status is the last body field; its value is percent-encoded once, so
    # a single unquote restores the inner key=value pairs for parse_qs.
    inner = parse_qs(unquote(text[i + len(marker) :]), keep_blank_values=True)
    action = _first(inner, "pure:Action")
    obj = _first(inner, "ObjectID")
    return " ".join(b for b in (action, obj) if b)


def describe_request(method: str, path: str, qs: dict[str, list[str]]) -> str:
    """Turn a request into a short human-readable phrase for the log.

    Examples: ``"GetSystemUpdateID (check whether the portal data changed)"``,
    ``"clock sync (GetTime)"``, ``"X_Login handshake"``, ``"request playlist (m3u)"``.
    """
    action = _first(qs, "action")
    if path == "/radioportal/simple.cds" and action == "GetTime":
        return "clock sync (GetTime)"
    if action in ("Browse", "X_BrowseByLetter", "Search"):
        # Show WHAT the radio asks to resolve: BrowseMetadata on a saved item
        # id is how it re-resolves the current station on a wake, before it
        # fetches the .m3u. If that id is one we don't echo back, the radio
        # shows "Sender nicht verfügbar" and never requests the playlist.
        obj = _first(qs, "ObjectID")
        flag = _first(qs, "BrowseFlag")
        extra = " ".join(p for p in (flag, obj) if p)
        help_txt = _ACTION_HELP.get(action, "browse stations/menus")
        return f"{action} ({help_txt}){f': {extra}' if extra else ''}"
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


# Per-radio register/session crypto state is keyed by the radio's MAC on the
# Lounge (see _RadioState). With more than one radio the register-key
# rotation/lock and the installed session key must NOT be shared, or a second
# radio clobbers the first's state (its register blob then verifies under the
# wrong candidate and it re-registers forever). The MAC is the radio's true
# identity, carried in the request payload (X_RegisterDevice's encrypted
# DeviceObject, X_Login's cleartext pure:MAC), so it survives a DHCP IP change
# and never collapses two radios behind one proxy/NAT IP — which a transport-IP
# key would. The MAC-less GET polls are routed back to a MAC via _mac_by_ip
# (see note_session_mac). `""` is a shared fallback bucket, used only when a
# request's MAC cannot be determined.
_DEFAULT_RADIO = ""


@dataclass
class _RadioState:
    """Register/session crypto state for one radio (keyed by MAC on the Lounge)."""

    # Session key K handed out in this radio's latest X_RegisterDevice reply
    # (plaintext [0:0x20] of the crafted Response); the radio may store it at
    # session+0x1924. Used as a candidate when detecting the live login key.
    portal_key: bytes | None = None
    # Register Response blob key-candidate rotation (LOUNGE_KEY, device MAC,
    # --register-key overrides, "50501212"): advance one per register request
    # until one verifies, then lock it once the radio is past the login.
    register_key_idx: int = 0
    active_key_idx: int = 0
    locked: bool = False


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
    # Separate stream(s) for the radio's alarm source (the ``alarms|…`` items
    # it keeps in NVS, e.g. ``alarms|GI40633|C354398``). From --alarm-url /
    # --alarms-dir; when neither is set the alarm falls back to the main
    # stations (the historical behaviour: alarm played station 0).
    alarm_url: str = ""
    alarm_stations: list[Station] = field(default_factory=list)
    alarm_name: str = "Alarm"
    station_id: str = "local-1"
    # The original portal addressed stations as ObjectID=<container>|<station>;
    # the radio's Browse calls include such ids. Keeping a stable container id
    # means all Browse requests resolve to our single local stream.
    object_id: str = "F388286"
    prefer_local_only: bool = True
    # Login sessions: random token (the `sdata` cookie) -> creation time.
    # Guarded by _lock because each request runs on its own thread.
    _sessions: dict[str, float] = field(default_factory=dict)  # token -> created
    # Extra candidate keys for the register Response blob, from repeatable
    # --register-key options (used to probe a specific radio's NVS-loaded
    # key). The register reply rotates LOUNGE_KEY, the device MAC, these and
    # "50501212" until one verifies.
    extra_register_keys: tuple[bytes, ...] = ()
    # Optional firmware upgrade to advertise (None = none, the safe default).
    # A dict with the _UPGRADE_FIELDS keys; set via --advertise-upgrade. Emitted
    # as ATTRIBUTES of <SoftwareUpgrade/> (see _software_upgrade_entry).
    software_upgrade: dict[str, str] | None = None
    # Firmware image bytes served at the advertised Url when the radio accepts
    # the offer (--upgrade-image). None -> the download 404s (offer shown,
    # nothing to flash). Served at the path component of software_upgrade["url"].
    software_upgrade_image: bytes | None = None
    # Firmware versions already reported by the radio, so the "recognised radio"
    # log line is emitted once per build rather than on every register retry.
    _device_versions: set[str] = field(default_factory=set)
    # Per-radio register/session crypto state (session key, register-key
    # rotation and lock), keyed by MAC so two radios never share one slot — see
    # _RadioState. The fresh-boot KDF gives LOUNGE_KEY, but once a radio has
    # registered it writes a "mac_<MAC>" portal record to its NVS and the
    # session loader overwrites session+0x1718 with the MAC string (observed
    # live: the 2026-12-15 00:57 run worked under LOUNGE_KEY, the 01:00 run only
    # under the MAC), so each radio needs its own rotation and lock. A register
    # blob that fails to decrypt is ignored, +0x1924 keeps stale residue and the
    # login loops; once any polling request arrives the radio is past the login,
    # so the candidate in use verified — lock it. Guarded by _lock.
    _radio_states: dict[str, _RadioState] = field(default_factory=dict)
    # Path of the JSON file that persists each radio's session/portal-key state
    # across restarts, so a server restart does NOT invalidate the session key
    # the radio stored at its last register: without it the radio's session
    # login no longer verifies, it re-registers, and after re-registering it
    # sits at the menu showing "Sender nicht verfügbar" instead of resuming the
    # last station. Keyed by _session_token(MAC) (a hash), so the file never
    # holds a raw MAC; values are the portal key + the register-key rotation/
    # lock. None -> in-memory only (resets on restart). Set via
    # --session-state-file. Entries loaded at startup live in _persisted_states
    # until the matching radio is first seen this run (then hydrated into
    # _radio_states). Guarded by _lock.
    session_state_file: str | None = None
    _persisted_states: dict[str, _RadioState] = field(default_factory=dict)
    # Source IP -> last-seen MAC: the bridge that routes the MAC-less GET polls
    # (simple.cds/content.cds) back to the right radio's state. Populated from
    # every register/login (which carry the MAC). In memory only, never logged.
    # Guarded by _lock.
    _mac_by_ip: dict[str, str] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock)
    # --- OTA upgrade ledger ------------------------------------------------
    # Path of the JSON file that remembers which radios already pulled the
    # advertised build, so the upgrade is not offered again after it has been
    # flashed (the radio's reported version never changes across a flash, so a
    # naive "offer if older" would loop). None -> in-memory only (resets on
    # restart). Set via --upgrade-state-file.
    upgrade_state_file: str | None = None
    # Ignore the ledger and advertise to every radio again (manual re-flash).
    readvertise: bool = False
    # Explicit build to advertise (--upgrade-build). None -> AUTO: derive each
    # radio's advertised build from its own registered firmware version (see
    # _bump_build), so a .001 radio is offered a .001 build it accepts and a
    # .005 radio a .005 one. An explicit value is advertised to every radio as
    # given (legacy behaviour / manual override).
    upgrade_build_override: str | None = None
    # Ledger entries: SHA-256("<MAC>|<build>|<image-fp>") so the file never
    # holds a raw device MAC. Guarded by _lock.
    _upgraded: set[str] = field(default_factory=set)
    # client source IP -> radio MAC, learned at login/register while an upgrade
    # is advertised. In memory only, never logged. Guarded by _lock.
    _ip_mac: dict[str, str] = field(default_factory=dict)
    # client source IP -> registered firmware version (e.g. "2.53.1.65.0.0.001"),
    # learned at X_RegisterDevice while an upgrade is advertised. Picks the
    # per-radio advertised variant in AUTO mode. In memory only, never logged.
    # Guarded by _lock.
    _ip_fw: dict[str, str] = field(default_factory=dict)
    # Fingerprint of the advertised image bytes, folded into the ledger key so a
    # changed --upgrade-image re-offers even at the same build. Computed once.
    _upgrade_image_fp: str = field(default="", init=False)

    def __post_init__(self) -> None:
        self._upgrade_image_fp = (
            hashlib.sha256(self.software_upgrade_image).hexdigest()[:16]
            if self.software_upgrade_image is not None
            else ""
        )

    def station_list(self) -> list[Station]:
        """Return the configured stations, or a single one derived from
        --radio-url/--stream-name (whose URL may be empty if nothing was set)."""
        if self.stations:
            return self.stations
        return [Station(self.stream_name, self.radio_url)]

    def alarm_station_list(self) -> list[Station]:
        """Return the alarm stream(s): --alarms-dir entries, else the single
        --alarm-url, else fall back to the main stations (alarm plays station
        0, as before alarm options existed)."""
        if self.alarm_stations:
            return self.alarm_stations
        if self.alarm_url.strip():
            return [Station(self.alarm_name, self.alarm_url)]
        return self.station_list()

    def alarm_playlist(self, index: int = 0) -> bytes:
        """Build the m3u playlist for alarm stream ``index`` (like
        :meth:`playlist` but over the alarm stations)."""
        stations = self.alarm_station_list()
        url = stations[index].url if 0 <= index < len(stations) else ""
        header = (
            "#EXTM3U\n"
            "#EXT-IMG-INF:IS-PLAYLIST=TRUE,StreamFormat=SHOUTCAST/SHOUTCAST,"
            "AudioFormat=MP3,Bitrate=128\n"
        )
        entry = f"{url}\n" if url else ""
        return (header + entry).encode("utf-8")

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

    # --- OTA upgrade ledger ------------------------------------------------

    def remember_mac(self, ip: str, mac: str | None) -> None:
        """Tie a radio's source IP to its MAC, so a later upgrade check or
        download from the same IP can be attributed to the device.

        Only kept while an upgrade is advertised; the MAC stays in memory and is
        never logged (see AGENTS.md).
        """
        if mac is None or self.software_upgrade is None:
            return
        with self._lock:
            self._ip_mac[ip] = mac

    def remember_fw(self, ip: str, version: str | None) -> None:
        """Record the firmware version a radio reported at X_RegisterDevice, so
        the MAC-less upgrade polls from the same IP can be offered a build of
        that radio's own variant (AUTO mode; see _bump_build).

        Only kept while an upgrade is advertised; in memory only, never logged.
        """
        if version is None or self.software_upgrade is None:
            return
        with self._lock:
            self._ip_fw[ip] = version

    # -- per-radio register/session state (keyed by MAC) --------------------
    def _radio_state(self, mac: str | None) -> _RadioState:
        """This radio's register/session state (created on first use). Caller
        must hold ``_lock``. Keyed by MAC; ``mac is None`` -> the shared
        fallback bucket, used only when a request's MAC cannot be determined."""
        key = mac or _DEFAULT_RADIO
        st = self._radio_states.get(key)
        if st is None:
            # First time this radio is seen this run: seed from the persisted
            # session state (if any) so its stored session key still verifies
            # after a server restart and it does not have to re-register.
            seed = self._persisted_states.get(_session_token(key)) if mac else None
            st = (
                _RadioState(
                    portal_key=seed.portal_key,
                    register_key_idx=seed.register_key_idx,
                    active_key_idx=seed.active_key_idx,
                    locked=seed.locked,
                )
                if seed is not None
                else _RadioState()
            )
            self._radio_states[key] = st
        return st

    def note_session_mac(self, ip: str, mac: str | None) -> None:
        """Record the IP->MAC bridge used to route the MAC-less GET polls back
        to a radio. Always on (independent of the OTA ledger's _ip_mac). Never
        logged."""
        if mac is None:
            return
        with self._lock:
            self._mac_by_ip[ip] = mac

    def register_key_index(self, mac: str | None, ncandidates: int) -> int:
        """Pick this radio's register-key candidate index, advancing its own
        rotation unless it is locked. Per radio (by MAC), so two radios never
        share a rotation cursor or lock."""
        with self._lock:
            st = self._radio_state(mac)
            if st.locked:
                idx = st.active_key_idx % ncandidates
            else:
                idx = st.register_key_idx % ncandidates
                st.register_key_idx = (idx + 1) % ncandidates
            st.active_key_idx = idx
            return idx

    def install_portal_key(self, mac: str | None, key: bytes) -> None:
        """Record the session key handed out in this radio's register reply,
        and persist it (with the current rotation/lock) so it survives a
        restart."""
        with self._lock:
            self._radio_state(mac).portal_key = key
            snap = self._session_snapshot_locked() if self.session_state_file else None
        if snap is not None:
            self._write_session_state(snap)

    def portal_key_for_mac(self, mac: str | None) -> bytes | None:
        """The session key last installed for this radio (or ``None``).

        Goes through :meth:`_radio_state`, which hydrates from the persisted
        session state on first use — so after a restart the radio's stored
        session key is recognised and it does not re-register.
        """
        with self._lock:
            return self._radio_state(mac).portal_key

    def lock_register_key_for_ip(self, ip: str) -> None:
        """Lock the register-key candidate for the radio polling from ``ip`` (it
        is past the login, so its candidate verified). Routed by IP because the
        polls carry no MAC; the IP->MAC bridge (note_session_mac) maps it back
        to the radio, falling back to the shared bucket if the IP is unseen."""
        with self._lock:
            self._radio_state(self._mac_by_ip.get(ip)).locked = True
            snap = self._session_snapshot_locked() if self.session_state_file else None
        if snap is not None:
            self._write_session_state(snap)

    # -- session-state persistence (survives a restart) ---------------------
    def _session_snapshot_locked(self) -> dict[str, dict]:
        """Build the JSON snapshot of every radio's session state. Caller holds
        ``_lock``. Merges the still-unseen persisted entries with the live
        states (keyed by _session_token(MAC)); only states that actually carry a
        portal key are written."""
        merged: dict[str, _RadioState] = dict(self._persisted_states)
        for mac, st in self._radio_states.items():
            if mac == _DEFAULT_RADIO or st.portal_key is None:
                continue
            merged[_session_token(mac)] = st
        return {
            tok: {
                "k": base64.b64encode(st.portal_key).decode("ascii"),
                "ri": st.register_key_idx,
                "ai": st.active_key_idx,
                "lk": st.locked,
            }
            for tok, st in merged.items()
            if st.portal_key is not None
        }

    def load_session_state(self) -> None:
        """Load the persisted per-radio session state at startup (if a file is
        set). Populates _persisted_states, hydrated into _radio_states the first
        time each radio is seen this run."""
        path = self.session_state_file
        if not path or not os.path.exists(path):
            return
        try:
            with open(path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, ValueError) as exc:
            log.warning("cannot read session state file %s: %s", path, exc)
            return
        if not isinstance(data, dict):
            return
        loaded: dict[str, _RadioState] = {}
        for tok, rec in data.items():
            if not isinstance(rec, dict):
                continue
            try:
                key_b64 = rec.get("k")
                portal_key = base64.b64decode(key_b64) if key_b64 else None
                loaded[str(tok)] = _RadioState(
                    portal_key=portal_key,
                    register_key_idx=int(rec.get("ri", 0)),
                    active_key_idx=int(rec.get("ai", 0)),
                    locked=bool(rec.get("lk", False)),
                )
            except (ValueError, TypeError):
                continue
        with self._lock:
            self._persisted_states.update(loaded)
        log.info("loaded %d persisted radio session(s) from %s", len(loaded), path)

    def _write_session_state(self, snapshot: dict[str, dict]) -> None:
        """Atomically write the session-state snapshot to the state file (if
        set)."""
        path = self.session_state_file
        if not path:
            return
        tmp = f"{path}.tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(snapshot, fh)
            os.replace(tmp, path)
        except OSError as exc:
            log.warning("cannot write session state file %s: %s", path, exc)

    def _advertised_build_locked(self, ip: str) -> str | None:
        """The build string to advertise to the radio at ``ip``. An explicit
        --upgrade-build wins; otherwise AUTO mode derives it from the radio's
        registered firmware variant (see _bump_build). ``None`` when AUTO mode
        has not seen this radio register (so its variant is unknown) -> caller
        must not offer. Caller holds ``_lock``."""
        if self.upgrade_build_override is not None:
            return self.upgrade_build_override
        return _bump_build(self._ip_fw.get(ip))

    def upgrade_offer_for(self, ip: str) -> dict[str, str] | None:
        """The ``<SoftwareUpgrade>`` dict to advertise to the radio at ``ip``,
        or ``None`` to advertise no update.

        ``None`` when: no upgrade is configured; the radio is unidentified
        (no MAC known from a register/login this session -- e.g. right after a
        restart, before it re-registers); its advertised variant can't be
        determined (AUTO mode, not seen register); or it has already pulled this
        exact build (ledger), unless ``--readvertise``. Requiring a known MAC is
        what keeps a just-restarted server from re-offering a build to a radio
        that already flashed it before the radio re-identifies itself.
        """
        up = self.software_upgrade
        if up is None:
            return None
        with self._lock:
            mac = self._ip_mac.get(ip)
            if mac is None:
                return None
            build = self._advertised_build_locked(ip)
            if build is None:
                return None
            if not self.readvertise:
                token = _upgrade_token(mac, self._upgrade_image_fp)
                if token in self._upgraded:
                    return None
            return {**up, "internal_build": build,
                    "build_number": build, "user_version": build}

    def mark_upgraded(self, ip: str) -> None:
        """Record that the radio at ``ip`` has pulled the build it was offered
        in full; persisted so it is not re-offered, across restarts too. Uses
        the same per-radio build as the offer, so the ledger key matches."""
        up = self.software_upgrade
        if up is None:
            return
        with self._lock:
            mac = self._ip_mac.get(ip)
            if mac is None:
                return
            build = self._advertised_build_locked(ip)
            if build is None:
                return
            token = _upgrade_token(mac, self._upgrade_image_fp)
            if token in self._upgraded:
                return
            self._upgraded.add(token)
            snapshot = sorted(self._upgraded)
        self._save_upgraded(snapshot)
        log.info(
            "radio pulled the full image; build %s will not be offered to it "
            "again (use --readvertise, or clear %s, to re-offer)",
            build,
            self.upgrade_state_file or "the in-memory ledger",
        )

    def load_upgraded(self) -> None:
        """Load the persisted upgrade ledger at startup (if a file is set)."""
        path = self.upgrade_state_file
        if not path or not os.path.exists(path):
            return
        try:
            with open(path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, ValueError) as exc:
            log.warning("cannot read upgrade state file %s: %s", path, exc)
            return
        if isinstance(data, list):
            with self._lock:
                self._upgraded.update(str(t) for t in data)
            log.info("loaded %d upgrade ledger entries from %s", len(data), path)

    def _save_upgraded(self, snapshot: list[str]) -> None:
        """Atomically write the ledger snapshot to the state file (if set)."""
        path = self.upgrade_state_file
        if not path:
            return
        tmp = f"{path}.tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(snapshot, fh)
            os.replace(tmp, path)
        except OSError as exc:
            log.warning("cannot write upgrade state file %s: %s", path, exc)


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
        no_cache: bool = False,
        log_body: bool = True,
        close_conn: bool = False,
    ) -> bool:
        """Write a complete HTTP response.

        Returns True if the full response (headers + body) was written, False if
        the client hung up mid-reply (a reset/broken pipe was caught). Most
        callers ignore this; the firmware download uses it to tell a complete
        image transfer from a truncated one.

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
            no_cache: send ``Cache-Control: no-cache`` + ``Pragma: no-cache``
                instead of ``private`` — the capture shows the portal did that
                on the time-sync endpoints (simple.cds GetTime, X_GetInfo).
        """
        try:
            self.send_response(status)
            self._status_code = status
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            # Small XML replies: libneon needs explicit keep-alive or it retries.
            # A large binary download is the opposite: conwy's downloader reads
            # until the connection closes (EOF), so keep-alive makes it wait for
            # more data, time out and re-download in a loop. close_conn sends
            # Connection: close and actually closes the socket after the body.
            if close_conn:
                self.send_header("Connection", "close")
                self.close_connection = True
            else:
                self.send_header("Connection", "keep-alive")
            if no_cache:
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Pragma", "no-cache")
            else:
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
                if log_body:
                    log.debug(
                        "response %d body (%d bytes):\n%s",
                        status,
                        len(body),
                        body.decode("utf-8", "replace"),
                    )
                else:
                    log.debug(
                        "response %d body (%d bytes, binary)", status, len(body)
                    )
            return True
        except (ConnectionResetError, BrokenPipeError):
            # The radio hung up before we finished replying; nothing to do.
            self.close_connection = True
            return False

    def _status(self, status: int) -> None:
        """Send a status-only response (no body)."""
        self._send(status, b"")

    def _xml(
        self,
        body: bytes,
        extra: dict[str, str] | None = None,
        no_cache: bool = False,
    ) -> None:
        """Send a 200 response carrying a SOAP/XML body."""
        self._send(200, body, "text/xml; charset=UTF-8", extra, no_cache=no_cache)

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

        # Any polling request means the radio got past the login, so the
        # register-key candidate in use verified — stop rotating it.
        if method in ("GET", "HEAD") and path in (
            "/radioportal/content.cds",
            "/radioportal/simple.cds",
        ):
            self.lounge.lock_register_key_for_ip(self.client_address[0])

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
        # Per-alarm playlist: /alarm/<i>.m3u -> that alarm stream (--alarms-dir).
        # Alarm items' <res> points here.
        if (
            method in ("GET", "HEAD")
            and path.startswith("/alarm/")
            and path.endswith(".m3u")
        ):
            try:
                idx = int(path[len("/alarm/") : -len(".m3u")])
            except ValueError:
                idx = 0
            self._send(200, self.lounge.alarm_playlist(idx), "audio/x-mpegurl")
            return
        # Single-alarm playlist: /alarm.m3u -> the --alarm-url stream.
        if method in ("GET", "HEAD") and path == "/alarm.m3u":
            self._send(200, self.lounge.alarm_playlist(), "audio/x-mpegurl")
            return
        # Pure playlist endpoints on p.flowlive.com (incl. the radio's saved boot
        # source like /r/..): serve the first station's stream.
        if method in ("GET", "HEAD") and path.endswith(".m3u"):
            self._send(200, self.lounge.playlist(), "audio/x-mpegurl")
            return
        if method in ("GET", "HEAD") and path.endswith(".asx"):
            self._send(200, self.lounge.asx(), "video/x-ms-asf")
            return

        # Firmware image download: when an upgrade is advertised and an image is
        # configured, serve it at the path component of the advertised Url. This
        # is what the radio GETs after accepting the on-screen offer; it then
        # CRC-checks the .dfu in /tmpramfs/dfuimage and flashes it.
        up = self.lounge.software_upgrade
        if (
            method in ("GET", "HEAD")
            and up
            and self.lounge.software_upgrade_image is not None
            and path == urlparse(up.get("url", "")).path
            and path
        ):
            data = self.lounge.software_upgrade_image
            log.warning(
                "SERVING firmware image (%d bytes) to %s for %s -- the radio will "
                "flash this if it passes the CRC check",
                len(data),
                self.client_address[0],
                path,
            )
            # The default 30 s socket timeout (setup()) is far too short for a
            # ~3.9 MB image to a slow radio (<100 KB/s): if the write times out
            # mid-body the server closes early, the radio sees fewer than
            # Content-Length bytes (download truncates at ~3 MB) and conwy
            # re-downloads from scratch forever. Give the big send a generous
            # timeout, and close the connection so the client detects EOF.
            with contextlib.suppress(OSError):
                self.connection.settimeout(600)
            sent = self._send(
                200, data, "application/octet-stream",
                log_body=False, close_conn=True,
            )
            if sent:
                # The radio now has the whole image and will flash it; don't
                # offer this build to it again (persisted via the ledger), so
                # there is no re-flash loop and no need to stop the server.
                self.lounge.mark_upgraded(self.client_address[0])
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
            device_object = _first(form, "pure:DeviceObject")
            fw_version = self._log_firmware(device_object)
            mac = _device_mac(device_object)
            mac_key = _normalize_mac(mac)
            # Tie this radio's IP to its MAC (from the DeviceObject): for the OTA
            # ledger, and — via note_session_mac — as the bridge that routes this
            # radio's later MAC-less GET polls back to its per-MAC state, so a
            # second radio never clobbers this one's rotation/lock or session key.
            self.lounge.remember_mac(self.client_address[0], mac_key)
            self.lounge.note_session_mac(self.client_address[0], mac_key)
            # Remember the firmware variant too, so the radio's MAC-less upgrade
            # polls are offered a build of its OWN variant (AUTO mode).
            self.lounge.remember_fw(self.client_address[0], fw_version)
            # The register validator accepts a non-empty NetworkId, but the
            # register *success* path also decrypts the Response blob under
            # the register key and copies decrypted-plaintext[0:0x20] onto
            # session+0x1924 — the key later login replies' Response blobs
            # must verify under (emulation-verified). A stale +0x1924 makes
            # the login fail and the radio re-register forever, so hand out a
            # crafted blob carrying a fresh session key at offset 0, plus
            # the NetworkId fallback. The blob's key rotates through the
            # candidates below until one verifies on the radio: the fresh-
            # boot KDF key (LOUNGE_KEY), then the device MAC (a previously-
            # registered radio's "mac_<MAC>" NVS record overrides
            # session+0x1718 — observed live 2026-12-15), then any
            # --register-key overrides, then "50501212".
            candidates = tuple(
                dict.fromkeys(
                    [
                        k
                        for k in (
                            REGISTER_KEY,
                            mac,
                            *self.lounge.extra_register_keys,
                            b"50501212",
                        )
                        if k
                    ]
                )
            )
            idx = self.lounge.register_key_index(mac_key, len(candidates))
            register_key = candidates[idx]
            register_key_label = (
                "LOUNGE_KEY"
                if register_key == REGISTER_KEY
                else (
                    "device MAC"
                    if register_key == mac
                    else (
                        '"50501212"'
                        if register_key == b"50501212"
                        else "--register-key override"
                    )
                )
            )
            # The session key must not contain '&' (0x26): the firmware splits
            # the decrypted plaintext at '&', so a key byte of '&' would corrupt
            # the part1/part2 split. URL-safe base64 avoids it.
            portal_key = base64.urlsafe_b64encode(os.urandom(24)).rstrip(b"=")[:32]
            self.lounge.install_portal_key(mac_key, portal_key)
            log.debug(
                "register Response: key candidate #%d (%s), installs session " "key %s",
                idx,
                register_key_label,
                portal_key.hex(),
            )
            # <pure:Response> MUST come before <pure:NetworkId>: the
            # register validator's element walk short-circuits on NetworkId,
            # and only the Response element triggers the decrypt that installs
            # session+0x1924 (emulation-verified, val005y/z). With NetworkId
            # first, +0x1924 stays 32 zero bytes and the 76-char login is then
            # judged under that zero key -> the radio re-registers forever.
            response_inner = (
                f"<pure:Response>"
                f"{_register_response(portal_key, register_key)}"
                f"</pure:Response>"
                f"<pure:NetworkId>{NETWORK_ID}</pure:NetworkId>"
            )

        # Any other POSTed action (e.g. X_RegisterDevice/X_RegisterUser, the
        # favourites edits, music-store calls): acknowledge with the matching
        # root AND the pieces the firmware checks for completion.
        #
        # xregisterdevice.c validates the reply by walking its elements and
        # treating it as success only when a <NetworkId> or <pure:Response>
        # element has a NON-EMPTY value (the Response is decrypted under the
        # device key). An empty element fails and the radio re-posts forever.
        if action == "X_Status":
            # Surface what the radio reports it is doing (Start/Stop + ObjectID)
            # so a standby-wake "Sender nicht verfügbar" is visible without
            # --debug: a Stop, or no Start, means it did not resume the stream.
            detail = _status_detail(body)
            log.info(
                "radio posted X_Status%s (acknowledged)",
                f": {detail}" if detail else "",
            )
        else:
            log.info("radio posted %s (acknowledged)", action or "unknown action")
        if action != "X_RegisterDevice":
            # A non-register posted action means the radio is past the login,
            # so the register-key candidate in use verified — stop rotating.
            self.lounge.lock_register_key_for_ip(self.client_address[0])
        if action in ("X_RegisterUser", "X_UnregisterDevice"):
            # "Register with the Lounge" (manual §2.2): a clean device posts
            # X_RegisterUser with pure:RegisterKey=<code>. The code cannot be
            # validated locally (no outbound calls), so any code is accepted;
            # registration replies also accept a NetworkId. Response stays
            # first (see the X_RegisterDevice note above).
            response_inner = (
                f"{response_inner}<pure:NetworkId>{NETWORK_ID}</pure:NetworkId>"
            )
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

    def _log_firmware(self, device_object: str) -> str | None:
        """Log the radio's model and firmware version, once per version seen.

        The radio sends its identity (model, MAC, build, firmware, name) in
        ``X_RegisterDevice``; :func:`decode_device_object` extracts everything
        but the MAC. Emitting the firmware version is valuable because the
        Lounge protocol differs between ``conwy`` builds (v5.1 = build 001,
        v5.1a = 005, v5.1_US = 008).

        Args:
            device_object: the ``pure:DeviceObject`` value from the POST body.

        Returns:
            The decoded firmware version string (e.g. ``"2.53.1.65.0.0.005"``),
            or ``None`` if the object could not be decoded.
        """
        device = decode_device_object(device_object)
        if device is None:
            return None
        with self.lounge._lock:
            if device["firmware"] not in self.lounge._device_versions:
                self.lounge._device_versions.add(device["firmware"])
                log.info(
                    "recognised radio: %s, firmware %s",
                    device["model"],
                    device["firmware"],
                )
        return device["firmware"]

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
        login_mac = _normalize_mac(_first(form, "pure:MAC"))
        # Remember which radio (by its MAC, sent in the clear as pure:MAC) is at
        # this source IP: for the OTA ledger (only while an upgrade is advertised)
        # and — via note_session_mac — as the bridge routing this radio's MAC-less
        # GET polls to its per-MAC state. The MAC is never logged (see AGENTS.md).
        self.lounge.remember_mac(self.client_address[0], login_mac)
        self.lounge.note_session_mac(self.client_address[0], login_mac)
        # The phase is identified by credential length alone; the other fields
        # the radio sends (MAC, PV) are not used for the login itself. See
        # re/FIRMWARE-RE-NOTES.md.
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
        # If this radio registered against us, we hold the session key K its
        # register reply installed (session+0x1924). The firmware judges a
        # login reply either by the session validator (needs an
        # X_LoginResponse element + Set-Cookie header) or by the phase-1
        # validator (needs a Response element whose blob verifies under the
        # radio's CURRENT session+0x1924) — depending on uninitialised session
        # state, so answer with the combined reply carrying a Response blob
        # keyed under that current key: it passes both. On build-001 the
        # credential itself reveals the current key (live: 32 zero bytes on a
        # fresh boot); on build-005+ the validator reads the register-installed
        # K directly, so we key under that instead (see below).
        portal_key = self.lounge.portal_key_for_mac(login_mac)
        if portal_key is not None and len(credential) >= CRED_LEN_MIN_SESSION:
            # Key the blob under the radio's live session+0x1924, detected
            # from the incoming credential (2026-12-15 14:46 live proof:
            # every 76-char credential decrypts under 32 zero bytes to
            # "1&<MAC>\0\0"+nonce — the register-installed K does NOT land at
            # the field the login builder/validator reads, so the
            # installed key must not be used blindly; detection finds zeros).
            login_key = _credential_session_key(credential, portal_key)
            log.debug(
                "login Response blob keyed under %s",
                (
                    "installed session key"
                    if login_key == portal_key
                    else (
                        "32 zero bytes"
                        if login_key == _ZERO_SESSION_KEY
                        else login_key.hex()
                    )
                ),
            )
            # Response first (same element-walk short-circuit as in the
            # register reply); X_LoginResponse root + Set-Cookie cover the
            # session validator.
            self._xml(
                soap(
                    "Login",
                    f"<pure:Response>{_login_response(login_key)}</pure:Response>"
                    f"<pure:NetworkId>{NETWORK_ID}</pure:NetworkId>",
                ),
                {"Set-Cookie": self._session_cookie()},
            )
        elif len(credential) == CRED_LEN_PHASE_1:
            # Phase 1 (no register seen, so no session key to verify under):
            # hand back the fixed session key and NO cookie, exactly as the
            # captured portal did (its phase-1 reply had no Set-Cookie).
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
            offer = self.lounge.upgrade_offer_for(self.client_address[0])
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
                        f"{software_upgrades(offer)}"
                        f"<pure:ConfigData>{config}</pure:ConfigData>"
                    ),
                ),
                no_cache=True,  # the capture shows X_GetInfo is no-cache too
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
            # Firmware update check (xsoftwareupgrade.c). The response must
            # always carry the <pure:SoftwareUpgrades> element, empty when there
            # is no update: the captured live Pure server answered SwBuild=64
            # with <pure:SoftwareUpgrades /> inside the response (see
            # re/Siesta-Flow-after-coldboot-play-lounge.pcap and the 2022
            # capture), and the radio's post-flash upgrade check rejects a bare
            # <...Response/> without it ("please check the service status").
            # The radio only downloads when a populated <SoftwareUpgrade> entry
            # (InternalBuild / BuildNumber / Version / Url) is present; with no
            # upgrade (or one suppressed by the ledger) the empty element is the
            # byte-for-byte "no update" answer. No separate update host exists.
            sw = self.lounge.upgrade_offer_for(self.client_address[0])
            self._xml(soap(action, software_upgrades(sw)))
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
            # retries; registration also accepts a NetworkId. X_RegisterUser is
            # the "Register with the Lounge" code entry (manual §2.2) — a clean
            # device sends it with pure:RegisterKey=<code>; any code is accepted
            # (we cannot validate against connect.pure.com, and must not).
            inner = f"<pure:Response>{SESSION_KEY}</pure:Response>"
            if action in ("X_RegisterDevice", "X_RegisterUser", "X_UnregisterDevice"):
                # Response first: the register validator's element walk
                # short-circuits on NetworkId (see _handle_post).
                inner = f"{inner}<pure:NetworkId>{NETWORK_ID}</pure:NetworkId>"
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

        * The Lounge home screen is the root's children (``ObjectID=0``,
          BrowseDirectChildren — the radio issues this when the source is
          selected, seen live 2026-12-15). We list the station *items* there
          directly (the "favourites shown by default" behaviour), so something
          is on screen the moment the source is picked. Items keep their
          ``FT2|ALLITEMS|C<i>`` ids so the id the radio has already cached as
          its current item still resolves.
          A BrowseMetadata on a container echoes the *browsed* ObjectID back
          as the container's ``id`` with its own parentID (pcap:
          ``ObjectID=F388286`` -> ``<container id="F388286" parentID="FT2"``)
          -- the radio matches the reply by id, so hardcoding our own id
          here makes the source menu render empty (seen live 2026-12-15 with
          the radio's own ``alarms|GI40633`` container).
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
        fav = "FT2|ALLITEMS"
        if action == "Browse":
            object_id = _first(qs, "ObjectID", "0")
            flag = _first(qs, "BrowseFlag", "BrowseDirectChildren")
        else:  # Search / X_BrowseByLetter -> the flat station list
            object_id, flag = fav, "BrowseDirectChildren"

        def item(i, st, parent, oid=None, res_path=None):
            oid = oid or f"{parent}|C{i}"
            # The real portal ALWAYS includes <res> (pcap: .../r/27/84/8427.m3u);
            # an item without it makes the radio fail to resolve the stream and
            # reboot after closing the connection (seen live 2026-12-15). Point
            # at our own /station/<i>.m3u (or /alarm/<i>.m3u for alarm items)
            # even when no stream URL is configured — that endpoint always
            # serves a parseable m3u.
            path = res_path or f"/station/{i}.m3u"
            res = (
                '<res protocolInfo="SHOUTCAST/SHOUTCAST:*:MP3:*" bitrate="16000">'
                f"http://p.flowlive.com{path}</res>"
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

        def folder(cid, parent, title="My favourites"):
            return (
                f'<container id="{cid}" parentID="{parent}" '
                f'childCount="{len(stations)}" restricted="1" searchable="0" '
                'sorted="1">'
                f"<dc:title>{_esc(title)}</dc:title>"
                "<upnp:class>object.container.storageFolder.directory."
                "favourites.radioHome</upnp:class></container>"
            )

        if flag == "BrowseMetadata":
            if object_id in ("0", ""):  # the root container itself
                inner = (
                    '<container id="0" parentID="-1" '
                    f'childCount="{len(stations)}" '
                    'restricted="1" searchable="0"><dc:title>Root</dc:title>'
                    "<upnp:class>object.container</upnp:class></container>"
                )
                x_parent, n = "-1", 1
            elif "|C" in object_id:  # a station item -> echo its id back
                tail = object_id.rsplit("C", 1)[-1]
                parent = object_id.rsplit("|", 1)[0]
                if object_id.startswith("alarms"):
                    # Alarm item (the id the radio stores in NVS, e.g.
                    # alarms|GI40633|C354398): serve the --alarm-url/--alarms-dir
                    # stream, falling back to the main stations.
                    alarm_stations = self.lounge.alarm_station_list()
                    idx = (
                        int(tail)
                        if tail.isdigit() and int(tail) < len(alarm_stations)
                        else 0
                    )
                    inner = (
                        item(
                            idx,
                            alarm_stations[idx],
                            parent,
                            oid=object_id,
                            res_path=f"/alarm/{idx}.m3u",
                        )
                        if alarm_stations
                        else ""
                    )
                else:
                    idx = (
                        int(tail) if tail.isdigit() and int(tail) < len(stations) else 0
                    )
                    inner = (
                        item(idx, stations[idx], parent, oid=object_id)
                        if stations
                        else ""
                    )
                x_parent, n = parent, 1
            else:  # a container -> echo the browsed id back (see docstring)
                parent = object_id.rsplit("|", 1)[0] if "|" in object_id else "0"
                inner = folder(object_id, parent)
                x_parent, n = parent, 1
        else:
            # Children: the root (ObjectID=0, the Lounge home screen) lists the
            # station items directly — "favourites shown by default" — keeping
            # the FT2|ALLITEMS|C<i> ids the radio may already have cached. Inside
            # a container the items carry the browsed id as parentID.
            if object_id in ("0", ""):
                inner = "".join(
                    item(i, st, "0", oid=f"{fav}|C{i}") for i, st in enumerate(stations)
                )
                x_parent, n = "0", len(stations)
            elif object_id.split("|", 1)[0] == "alarms":
                # The alarms container lists the alarm stream(s).
                alarm_stations = self.lounge.alarm_station_list()
                inner = "".join(
                    item(i, st, object_id, res_path=f"/alarm/{i}.m3u")
                    for i, st in enumerate(alarm_stations)
                )
                x_parent, n = object_id, len(alarm_stations)
            else:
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
            # The capture shows GetTime answered with no-cache + Pragma.
            self._send(200, body, "text/html; charset=utf-8", no_cache=True)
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
        "--alarm-url",
        dest="alarm_url",
        default="",
        metavar="URL",
        help="URL the radio's alarm source (the alarms|… item) should play: a "
        "direct audio stream or a .m3u/.pls playlist. Optional; if unset the "
        "alarm falls back to the first main station. Served as /alarm.m3u and "
        "referenced by the alarm item's <res>.",
    )
    parser.add_argument(
        "--alarm-name",
        default="Alarm",
        help="Display name of the alarm stream (single-alarm mode)",
    )
    parser.add_argument(
        "--alarms-dir",
        metavar="DIR",
        help="Directory of .m3u/.m3u8/.pls files used for alarm items "
        "(alarms|… ObjectIDs); each becomes /alarm/<i>.m3u. Takes precedence "
        "over --alarm-url.",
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
        "--register-key",
        dest="register_keys",
        action="append",
        default=[],
        metavar="KEY",
        help="Extra candidate key for the X_RegisterDevice Response blob "
        "(plain text; repeatable). The register reply rotates through "
        'LOUNGE_KEY, the device MAC, these, and "50501212" until one '
        "verifies on the radio; polling requests lock the working one. "
        "Use to probe a specific radio's NVS-loaded key, e.g. "
        "--register-key mac_0021E887D63D.",
    )
    parser.add_argument(
        "--advertise-upgrade",
        action="store_true",
        help="Advertise a firmware upgrade in X_GetInfo/X_GetSoftwareUpgradeList. "
        "The fields are sent as attributes of <SoftwareUpgrade/>, the form proven "
        "to make the radio's offer oracle fire. No real image is served unless you "
        "point --upgrade-url at one (empty = offer shown, nothing downloaded). "
        "A radio that has pulled the full image is remembered and not offered the "
        "same build again (see --upgrade-state-file), so there is no re-flash loop "
        "and no need to stop the server; use --readvertise to re-offer. Off by "
        "default.",
    )
    parser.add_argument(
        "--upgrade-build",
        metavar="VER",
        default=None,
        help="Version to advertise when --advertise-upgrade is set. Default "
        "(unset): AUTO -- derive each radio's build from its own registered "
        "firmware variant (a .001 radio is offered a .001 build, a .005 radio a "
        ".005 one, etc.; one build above what it reports). A radio only accepts "
        "an upgrade of its own variant, so AUTO is almost always what you want; "
        "pass an explicit version to advertise the same build to every radio.",
    )
    parser.add_argument(
        "--upgrade-url",
        metavar="URL",
        default="",
        help="Url offered for the advertised upgrade (left empty = no real image).",
    )
    parser.add_argument(
        "--upgrade-image",
        metavar="PATH",
        default="",
        help="Path to a firmware .dfu to serve at --upgrade-url's path when the "
        "radio accepts the offer. WARNING: the radio will FLASH this (CRC-checked, "
        "unsigned). The upgrade ledger fingerprints this file by its CONTENTS, so a "
        "byte-different rebuild re-offers to an already-flashed radio even under the "
        "same name. Omit to only show the offer (download 404s, nothing flashed).",
    )
    parser.add_argument(
        "--upgrade-state-file",
        metavar="PATH",
        default="pure_lounge_upgrades.json",
        help="File that remembers which radios have already pulled the advertised "
        "build, so the offer is withheld from a radio once it has flashed (no "
        "manual restart needed). Stores only a hash of MAC+build+image, never a "
        "raw MAC. A bare or relative name is resolved next to this server script "
        "(not the working directory), so it is found however the server is "
        "launched; default %(default)s. Set empty to keep the ledger in memory "
        "only (resets on restart).",
    )
    parser.add_argument(
        "--session-state-file",
        metavar="PATH",
        default="pure_lounge_sessions.json",
        help="File that persists each radio's session/portal key across restarts, "
        "so a restart does not invalidate the key the radio stored at its last "
        "register (without it the radio re-registers on the next contact and then "
        'shows "Sender nicht verfügbar" instead of resuming its station). Stores '
        "only a hash of the MAC, never a raw MAC. A bare or relative name is "
        "resolved next to this server script; default %(default)s. Set empty "
        "(--session-state-file '') to keep session state in memory only (the old "
        "behaviour: every restart forces a re-register).",
    )
    parser.add_argument(
        "--readvertise",
        action="store_true",
        help="Ignore the upgrade ledger and advertise to every radio again (e.g. "
        "to re-flash a radio with the same build). Off by default.",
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
    alarm_stations: list[Station] = []
    if args.alarms_dir:
        alarm_stations = load_stations_dir(args.alarms_dir)
        if alarm_stations:
            log.info(
                "loaded %d alarm stream(s) from %s: %s",
                len(alarm_stations),
                args.alarms_dir,
                ", ".join(s.name for s in alarm_stations),
            )
        else:
            log.warning(
                "no alarm streams found in %s; falling back to --alarm-url",
                args.alarms_dir,
            )
    upgrade: dict[str, str] | None = None
    upgrade_image: bytes | None = None
    state_file: str | None = None
    if args.advertise_upgrade:
        # In AUTO mode (no --upgrade-build) the build fields are a placeholder:
        # upgrade_offer_for() overrides them per radio with that radio's own
        # variant. An explicit --upgrade-build is advertised to every radio.
        build_field = args.upgrade_build or ""
        upgrade = {
            "internal_build": build_field,
            "build_number": build_field,
            "user_version": build_field,
            "level": "1",
            "url": args.upgrade_url,
            "description": "Firmware update",
        }
        state_file = _resolve_state_file(args.upgrade_state_file)
        log.warning(
            "ADVERTISING firmware upgrade (build: %s, url=%s) as <SoftwareUpgrade/> "
            "attributes -- the form proven to make the radio show an update offer. "
            "Once a radio pulls the full image it is remembered (ledger: %s) and "
            "not offered that build again, so there is no re-flash loop and no need "
            "to stop the server; use --readvertise to offer it again.",
            args.upgrade_build
            or "AUTO (per-radio variant, one above each radio's reported build)",
            args.upgrade_url or "(none)",
            state_file or "in-memory (resets on restart)",
        )
        if args.upgrade_image:
            try:
                with open(args.upgrade_image, "rb") as fh:
                    upgrade_image = fh.read()
            except OSError as exc:
                log.error("cannot read --upgrade-image %s: %s", args.upgrade_image, exc)
                return 1
            img_path = urlparse(args.upgrade_url).path
            if not img_path:
                log.error(
                    "--upgrade-image needs --upgrade-url to carry a path "
                    "(e.g. http://host/firmware/update.dfu)"
                )
                return 1
            log.warning(
                "WILL SERVE firmware image %s (%d bytes) at %s -- the radio FLASHES "
                "this on accept (CRC-checked, unsigned). Recovery: USB-DFU.",
                args.upgrade_image,
                len(upgrade_image),
                img_path,
            )
    lounge = Lounge(
        radio_url=args.radio_url,
        stream_name=args.stream_name,
        stations=stations,
        alarm_url=args.alarm_url,
        alarm_stations=alarm_stations,
        alarm_name=args.alarm_name,
        extra_register_keys=tuple(k.encode("utf-8") for k in args.register_keys),
        software_upgrade=upgrade,
        software_upgrade_image=upgrade_image,
        upgrade_state_file=state_file,
        readvertise=args.readvertise,
        upgrade_build_override=args.upgrade_build,
        session_state_file=_resolve_state_file(args.session_state_file),
    )
    lounge.load_upgraded()
    lounge.load_session_state()
    if lounge.session_state_file:
        log.info(
            "persisting radio session keys to %s (survives a restart; "
            "--session-state-file '' to disable)",
            lounge.session_state_file,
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
