# Reverse-engineering notes: `re/conwy.app.elf` (Pure Siesta Flow Lounge app)

> **TL;DR** — the "impossible to disassemble" problem is solved. The binary is
> an **Imagination META** userland app (`EM_METAG`). Its ELF header carries a
> stale `e_machine = 0x5f`; patching it to `0xae` (174) makes
> `metag-linux-gnu-objdump` decode the code perfectly. Reproduce with
> `./re/disas-conwy.sh`, then `python3 re/lounge_re_funcs.py`.

All findings below are verified either against the pcap
(`re/Siesta-Flow-after-coldboot-play-lounge.pcap`), by emulating the firmware's
own routines under the META user-mode emulator (`re/emu-harness/`, qemu-meta), or
live against a real radio on 2026-12-15.

## Firmware identity

- ELF32 LE, interpreter `/lib/ld-uClibc.so.0`, entry `0x1000a6c0`; SoC is a
  Frontier Silicon **Chorus 2** (Imagination META 1.2), OS Linux 2.4.34.5 +
  busybox + uClibc.
- `e_machine = 0x005f` is a stale value; the code is META (`MOVT`/`ADD`
  address materialisation, `MSETL` prologues, `CALLR D1RtP,<addr>` calls).
  `EM_METAG` = 174 (0xae) in modern binutils.

### Firmware variants

| Source | Version string(s) | Build |
|---|---|---|
| `re/conwy.app.elf` in this repo (RE target) | `2.53.1.65.0.0.008`, `2.53.1.65.008 v5.1_US` | 008 (US) |
| `re/hardware/telnetd_image_v7.bin` | `2.53.1.65.0.0.005`, `2.53.1.65.005 v5.1a` | 005 (EU) |
| A Siesta Flow seen in the field | `2.53.1.65.0.0.001` | 001 |

**001 and 005 are the same program.** A whole-binary instruction-level diff
(masked addresses, 8-instruction window hashes) of `re/emu-harness/conwy001.elf`
vs `conwy005.elf` finds exactly one changed function (`0x1000e4c8`), which
copies the version string into the identity struct: 001 copies
`"2.53.1.65.001 v5.1"`, 005 copies `"2.53.1.65.005 v5.1a"`. The rest of the
~305 k instructions and the whole string table are identical, so the login
protocol is the same on every build (005 and 008 share the login validator).
Builds are told apart on the wire by the build hash in `DeviceObject`. On the
flash the images likewise differ only in the `SQFS` rootfs (loader, kernel,
partition table and `FREE` are byte‑identical between `.001` and `.005`), and
the DFU product ID is held below the DFU window, so the `.005`‑based v10 image
flashes cleanly onto a `.001` radio and it keeps enumerating as `0141` — see
[`hardware/HARDWARE-ROOT-NOTES.md`](hardware/HARDWARE-ROOT-NOTES.md).

The vendor's v5.1 updater is gone (host `drive.aqipa.com` is NXDOMAIN, no
archived binaries), so **no firmware newer than v5.1 exists** (no v5.2). The
005 and 008 suffixes are **regional build variants** of that same v5.1 — EU
(v5.1a) and US (v5.1_US) — not successive software versions.

### Reading a radio's identity from `X_RegisterDevice`

`pure:DeviceObject` is
`base64(Blowfish-CBC(zero IV, LOUNGE_KEY, "model&MAC&buildhex&version&name"))`.
Decrypting a real one yields e.g.
`Siesta Flow&0021E887D63D&080805171A311F270100280DFFFFA3FF&2.53.1.65.0.0.001&My Siesta Flow`
— model, MAC, build hash, firmware version and user-set name, recoverable
server-side from the register call alone.

## Tooling

| Need | Tool |
|------|------|
| Disassemble | `metag-linux-gnu-objdump` (binutils META support, contributed by Imagination) |
| Package | Fedora `binutils-metag-linux-gnu` (podman one-liner in `re/disas-conwy.sh`) |
| Emulator | `qemu-system-meta` / the `re/emu-harness/` user-mode harness (`re/emu-harness/README.md`) |

(capstone has no META backend; plain `objdump` with the stale `0x5f` reports
"architecture UNKNOWN".)

## Located routines (login / crypto)

`python3 re/lounge_re_funcs.py` cross-references the canonical META address
build (`MOVT Rn,#hi ; ADD Rn,Rn,#lo`) against the target strings:

| Symbol/string | VA | Code that builds it |
|---------------|----|---------------------|
| `../xlogin.c` | `0x10177bb8` | `0x100b5894` … `0x100b5e34` |
| `action=X_Login&...` | `0x10177bc4` | `0x100b5b78`, `0x100b5cd8`, `0x100b5e34` |
| `../portal_encryption.c` | `0x101783f0` | `0x100ba780` … `0x100bb150` |
| `../key_encoder.c` | `0x1017b7a8` | `0x1011a394` |
| `ImaginationKLkey` | `0x1017d7f4` | `0x1011c3ac` |
| `../ilibblowfish.c` | `0x1017f634` | `0x101201d0` … `0x10120470` |

## Lounge login crypto (verified)

- **The key is a global constant**, not per-device, not the MAC:
  `"super secret key 54321 pure 2007"` (32 B, "LOUNGE_KEY") plus `"50501212"`.
  The string is not in the ELF; it is decoded at runtime from an embedded seed
  with the ASCII key `"overcautiousness"`. Verified by running the firmware's
  own derivation `0x100a8f00` under the qemu-meta harness
  (`re/emu-harness/harness`) with different serials — identical output.
- **Blowfish** (`ilibblowfish.c`): canonical P-array/S-boxes, 64-bit block,
  16 rounds. Verified: `lounge_crypto.py --selftest` reproduces the published
  vector from the ELF's tables, and `re/emu-harness/enc2` runs the firmware's own
  encrypt core `0x10120970` on `"0123456789abcdef"` producing
  `903d37b23298eed847aee9851e23cf9c`, reproduced exactly by
  `lounge_crypto.Blowfish(LOUNGE_KEY).encrypt_cbc(...)` — so the mode is
  **CBC with zero IV** (`tests/test_lounge_crypto.py::test_cbc_matches_device`).
- **CredentialObject** =
  `base64(IV(8) || Blowfish-CBC(key, IV, "1&<MAC>\0\0" + nonce))`, no HMAC tag.
  Lengths: 76-char credential → 56-byte plaintext (post-registration session
  login), 88/120-char → 64/88-byte plaintexts. On the live radio the 76-char
  credentials decrypt under a **32-zero-byte key** to `1&<MAC>\0\0` + nonce —
  verified by decrypting captured credentials (2026-12-15).
- **Response blob** (register and login replies) =
  `base64(IV(8) || Blowfish-CBC(key, IV, plaintext) || HMAC-SHA256(key, IV||ct))`.
  - Register reply: key = `session+0x1718` = LOUNGE_KEY (the boot KDF at
    `0x100a75f8`→`0x100a7304`; a fresh NVS dump of the radio's portal record
    contains **no key material**, so nothing overrides it). Register success
    copies plaintext[0:0x20] onto `session+0x1924` — the key the login reply
    blob must verify under. Verified by emulation (val005 harness) and live.
  - Login reply: keyed under the radio's **current** `session+0x1924`, which the
    incoming CredentialObject reveals (decrypt under the register-installed key
    vs 32 zero bytes and match the `1&<12 hex>` prefix). Live, that key was
    32 zero bytes; the server detects it per login (`_credential_session_key`)
    and defaults to zeros. Verified live 2026-12-15.
- **Element order matters**: the register validator's element walk
  short-circuits on the first recognized element, so `<pure:Response>` must
  come **before** `<pure:NetworkId>` or the decrypt never runs and `+0x1924`
  stays zeros (live root cause of the register→login loop, 2026-12-15).
- **Login acceptance**: two validators exist — the session validator needs an
  `X_LoginResponse` element + `Set-Cookie` header; the phase-1 validator needs
  a `Response` blob that verifies under `session+0x1924`. Which one judges a
  login is picked by a session field with no writer in the binary, so the
  combined reply (`X_LoginResponse` + `NetworkId` + verifiable `Response` +
  `Set-Cookie`) passes both. Verified by emulation and live.
- A generic `x*.c` reply (incl. `X_RegisterDevice`, `X_RegisterUser`) is accepted
  only when a `Response` element has a non-empty value that base64-decodes and
  decrypts under the device key, **or** a non-empty `NetworkId` is present;
  the server always sends a valid Response blob plus `Set-Cookie`.

The server implements this in `pure_lounge_server.py` (`_response_blob`,
`_register_response`, `_login_response`); `lounge_crypto.py` holds the verified
Blowfish/XTEA primitives (XTEA at `0x1011c304`/`0x1011c268` is only on the
firmware-upgrade path, not the login path).

## The radio's HTTP client is picky (libneon)

The firmware talks HTTP via old **libneon** and treats a "plain" HTTP/1.1 reply
as incomplete, re-sending the same request (shows up as a login loop). The
reply must match the capture apart from `Server`/`Date`:

- **`Connection: keep-alive` must be present explicitly** — the one that
  matters.
- Header set/order: `Content-Type`, `Content-Length`, `Connection:
  keep-alive`, `Cache-Control: private`, `Accept-Ranges: bytes`, `Ext:` (empty),
  [`Set-Cookie`], `X-Powered-By: ASP.NET`.
- Empty response elements are **self-closing** (`<u:X_LoginResponse … />`).
- `Set-Cookie: sdata=<value>; expires=<date>; path=/` with the value
  **URL-encoded and unpadded** (192 chars = 144 bytes in the capture) and the
  expires date in Netscape dash format (`Mon, 01-May-2023 09:13:22 GMT`); a
  raw base64 value is not stored by the radio.
- `GetTime` must be the plain-text body `time=DD/MM/YYYY HH:MM:SS±HH:MM`
  (parsed with `strptime("%d/%m/%Y%n%H:%M:%S")`), and both `GetTime` and
  `X_GetInfo` replies carry `Cache-Control: no-cache` + `Pragma: no-cache`
  (all others `Cache-Control: private`).
- Response root naming: `GetSystemUpdateID`, `Browse`, `Search`,
  `GetSearchCapabilities`, `GetSortCapabilities` have **no** `X_` prefix
  (`<Id>`, not `<pure:Id>`); most others do (`X_GetInfoResponse`, …).

## The radio's Lounge protocol (from the capture)

The pcap shows the full boot sequence against the portal:

1. DNS `radio.thelounge.com` → CNAME `radio.flowworld.com` → an IP.
2. `POST /radioportal/content.cds` `action=X_Login` with a 128-char
   `pure:CredentialObject`; reply `X_LoginResponse` with a 64-char
   `pure:Response` session key.
3. Second `X_Login` with a 140-char credential; reply empty `X_LoginResponse`
   plus `Set-Cookie: sdata=…`.
4. GETs on the same host: `GetSystemUpdateID`, `X_GetNameList`, `X_GetInfo`
   (server time + a `ConfigData` block of portal endpoints), `GetTime`,
   `X_DMDUserInfo`, `X_GetUserInfo`, `Browse`.
5. DNS `p.flowlive.com`, `GET /r/27/84/8427.m3u`, then the URL inside that m3u
   (often another playlist) and finally the audio stream.

An unregistered radio additionally posts `X_RegisterDevice` (DeviceObject, see
above) and then a further login; the Lounge settings also offer "Register with
the Lounge" — `action=X_RegisterUser&pure:RegisterKey=%s` (`xregisteruser.c`,
string at `0x10177c27`) — where the code comes from connect.pure.com (manual
§2.2). The server accepts any code (it cannot be validated without
contacting Pure, which it never does).

### What the portal pushed via `X_GetInfo` → `ConfigData`

The original `ConfigData` told the radio about extra endpoints, which it then
fetched directly. None are hard-coded in `re/conwy.app.elf`; a replacement server
that omits them means the radio never learns them. In the capture: `AdvertURL`
(media.thelounge.com adverts), `EditorialAPI` / `ShortlinksURL`
(new.thelounge.com), `ProductSearchURL` (r.pure.com), `DefaultSlideshowServer`,
`DefaultObjectURL` (default album art), `PCDImageUrlTemplate` (i.img.co),
`WebHomepage`/`WebHelp` (connect.pure.com). The server answers all of these
blank (see `_is_retired`). The firmware also has a paid music store ("DMD"
actions) and Shazam/"PURE Tag" fingerprinting; the replacement server
acknowledges the DMD actions without any transaction.

### Lounge menu / Browse (DIDL-Lite)

The Lounge source is browsed over the UPnP `ContentDirectory` `Browse` action
with an **escaped** DIDL-Lite document in `<Result>` (raw XML makes the radio
reject the menu). Verified rules:

- Every `Browse`/`Search` reply must carry `<pure:X_ParentID>` immediately
  after `</Result>` (= the parentID of the returned objects); without it the
  radio shows *"connection could not be established — check your service
  status"* even on HTTP 200.
- Station **items** must always carry `<res
  protocolInfo="SHOUTCAST/SHOUTCAST:*:MP3:*">` (live, 2026-12-15: an item
  without `<res>` made the radio fail to resolve the alarm stream and reboot
  ~50 s after closing the connection). Item class
  `object.item.audioItem.audioBroadcast.netRadio`, `bookmarked="1"`.
- A `BrowseMetadata` on a container echoes the **browsed** ObjectID as the
  container's `id` with its own parentID (pcap: `ObjectID=F388286` →
  `<container id="F388286" parentID="FT2" childCount="7" …>`); the radio
  matches replies by id. Container class
  `object.container.storageFolder.directory.favourites.radioHome`.
- In the pcap the favourites folder was `F388286` ("Siesta", parent `FT2`) with
  the saved station `F388286|C4044`.
- Per the manual (§2.3) the Lounge home screen lists 5 content categories (My
  favourites, Stations, Listen again, Podcasts, PURE sounds); the radio fetches
  them as the children of `ObjectID=0` (live 2026-12-15: `Browse ObjectID=0
  BrowseDirectChildren … RequestedCount=9`, filter
  `dc:title,upnp:class,desc,res@status,container@unsorted`, sort `+dc:title`).
  The portal browser also knows the fixed ids `F:0`, `alarms`, `F:0#netradios`,
  `applets` (rodata `0x10178958`…). The replacement server lists the station
  items directly at the root, so the source screen is populated the moment The
  Lounge is selected; alarm items (`alarms|…`, stored in NVS) resolve to the
  `/alarm/<i>.m3u` streams.

### Firmware update mechanism

No separate update server: `xsoftwareupgrade.c` uses the portal
(`X_GetSoftwareUpgradeList` with `pure:SwBuild`, plus `<pure:SoftwareUpgrades/>`
in `X_GetInfo`) and downloads only when the reply carries a `<SoftwareUpgrade>`
entry — its `InternalBuild`/`BuildNumber`/`Version`/`Url` and the rest must be
**attributes**, not child elements, or the on-device offer never fires. The image
lands in `/tmpramfs/dfuimage` as a CRC32-checked `.dfu`. The firmware is **not
cryptographically signed** (every partition-table entry's signature word is
`0x00000000`; modified images boot — see
[`re/hardware/HARDWARE-ROOT-NOTES.md`](hardware/HARDWARE-ROOT-NOTES.md)).

The radio also only *accepts* an offer whose **build variant matches its own**:
the advertised `InternalBuild` must carry the same trailing `.001` / `.005` /
`.008` suffix the radio runs, otherwise it shows "no update available" on screen
even though the number is higher (live-confirmed: a `2.53.1.65.0.0.001` radio
rejects a `…66.0.0.005` offer but accepts `…66.0.0.001`; a `…005` radio accepts
`…66.0.0.005`). It is only the version *string* it compares — the served image
bytes are the same — so to offer a `.001` radio a `.005`-based image, advertise a
`.001` build string over it. The replacement server therefore advertises per
radio by default, deriving the build from the version each radio reports at
`X_RegisterDevice` (one above it, variant kept); see `pure_lounge_server.py`
(`_bump_build`, `upgrade_offer_for`).

The replacement server returns an **empty** upgrade list by default (no offer),
but on request it can advertise and serve a real over-the-air update
(`--advertise-upgrade` / `--upgrade-image`): offer, download and flash then work
end-to-end from this server, no USB. Because the image is unsigned, enable it only
for one you built and trust; recovery from a bad flash is USB-DFU.

## External references

- The Lounge login cryptography has no public write-up; only the HTTP/XML
  framing exists (this repo + the pcap).
- The Frontier Silicon ecosystem (`fsapi-tools`, `frontier-silicon-firmwares`,
  `Radio-API`, `fairable`) documents the *later* airable/UNDOK stack (META/MEOS,
  HTTPS), not this older Pure `conwy` app.
- fwhacking.blogspot.com ("Siesta Flow"): DFU layout (`NVS1, LDRS, LDLK, LDLZ,
  LKGZ, SQFS, FREE, DFUSIG(16)` — the trailing 16 bytes are the standard DFU
  file suffix, a CRC32 + `DFU` marker, **not** a signature).
