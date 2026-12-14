# Reverse-engineering notes: `conwy.app.elf` (Pure Siesta Flow Lounge app)

> **TL;DR — the "impossible to disassemble" problem is solved.** The binary is
> an **Imagination META** userland app (`EM_METAG`). GNU binutils has a
> first-class META disassembler. Patch the stale `e_machine` field and
> `metag-linux-gnu-objdump` decodes it perfectly, including the DaOpPaMe DSP
> templates. Reproduce with `./disas-conwy.sh`, then `python3 lounge_re_funcs.py`.

## Firmware identity (verified)
- ELF32 LE, interpreter `/lib/ld-uClibc.so.0`, entry `0x1000a6c0`.
- Header `e_machine = 0x005f` is a **stale/legacy** value. The code is **META**:
  - kernel modules in the same firmware are `metag-linux-*.o` (Chorus 2),
  - the OS is `QF/Linux 2.1.0` (a META Linux port), busybox 1.2.1,
  - `file fortune-box` style META binaries share the same `/lib/ld-uClibc.so.0`.
- `EM_METAG` in modern binutils is **174 (0xae)**. The dump tells the whole story:
  `MOVT`/`ADD` address materialisation, `MSETL [A0StP++]` prologues,
  `CALLR D1RtP,<addr>` calls, `MOV PC,D1RtP` epilogues — classic META.

> Corrects the old README claim that this is "AlphaMosaic VideoCore / META122
> with nearly unknown architecture". It is META, and it is well tooled.

### Firmware variants — versions matter
The `conwy` app has several builds, and **the login reply the radio accepts
depends on the build**. Always confirm which one you are targeting:

| Source | Version string(s) | Build |
|---|---|---|
| `conwy.app.elf` in this repo (RE target) | `2.53.1.65.0.0.008`, `2.53.1.65.008 v5.1_US` | 008 (US) |
| `hardware/telnetd_image_v7.bin` | `2.53.1.65.0.0.005`, `2.53.1.65.005 v5.1a` | 005 (EU) |
| A real Siesta Flow seen in the field | `2.53.1.65.0.0.001` | 001 |

A build-001 radio in the field re-sends phase 1 six times (a fresh credential
each time) and then loops `X_RegisterDevice` even though the server's reply is
byte-identical to the capture — same body, same headers, explicit
`Connection: keep-alive` on one reused TCP connection. Disassembly shows builds
005 (v5.1a) and 008 (v5.1_US) have the **same login validator**, so the login
protocol did not change between them; the cause of the 001 rejection is **not
established** and is not explained by a build difference alone.

The vendor's v5.1 updater is no longer retrievable: its host `drive.aqipa.com`
is NXDOMAIN, no mirror is archived, and the Wayback Machine captured only the
download pages (filenames `Windows-32-and-64-bitSiesta_Flow_V5.1.exe`, 18.45 MB;
`Mac-onlySiesta_Flow_V5.1.dmg`, 19.05 MB), never the binaries. The only remaining
copy of build 001 is therefore on the device itself — dump it over USB-DFU.

### Reading a radio's identity from `X_RegisterDevice`
The `pure:DeviceObject` posted by `X_RegisterDevice` is
`base64(Blowfish-CBC(zero IV, device key, "model&MAC&buildhex&version&name"))`
— the same constant device key as the Lounge credential. Decrypting one from
the field yielded, e.g.:

```
Siesta Flow&0021E887D63D&080805171A311F270100280DFFFFA3FF&2.53.1.65.0.0.001&My Siesta Flow
```

so the device model, MAC, build hash, firmware version and user-set name are all
recoverable server-side without any extra endpoint. (The header list is
hex-encoded; the version is the same 7-field form as the ELF's version string.)

## Tooling (all publicly available)
| Need | Tool |
|------|------|
| Disassemble | `metag-linux-gnu-objdump` (binutils; contributed by Imagination) |
| Package | Fedora `binutils-metag-linux-gnu` (podman one-liner in `disas-conwy.sh`) |
| Source | `opcodes/metag-dis.c`, `include/opcode/metag.h` in binutils |
| Emulator | `qemu-system-meta` exists; `fortune-box` writeup shows META pwn/ABI |

What does **not** help: capstone (no META backend), `objdump` with the original
`0x5f` (reports "architecture UNKNOWN"), and the `openVC02` /dual disassembler
(it decodes the *iPod* VideoCore firmware, a different machine entirely).

## Located routines (login / crypto)
`python3 lounge_re_funcs.py` cross-references the canonical META address build
(`MOVT Rn,#hi ; ADD Rn,Rn,#lo`) against the target strings:

| Symbol/string | VA | Code that builds it |
|---------------|----|---------------------|
| `../xlogin.c` | `0x10177bb8` | `0x100b5894` … `0x100b5e34` |
| `action=X_Login&...` | `0x10177bc4` | `0x100b5b78`, `0x100b5cd8`, `0x100b5e34` |
| `../portal_encryption.c` | `0x101783f0` | `0x100ba780` … `0x100bb150` |
| `../key_encoder.c` | `0x1017b7a8` | `0x1011a394` |
| `ImaginationKLkey` | `0x1017d7f4` | `0x1011c3ac` |
| `../ilibblowfish.c` | `0x1017f634` | `0x101201d0` … `0x10120470` |

The credential is base64: 128 chars → 96 bytes, 140 chars → 104 bytes; the server
key is 64 chars → 48 bytes (Blowfish key-schedule size). The relevant Blowfish /
`portal_encryption` logic now resides in readable META code in `conwy.dis`.

## Lounge login: recovered pipeline (verified)

The `CredentialObject` is produced by `portal_encryption.c` as:

```
CredentialObject = base64( Blowfish_CBC( key, plaintext ) )   # zero IV
```

- **Blowfish** (`ilibblowfish.c`): key schedule `0x101206b4` is textbook
  `Blowfish_Init`; the P-array (`0x1017f648`, 18 words) and S-boxes
  (`0x1017f690`, 4×256) are the **canonical Blowfish constants**. 64-bit block,
  16 rounds. Verified: `lounge_crypto.py --selftest` reproduces the published
  test vector `4ef997456198dd78` from the exact tables in this ELF.
- **base64**: length calc `0x1011fec8`, encoder `0x1011ff04`.
- **Credential core**: `0x100ba740` = `Blowfish_Init(ctx,key)` + encrypt;
  `0x100ba7d4` wraps it and base64-encodes. 96/104-byte payloads = 12/13 blocks.

### Is the key per-device, common, or the MAC?
**Verified by emulation: the key is a global constant** — not per-device, not the MAC.

`0x100a8f00(serial, out_key, &len, out2, &len2)` was executed directly under the
META user-mode emulator (`qemu-meta`, built from `img-meta/qemu`). Its output,
identical for different serials (`REDACTED-SERIAL` and `999999XX999999`):

```
out_key (32 bytes) = "super secret key 54321 pure 2007"
out2    (8 bytes)  = "50501212"
```

The string is **not present in the ELF** — it is decoded at runtime from the
embedded seed (`0x10177267`) using the ASCII key `"overcautiousness"`
(`0x10177290`), so it is the same on every device. The serial number is not the
key; it is only used to locate the portal record whose `+0x1718` field receives
this constant (the record's key block is what `xlogin` hands to Blowfish).

This answers the open question from the original project: the credential is
**Blowfish-CBC** (not ECB) with the **constant key
`"super secret key 54321 pure 2007"`** and a zero IV. Verified end to end:
`emu-harness/enc2` runs the firmware's own encrypt core `0x10120970` on
`"0123456789abcdef"` and produces `903d37b23298eed847aee9851e23cf9c`, which
`lounge_crypto.Blowfish(...).encrypt_cbc(...)` reproduces exactly
(`test_lounge_crypto.py::test_cbc_matches_device`). The captured
`CredentialObject` therefore decrypts to binary session data (an 8-byte
nonce/timestamp + token), not ASCII — that is expected, not a failure.

### Can we capture/derive the key from traffic to our own server?
No — but we no longer need to. The key is constant and was recovered by running
the device's own routine. On the wire, `X_Login` still only carries
`CredentialObject` (ciphertext), `pure:MAC`, and a client-generated `pure:PV`;
the `pure:Response` + `sdata` cookie are the only server-issued values. Our
replacement server only needs to echo the two handshake replies, which it does.

### Device key vs. server key (the two-phase handshake)
- Phase 1 (128-char cred) → server replies with the 64-char key
  (`k+suO3…TS`, 48 raw bytes = Blowfish context size).
- Phase 2 (140-char cred) → empty OK + `sdata` session cookie.
- Post-registration (88-char cred) → an OK + `sdata` cookie, but also include
  the register-style completion elements (`NetworkId`/`Response`). A
  factory-fresh/unregistered radio sends this immediately after its
  `X_RegisterDevice` ack; it is not present in the capture because the captured
  radio had registered in an earlier session. The 88-char exchange can be
  validated by either xlogin.c's phase-2 test or the xregisterdevice.c
  `NetworkId`/`Response` test, so supply both.
- Post-registration session (76-char cred, 56-byte plaintext) → the same
  combined reply. A live build-001 radio sends this once it accepts the
  register ack; treating it as unknown sends it back to registration.

A working server only needs to echo these (as `pure_lounge_server.py` does); it
does not need the device key. Recovering the *device* key would require reading
the radio's NVS (flash), which is out of scope for the network-only approach.

### The radio's HTTP client is picky (libneon)
The firmware talks HTTP through an old **libneon** (`libneon.so.26` in the
rootfs). It is not tolerant of a "plain" HTTP/1.1 reply: it needs the portal's
exact response framing, or it treats the reply as incomplete and re-sends the
same request. This shows up as an endless **login-phase-1 loop** (the radio
repeats phase 1 with a fresh credential every 1–2 s, never sends phase 2, then
falls back to `X_RegisterDevice`). The reply must match the capture
(`Siesta-Flow-after-coldboot-play-lounge.pcap`) apart from `Server`/`Date`:

- **`Connection: keep-alive` must be present explicitly.** This is the one that
  matters: the original portal sent it, and a reply without it is rejected.
- Header set/order: `Content-Type`, `Content-Length`, `Connection: keep-alive`,
  `Cache-Control: private`, `Accept-Ranges: bytes`, `Ext:` (empty),
  [`Set-Cookie`], `X-Powered-By: ASP.NET`.
- **Empty response elements are self-closing**: `<u:X_LoginResponse
  xmlns:u="…" />` (312-byte phase-2 body), not `<u:X_LoginResponse …></u:…>`.
- Phase 1's reply carries **no** `Set-Cookie`; phase 2's carries
  `Set-Cookie: sdata=…; expires=…; path=/` — with the value **URL-encoded and
  unpadded** (`+`→`%2B`, `/`→`%2F`, no trailing `=`, 192 chars = 144 bytes in
  the capture) and the expires date in the old **Netscape dash format**
  (`Mon, 01-May-2023 09:13:22 GMT`, no spaces). A raw base64 value with
  `+`/`/`/`=` and an RFC 1123 space-dated expires is **not stored** by the
  radio: a field log (2026-12-13, build 001) shows it looping
  `X_RegisterDevice` → 76-char `X_Login` while sending `Cookie: sdata=`
  empty on every request, whereas the captured radio echoed the portal's
  cookie verbatim on the very next request.

The session value (`pure:Response` / `sdata`) is not validated for format by
the firmware; the framing is what it checks.

### Secondary crypto (not on the login path)
- **XTEA** in `ImaginationKLkey` code: encrypt `0x1011c304`, decrypt
  `0x1011c268`, driver `0x1011c0a8` (32 rounds, delta `0x9E3779B9`, big-endian
  key words). Used by the firmware-upgrade/validation path, not the Lounge
  credential. Implemented + round-trip tested in `lounge_crypto.py`.

## Does anyone else solve this?
- The **Lounge protocol itself** (radio.thelounge.com) has no public write-up of
  the login cryptography; only the HTTP/XML framing (this repo + the pcap).
- The **Frontier Silicon** ecosystem (`fsapi-tools`, `frontier-silicon-firmwares`,
  `Radio-API`, `fairable`) covers the *later airable/UNDOK* stack (META/MEOS with
  an HTTPS API), not this older Pure `conwy` app. That stack is fully documented
  if we ever want the FSAPI side.
- No one appears to have disassembled `conwy.app.elf`; the cause was the
  mistaken "VideoCore / unknown arch" assumption, now corrected.

## Historical DFU/firmware notes (from fwhacking blog)
`Siesta_Flow_v1.6.dfu` layout: `NVS1, LDRS, LDLK, LDLZ, LKGZ, SQFS (squashfs v3),
FREE, DFUSIG(16)`. Kernel modules confirm `metag-linux-*` + Chorus 2 GPIO/I2C/LCD.
The firmware is **not cryptographically signed**: that trailing `DFUSIG(16)` is
the standard 16-byte DFU *file* suffix (a CRC32 and the `DFU` marker, not a
signature), and every partition-table entry carries only a CRC32 — its signature
word is `0x00000000`. Modified images written to the raw USB-DFU region boot
normally; a telnet-enabled image is built and flashed this way in
[`hardware/HARDWARE-ROOT-NOTES.md`](hardware/HARDWARE-ROOT-NOTES.md).

## The radio's Lounge protocol (from the capture)

The pcap (`Siesta-Flow-after-coldboot-play-lounge.pcap`) shows the full sequence
the radio runs against the portal:

1. DNS `radio.thelounge.com` → CNAME `radio.flowworld.com` → an IP.
2. `POST /radioportal/content.cds` with `action=X_Login`, a **128-char**
   `pure:CredentialObject`, `pure:MAC`, `pure:PV`.
   Reply: `X_LoginResponse` containing a 64-char `pure:Response` session key.
3. A second `X_Login` with a **140-char** `pure:CredentialObject`.
   Reply: empty `X_LoginResponse` plus `Set-Cookie: sdata=<…>`.
4. GETs on the same host: `GetSystemUpdateID`, `X_GetNameList`, `X_GetInfo`
   (server time + a `ConfigData` block of portal endpoints), `GetTime`,
   `X_DMDUserInfo`, `X_GetUserInfo`, `Browse`.
5. DNS `p.flowlive.com`, `GET /r/27/84/8427.m3u`, then the URL inside that m3u
   (itself often another playlist) and finally the audio stream.

### What the portal pushed via `X_GetInfo` → `ConfigData`
The original server's `ConfigData` told the radio about several endpoints, which
the radio then fetched directly. None are hard-coded in `conwy.app.elf`; they are
delivered **by the portal**, so a replacement server that omits them means the
radio never learns them. In the capture:

| `ConfigData` key | Value (original) | Purpose |
|------------------|------------------|---------|
| `AdvertURL` | `http://media.thelounge.com/adverts/advert.php` | in-UI **adverts** |
| `EditorialAPI` | `http://new.thelounge.com/uk/api/editorial` | editorial content |
| `ProductSearchURL` | `http://r.pure.com/contentsearch/…` | product search |
| `DefaultSlideshowServer` | `46.137.120.177` | slideshow / album art |
| `ShortlinksURL` | `http://new.thelounge.com/l/api/…` | short-link API |
| `DefaultObjectURL` | `http://media.thelounge.com/defaultobject/` | default album art |
| `PCDImageUrlTemplate` | `http://i.img.co/…` | album-art image host |
| `WebHomepage` / `WebHelp` | `connect.pure.com` / `new.thelounge.com` | help/account pages |

Separately, the firmware has a **paid music store** ("DMD"): the actions
`X_DMDGetTrackPrice`, `X_DMDPurchaseTrack`, `X_DMDTopup`,
`X_DMDGetTopupAmounts`, `X_DMDUserInfo` plus UI strings such as "Track purchase"
and "Topup". It also references **Shazam / "PURE Tag"** for audio fingerprinting.
There is **no evidence of usage/behaviour telemetry** being sent; the outbound
traffic is login, account/user info, browsing, and fetching adverts/art.

### Login acceptance (why the radio retries when it's unhappy)
The firmware considers a login successful only when the phase-2 `X_Login` reply
contains **both** an `X_LoginResponse` **and** a `Set-Cookie` header
(`0x100b574c` / `0x100b600c`). Without the cookie it sets error state `6` and
retries in a tight loop. `GetTime` must also be the plain-text
`time=DD/MM/YYYY HH:MM:SS±HH:MM` body (parsed with `strptime("%d/%m/%Y%n%H:%M:%S")`,
which ignores the offset), and `GetSystemUpdateID` must use `<Id>`, not
`<pure:Id>`. Response roots differ: `GetSystemUpdateID`, `Browse`, `Search`,
`GetSearchCapabilities`, `GetSortCapabilities` have **no** `X_` prefix; most
others do (`X_GetInfoResponse`, …).

### Reply completion test for `x*.c` actions (incl. `X_RegisterDevice`)
`0x100b55ac` walks the reply's elements and treats it as success only when:

- a **`Response`** element has a **non-empty** value that base64-decodes and
  decrypts under the device key (`0x100b4ff4` → `0x100baff8`), **or**
- a **`NetworkId`** element with a non-empty value is present.

An empty `<pure:Response />` therefore fails the test, and the radio re-posts the
request forever — this is what makes `X_RegisterDevice` loop. Acknowledgements
must carry a valid, device-key-encrypted `<pure:Response>…</pure:Response>` (the
server reuses the captured session-key blob) plus a `Set-Cookie` header.

### Login reply validators (v5.1 / v5.1a / v5.1_US — same code)
The login request variants use **different** completion callbacks (verified in
the build-001 dump, build 005 and build 008; the code is the same in all three):

- **Phase 1** (128-char credential) — `0x100b4488` in build 001. Accepts when a
  **`Response`** element (8 chars) has a **non-empty** value that base64-decodes
  and decrypts under the device key (`0x100b3bf8` → `0x100b9408`, 32-byte key).
  **No `Set-Cookie` is required** — which is why the captured phase-1 reply had
  none and the radio still advanced to phase 2.
- **Phase 2** (140-char credential) — `0x100b4328`. Accepts only when an
  **`X_LoginResponse`** element (15 chars) is present **and** a `Set-Cookie`
  header is found (`0x100b3b5c`).
- **Post-registration** (88- and 76-char credentials) — a live build-001 radio
  sends these after its `X_RegisterDevice` ack. Emulating build-001
  (`emu-harness/validate` under `qemu-meta`, validators re-derived at
  register `0x100b39bc` / session `0x100b4328` / phase-1 `0x100b4488`)
  settles which reply each form needs: the **76-char session login is judged by
  the session validator `0x100b4328`** (dispatcher `0x100aff00` picks the
  default entry of the table at `0x10205858`), which accepts an
  `X_LoginResponse` element **plus a `Set-Cookie` header** and **rejects a
  cookie-less reply** (a `Response`-only body fails it). So the 76-char login
  must get exactly the captured phase-2 shape: empty self-closing
  `X_LoginResponse` (312-byte body) + `Set-Cookie`. The 88-char fallback gets
  the combined reply (`X_LoginResponse` + `NetworkId` + `Response` + cookie).

`xlogin.c` has three request builders in build 001 (`0x100b3f0c`, `0x100b406c`,
`0x100b41cc`; descriptors in the table at `0x10205858`). Two of them pass
`0x100b4328` as the completion callback (the post-registration and
session-completing paths); the middle one passes `0x100b4488` for the 128-char
phase-1 path.

`X_RegisterDevice` uses the same `Response`/`NetworkId` test as the register
section above. A real build-001 cold boot shows phase 1 repeated, then
`X_RegisterDevice`, then the 88-char login; when the 88-char reply lacks the
cookie, the radio loops back to `X_RegisterDevice`.

### Lounge menu / Browse (DIDL-Lite)
The "Lounge" source is the device's **favourites folder**, browsed over the UPnP
`ContentDirectory` `Browse` action with an escaped DIDL-Lite document in
`<Result>`:

- The radio stores its saved station as `FT2|ALLITEMS|C<n>`, so the tree is
  `ObjectID=0` → one **container** `FT2|ALLITEMS` (class
  `object.container.storageFolder.directory.favourites.radioHome`, with
  `childCount`/`sorted="1"`) → station **items** (class
  `object.item.audioItem.audioBroadcast.netRadio`, `bookmarked="1"`, and a
  `<res protocolInfo="SHOUTCAST/SHOUTCAST:*:MP3:*">`). In the pcap the folder was
  `F388286` ("Siesta", parent `FT2`) and the saved station `F388286|C4044`.
- **Every `Browse`/`Search` reply must carry `<pure:X_ParentID>` immediately
  after `</Result>`** (= the `parentID` of the returned objects). Omitting it
  makes the radio reject the menu with *"connection could not be established —
  check your service status"*, even though the HTTP status is 200.
- The whole DIDL-Lite document is XML-escaped into `<Result>`.

`pure_lounge_server.py --stations-dir` serves exactly this tree; picking a
station makes the radio fetch that station's `/station/<i>.m3u`. Verified on a
real Siesta Flow.

### Firmware update mechanism
There is no separate update server. `xsoftwareupgrade.c` uses the portal
(`X_GetSoftwareUpgradeList` with `pure:SwBuild`, plus `<pure:SoftwareUpgrades/>`
in `X_GetInfo`) and only downloads when the reply carries a `<SoftwareUpgrade>`
entry (`InternalBuild`/`BuildNumber`/`Version`/`Url`); the image lands in
`/tmpramfs/dfuimage` as an ordinary (CRC-checked) `.dfu`. There is **no
cryptographic signature** — the loader boots modified images (see
[`hardware/HARDWARE-ROOT-NOTES.md`](hardware/HARDWARE-ROOT-NOTES.md)) — so a
replacement server's only safeguard is to never offer an upgrade at all.

#### Why a replacement server can't (yet) make the radio offer an update

The whole detection path was disassembled. Every individual step checks out — yet
no on‑the‑wire form we tried makes the radio show "update available". The chain:

- The **`X_GetInfo` handler (`0x100b7ccc`)** and the **`X_GetSoftwareUpgradeList`
  handler (`0x100b8c28`)** both re‑parse the reply, find the `SoftwareUpgrades`
  element, and pass its *text content* to the upgrade handler (text ptr `[node+0x1c]`,
  len `[node+0x20]`, both set by the SAX text callback `0x1005d6e8`).
- The **upgrade handler (`0x100b8cd4`)** NUL‑terminates the text, runs it through the
  XML‑entity decoder **`0x1011bab4`** (`&lt;`→`<`, `&gt;`→`>`, `&amp;`, `&quot;`,
  `&apos;`, decoded in place — this decoder *is* on the live path; the lookalike
  `0x10119eb8` is never called), re‑parses the decoded text, and for each
  `<SoftwareUpgrade>` sibling scans its six children (`InternalBuild`, `BuildNumber`,
  `UserVersion`, `Level`, `Url`, `Description`; the getter `0x1005d0e4` re‑scans the
  node text and exposes each value at `[child+0x20]`/`[child+0x24]`). Only when all
  six are present does it run the version decision.
- The **version decision (`0x100ba430`)**: `fn1 (0x100ba324)` requires version indices
  0/1/6 equal, `fn2 (0x100ba380)` requires the advertised version lexically greater
  over indices 2/3/4/5. On success it allocates a 480‑byte node and **appends it to
  the current‑offer list at `0x101b0aa0`** (`[+0]` head, `[+4]` tail, `[+8]` count,
  `[+0xc]` the live 8‑long version `2.53.1.65.0.0.5.1`). For `2.53.1.66` vs `.65`
  both predicates pass.

That append makes `0x101b0aa0` a reliable **oracle** for "did an offer fire". Read
back live by ptrace, it stays `head=tail=count=0` for **every** wire form tried —
`<SoftwareUpgrade>` as a CDATA section, as bare child markup, and XML‑escaped
(`&lt;SoftwareUpgrade&gt;…`) — version field always intact, no crash. Since every
static link is individually correct, the failure is **runtime‑only** and could not
be pinned by disassembly alone (prime remaining suspects: the reply's SOAP
`Envelope`/`Body` nesting upstream of the handler, or the child‑match on our exact
byte layout). The server's `software_upgrades()` helper emits the XML-escaped form
(the one the decode-then-reparse path expects, matching the escaping this server
already uses for ConfigData/NameList); the CDATA and bare-markup variants were
tried and ruled out. It **defaults to advertising nothing** (`--advertise-upgrade`
opts in) — which, given the above, is also the only state known to be safe.

#### UPDATE (2026-12-14): the radio CAN be made to offer — full OTA chain proven on-device

The "no wire form makes it offer" conclusion above is **superseded**. Two things changed:

1. **Binary-identity correction.** The disassembly those addresses came from
   (`conwy_m.elf`, 2 036 832 B) is **dj1471's build, not this device's**. The device
   runs a *different, larger* `conwy.app.elf` (**2 104 456 B**, `.text` `0x18d3fc` vs
   `0x17d8f8`; both link `.text` at vaddr `0x10005000`, fileoff = vaddr − `0x10005000`),
   so every `0x100b7ccc / 0x100b8c28 / 0x100b8cd4 / 0x100ba430 / 0x1011bab4` above is
   **wrong for the device**. Re-disassembled from the device binary, the real routines
   are: upgrade handler **`0x100b70d8`**, entity decoder `0x10119eb8`, reparse
   `0x1005d824`, 488-byte zero-init **`0x100b841c`**, six field stores
   `0x100b84a0/8500/8534/8580/85b4/8600`, count check `CMP D1.5,#6` @ **`0x100b72a4`**,
   version decision **`0x100b8834`** (`fn1 0x100b8728`, `fn2 0x100b8784`). The runtime
   oracle `0x101b0aa0` (live-scanned) was device-correct all along.

2. **We stopped chasing the runtime-only parse failure and bypassed it.** A 132-byte
   self-contained patch is spliced into the handler at vaddr **`0x100b70f8`** (fileoff
   `0xb20f8`), overwriting the decode→reparse→field-parse. It zero-inits the local
   advertised struct (`CALLR 0x100b841c`), writes the version array directly
   (`[+4..+0x1c]=2,53,1,66,0,0,5`, valid `[+0x20]=1`), then replicates the handler's own
   decision call (`current=*(ctx+0x1d98)`, `&local`, `CALLR 0x100b8834`, on success
   `[result+4]++`) and branches to the epilogue `0x100b7304`. It uses only same-vaddr
   device functions + inline immediates + a handler-relative branch, so it is robust to
   the layout difference. Built with the Meta cross-toolchain (`as` + `ld -T` with the
   call targets as absolute symbols), swapped into the rootfs via the proven
   telnet-image build, DFU-flashed. **SQFS-only → recoverable via auto-DFU.**

**On-device result (this is the breakthrough):** with the server advertising
(`--advertise-upgrade`), after a clean boot the forced offer fires —
`0x101b0aa0` reads `head=0x102e8448 tail=0x102e8448 count=1`, conwy stable (uptime
320 s, no crash). The **radio display shows “WLAN-Upgrade / Neue Version verfügbar: /
Für Upgrade OK drücken / Abbruch   OK”**, and pressing **OK → “WLAN-Upgrade /
Download …”**. So the entire chain works: *server advertises → patched handler forces
the offer → UI consumes it and prompts → OK triggers the download*. (The menu path uses
caller B `X_GetSoftwareUpgradeList&pure:SwBuild=64`, also routed through the patched
handler.)

**Open item — where the download points.** On OK the radio produced **no**
`GET /firmware/update.dfu` to our server and the download ended as a no-op ⇒ conwy
downloads from the **offer node's own `Url` field** (`+0x60`), not from the live
`X_GetSoftwareUpgradeList` reply. The minimal patch leaves that field empty (as it does
`UserVersion` `+0x4d`, hence the blank version line on the display). **Next:** fill the
node's `Url` + `UserVersion` (+`Level`/`BuildNumber`/`Description`) in the patch, and
have the server actually serve a firmware at `/firmware/update.dfu`; then verify whether
the radio's WLAN-OTA flasher accepts our `.dfu` payload (it lands in `/tmpramfs/dfuimage`,
CRC-checked, unsigned — see above).

#### Goal / direction

The aim is to make **WLAN (OTA) firmware updates** work so future flashes no longer need
the USB-DFU path, and — as the clean long-term route — to **reverse-engineer
`conwy.app.elf`** (disassemble → reconstruct C → rebuild a near-identical ELF) in order
to locate and **fix the actual bug(s)** in its `SoftwareUpgrades` parse, so a plain
server-driven offer works without the RAM/disk patch. The force-offer patch above is the
interim bridge that proves the rest of the OTA chain (UI + download trigger + flasher)
is sound.
