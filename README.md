# Pure "The Lounge" — local replacement server

A small, dependency-free Python server that stands in for Pure's retired
"The Lounge" portal. It lets a Pure Siesta Flow (and, in
principle, similar Pure Wi-Fi radios like the Evoke — only the Siesta Flow is
tested) keep using internet radio — and the alarm-clock **"Lounge"**
source — from your own network, without contacting Pure or anyone else.

Pure shut the portal down on **9 May 2023**, which left these Wi-Fi radios with
no internet-radio function. My main motivation was the **alarm clock**: the
Siesta Flow can wake to DAB+, FM or "The Lounge", but *not* the UPnP
media-player — so reviving "The Lounge" locally was the only way to keep waking
up to an internet station. Before the shutdown I captured the (plain HTTP)
traffic to `radio.thelounge.com` / `p.flowlive.com` and reverse-engineered the
protocol; this server replays it locally.

The project has since grown well past its original stuck point (the login
`pure:CredentialObject`): thanks to **[@dj1471](https://github.com/dj1471)**'s
fork, merged in here, the login/session-key crypto is solved and the firmware —
Imagination **META**, not the unknown architecture it first looked like — has
been disassembled; on top of that, stations can be switched from the radio's own
menu, and a root shell has been obtained over USB-DFU. See [Credits](#credits) for who did
what, and [`re/FIRMWARE-RE-NOTES.md`](re/FIRMWARE-RE-NOTES.md) /
[`re/hardware/HARDWARE-ROOT-NOTES.md`](re/hardware/HARDWARE-ROOT-NOTES.md) for the
details.

## What works

- **Login / portal handshake** — the `X_Login` sequence on power-on and the
  hourly wake-up (including the extra login an unregistered radio sends after
  `X_RegisterDevice`), so the radio comes back up on "The Lounge" instead of
  failing against the dead portal.
- **Internet radio playback** — the radio plays whatever stream you configure.
- **Several stations, switchable on the radio** — with `--stations-dir` the
  "Lounge" becomes a menu you browse on the device; picking a station switches
  the stream (each is served as its own playlist). Verified on a real Siesta Flow.
- **Alarm clock on "The Lounge"** — wake up to an internet station again (the
  Siesta Flow can alarm on DAB+/FM/"The Lounge", but not the UPnP media-player).
  The alarm source (`alarms|…` item) can play a **different** stream from the
  Lounge stations: use `--alarm-url` for one alarm stream or `--alarms-dir` for
  several (served as `/alarm/<i>.m3u`). If neither is set the alarm falls back to
  the first main station.
- **Clock sync** — the radio sets its time from the server (`GetTime`).
- **Runs unattended** — one hardened `systemd` service, one log line per request.
- **Optional: a root shell on the radio** — flashing a modified firmware image
  enables `telnetd`, giving a `root` shell on the device's (busybox) Linux. You
  can deliver that image either over **USB-DFU**, or **over-the-air from this
  server** (`--advertise-upgrade`, see *Firmware updates over the air (OTA)* below — no USB, no cable
  needed). The current **v10** image adds updated WLAN firmware (9.70.10) and a
  patched `wpa_supplicant` (stock 0.5.7 → 0.5.11, KRACK/EAPOL fixes); build it
  with `re/hardware/build_dfu.sh`. (OTA itself is conwy's own built-in flasher
  driven by the server, not something the image adds — it is just the other way
  to deliver the image.) For a quick shell without a toolchain the repo also
  ships the pre-built minimal `re/hardware/telnetd_image_v7.bin` (telnet only).
  None of this is needed to use "The Lounge" for internet radio — it is a
  separate, optional foothold for on-device tinkering. See
  [`re/hardware/HARDWARE-ROOT-NOTES.md`](re/hardware/HARDWARE-ROOT-NOTES.md).

Deliberately **not** provided, to keep the radio local and safe: the paid music
store, adverts/editorial, album art and slideshows, and account/favourites sync.
Firmware updates are **off by default** but available as opt-in OTA (see *What it
changes about the radio's behaviour*, below).

## What it does

When the radio powers on (and every hour after), it performs a login handshake
(and, if it is not yet registered, an `X_RegisterDevice` plus a further login)
and then polls a handful of endpoints before fetching a playlist. The server
answers those requests locally and gives the radio a playlist that points at
whatever stream *you* configure. Everything is generated on the fly; the server
never makes outbound connections.

Specifically, it answers:

| Endpoint | Purpose |
|----------|---------|
| `POST /radioportal/content.cds` | the `X_Login` handshake (including the post-registration login) |
| `GET /radioportal/content.cds?action=…` | the post-login polling API (`X_GetInfo`, `Browse`, `X_GetUserInfo`, …) |
| `GET /radioportal/simple.cds?action=GetTime` | clock sync (plain-text `time=…`) |
| `GET /station/<i>.m3u` | playlist for station *i* (`--stations-dir`); also the `<res>` target in Browse items |
| `GET /alarm.m3u`, `/alarm/<i>.m3u` | playlist for the alarm stream (`--alarm-url` / `--alarms-dir`) |
| `GET *.m3u` / `*.asx` | the playlist for your stream (first station) |

### What it changes about the radio's behaviour

The original portal configured several extra services that the radio then
contacted directly. The replacement server simply doesn't provide them, so the
radio never learns about them:

- **Adverts / editorial / product search / album-art and slideshow servers** —
  these were URLs delivered by the portal (`AdvertURL`, `EditorialAPI`,
  `ProductSearchURL`, image hosts, …). With those entries gone, the radio fetches
  none of them.
- **Music store (paid track purchase and account top-up)** — the relevant digital
  media ("DMD") actions are acknowledged without any transaction, so no shop
  appears and nothing is bought.
- **Account/registration pages, favourites sync** — acknowledged but not stored.
  `X_RegisterUser` (the "Register with the Lounge" code entry, manual §2.2) is
  accepted with **any** code — it cannot be validated locally and the server
  never contacts connect.pure.com — so a clean, never-registered radio can
  complete registration against the local server.
- **Firmware updates** — by default the server reports "no update available", so
  the radio never downloads one. It *can* advertise and serve a real over-the-air
  update with `--advertise-upgrade` / `--upgrade-image`: the on-device offer, the
  download and the flash then work end-to-end from this server alone — no USB, no
  patched firmware. Off by default on purpose: the firmware is unsigned, so whatever
  you point `--upgrade-image` at is flashed unchecked. Enable it only to serve an
  image you built and trust; recovery from a bad flash is USB-DFU. The served
  image is the same bytes for every regional variant, and a radio may even report
  a different variant after flashing, so to avoid re-offering the same image in a
  loop the server keys on the image, not the version: it **remembers a radio once
  it has pulled the image in full** (a hash of its MAC and the image, in
  `--upgrade-state-file` — never the raw MAC) and withholds that offer from it
  afterwards — you can leave `--advertise-upgrade` on; a byte-different image
  re-offers, `--readvertise` forces it.

This is not primarily about "telemetry": the radio's outbound traffic is login,
account/user info, browsing, and fetching adverts/art. The point is to make the
radio a strictly local device and drop the obsolete to-Pure and third-party
behaviour. See [`re/FIRMWARE-RE-NOTES.md`](re/FIRMWARE-RE-NOTES.md) for the full
protocol and what each endpoint does.

### Security posture

- Answers **only** requests whose `Host` header is a known Pure hostname
  (anything else gets `421`); every path maps to a fixed response, never a file.
- Caps POST bodies (64 KiB → `413`), uses socket timeouts, sets
  `Cache-Control: no-store` / `nosniff`, and tolerates the radio dropping
  connections mid-reply without tracebacks.
- Opens no outbound connections.

It listens on all interfaces by default so the radio (a separate device) can
reach it; use `--host` to pin one address.

## Requirements

- **Python 3.9+**, standard library only. Port 80 needs root (or use `--port`).
- Redirect the Pure hostnames on your router to the machine running the server,
  so the radio talks to it instead of the (dead) real portal. Map at least:
  - `radio.thelounge.com`
  - `radio.flowworld.com` (the CNAME target `radio.thelounge.com` resolves to)
  - `p.flowlive.com`
  - optionally `media.thelounge.com`, `i.img.co`, `r.pure.com`,
    `new.thelounge.com`, `connect.pure.com`, `www.thelounge.com`, `www.pure.com`
    (they are answered blank)

  Example (LANCOM), replacing `192.168.1.50` with your server's LAN IP:
  ```
  cd /Setup/DNS/DNS-List
  add radio.thelounge.com 0 192.168.1.50
  add radio.flowworld.com 0 192.168.1.50
  add p.flowlive.com 0 192.168.1.50
  ```
- Optionally block the radio from the internet so nothing beyond this server is
  contacted.

## Usage

```bash
# Serve the radio on the LAN, telling it what to play. --radio-url is optional:
# point it at a direct stream or a Shoutcast/Icecast .m3u/.pls playlist (the
# radio follows playlists itself); omit it to serve an empty playlist.
sudo python3 pure_lounge_server.py \
    --radio-url http://radio.example.org:8000/stream.mp3 --stream-name "My Station"

# Offer SEVERAL stations the radio can switch between: point --stations-dir at a
# folder of .m3u/.m3u8/.pls playlist files. Each file becomes one selectable
# station (named from its #EXTINF title, or the file name).
sudo python3 pure_lounge_server.py --stations-dir ./stations

# Pin a single interface and use a non-privileged port for testing
python3 pure_lounge_server.py --host 127.0.0.1 --port 8080 \
    --radio-url http://radio.example.org:8000/stream.mp3 --debug
```

### Stations in The Lounge
The radio fetches the Lounge home screen as the children of `ObjectID=0` when
the source is selected, so the server lists the station **items** there
directly — the "favourites shown by default" behaviour — meaning the stream(s)
are on screen the moment The Lounge is picked. With `--stations-dir`, scroll
with the up/down keys to switch between them; each station is served as its own
`/station/<i>.m3u` playlist. Items are `audioBroadcast.netRadio` with a
SHOUTCAST `<res>`, and every Browse reply carries `<pure:X_ParentID>` — the shape
the radio needs or it shows *"check your service status."* A `BrowseMetadata` on
a container echoes the browsed `ObjectID` back as the container's `id` (the
radio matches replies by id — replying with a different id makes the source
menu render empty until the user scrolls). A single `--radio-url` works too.

| Option | Default | Description |
|--------|---------|-------------|
| `--radio-url` / `--stream-url` | *(unset)* | URL the radio plays: a direct audio stream **or** a `.m3u`/`.pls` playlist it will follow. Optional — if omitted the server serves an empty playlist (nothing to play) but still answers every other endpoint |
| `--host` | `0.0.0.0` | Interface to bind (all interfaces by default; pin one address if you prefer) |
| `--port` | `80` | Listen port |
| `--stream-name` | `Local Internet Radio` | Station title (single-station mode) |
| `--stations-dir` | *(unset)* | A folder of `.m3u`/`.m3u8`/`.pls` files; each becomes a station the radio can switch between in the Lounge menu. Takes precedence over `--radio-url` |
| `--alarm-url` | *(unset)* | Stream the radio's **alarm** source plays (the `alarms\|…` item), served as `/alarm.m3u`. Falls back to the first main station if unset |
| `--alarms-dir` | *(unset)* | Folder of `.m3u`/`.m3u8`/`.pls` files for alarm items, served as `/alarm/<i>.m3u`. Takes precedence over `--alarm-url` |
| `--alarm-name` | `Alarm` | Display name of the alarm stream (single-alarm mode) |
| `--debug`, `-d` (alias `-v`) | off | Detailed debug output (raw requests, headers, response bodies, decrypted credential) |

### Why a URL, and why a playlist is fine
The real portal's m3u contained a URL that the radio then fetched; in the
capture that was itself another playlist (`…/high.m3u`) which finally listed the
stream (`…/radio.mp3`). So `--radio-url` may point straight at a stream or at a
playlist — either works; the radio follows playlists itself.

### Logging
By default the log shows one readable line per request, so you can follow what
the radio is doing:

```
15:18:48  recognised radio: Siesta Flow, firmware 2.53.1.65.0.0.005
15:18:48  radio posted X_RegisterDevice (acknowledged)
15:18:48  login (120-char credential) -> session-completing reply
15:18:48  192.168.0.151 POST /radioportal/content.cds -> 200  [login or posted action]
15:18:57  192.168.0.151 GET  /radioportal/content.cds -> 200  [GetSystemUpdateID (check whether the portal data changed)]
15:18:58  192.168.0.151 GET  /radioportal/simple.cds  -> 200  [clock sync (GetTime)]
15:20:03  192.168.0.151 GET  /station/0.m3u            -> 200  [request playlist (m3u)]
```

Use `--debug` if something isn't working: it adds the full request line,
headers, the response body, and the (decrypted) credential.

### Run on boot (systemd)
`pure-lounge.service` runs the server as a background service that starts at boot
and restarts on failure. It binds port 80 without full root (only
`CAP_NET_BIND_SERVICE`) and logs one line per request to the journal.

```bash
# put the files where the unit expects them (adjust user/paths if not "pi")
mkdir -p /home/pi/pure-lounge/stations
cp pure_lounge_server.py lounge_crypto.py /home/pi/pure-lounge/
cp your-stations/*.m3u                    /home/pi/pure-lounge/stations/

sudo cp pure-lounge.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now pure-lounge.service

systemctl status pure-lounge.service      # should be "active (running)"
journalctl -u pure-lounge.service -f      # live, one line per request
```

`pure-lounge.service` is ready for the Raspberry Pi default (user `pi`). On
another system or user, either edit `User=`/`Group=` and the `/home/pi/…` paths,
or start from [`pure-lounge.service.example`](pure-lounge.service.example), which
uses `<placeholders>`. Nothing is hard-coded in the server itself —
`--stations-dir` is just a command-line argument, so it runs anywhere Python 3.9+
does. After changing stations or the server: `sudo systemctl restart
pure-lounge.service`.

### Firmware updates over the air (OTA)

The server can push a firmware image to the radio over Wi-Fi — the path Pure's
portal used — so you can flash a modified image **without USB-DFU**. Off by
default; enable it only to serve an image you built and trust (the firmware is
unsigned, so whatever you serve is flashed unchecked).

1. **Get a `.dfu` image.** Build the v10 image with
   [`re/hardware/build_dfu.sh`](re/hardware/build_dfu.sh); it outputs a proper
   `.dfu` (raw flash image + the 16-byte DFU suffix). A plain `.bin` needs that
   suffix appended first — see
   [`re/hardware/HARDWARE-ROOT-NOTES.md`](re/hardware/HARDWARE-ROOT-NOTES.md).
2. **Run the server with the upgrade advertised:**
   ```bash
   sudo python3 pure_lounge_server.py --stations-dir ./stations \
       --advertise-upgrade \
       --upgrade-url http://radio.thelounge.com/firmware/update.dfu \
       --upgrade-image /path/to/telnetd_image_v10_wlan.dfu
   ```
   - `--upgrade-image` is the file **on disk** — its name and location are yours
     to choose; give the real path.
   - `--upgrade-url` is the URL the radio is told to fetch. Its **host** must be a
     Pure hostname you already redirect to this server (e.g.
     `radio.thelounge.com`, see *Requirements*); its **path**
     (`/firmware/update.dfu` here) is just where the server serves the image —
     pick any path, it need not match the file name on disk.
   - `--upgrade-build` is the version advertised so the radio treats the offer
     as newer. Leave it **unset** (the default) and the server derives it per
     radio from that radio's own reported firmware — one build above it, keeping
     the radio's `.001` / `.005` / `.008` variant. This matters because a radio
     only accepts an upgrade of **its own** variant: a `.001` radio rejects a
     `.005` offer on screen ("no update available"). Pass an explicit version to
     advertise the same build to every radio instead.
3. **On the radio:** the offer appears on its own (the radio polls) or via
   *Settings → check for upgrade*. Accept it; the radio downloads the image, shows
   *"Installation in progress — do not turn off your radio"*, flashes and reboots
   into the new firmware.
4. **You can leave the server running.** The served image is byte-identical for
   every regional variant, and a radio may report a different variant after
   flashing (a `.001` unit flashed with a `.005`-based image ends up reporting
   `.005`), so the server keys the ledger on the image, not the version: it
   remembers each radio once it has pulled the image in full — it stores a hash
   of the radio's MAC and the image in
   `--upgrade-state-file` (default `pure_lounge_upgrades.json`, kept next to the
   server script so it is found whatever directory you launch from; never the raw
   MAC) and withholds the offer from that radio afterwards, across restarts too.
   The image is matched by its **contents** (a hash of the bytes), not its file
   name — rebuild or swap in a byte-different `.dfu` and the radio is offered it
   again automatically, even if the file keeps the same name and path; a change
   to the advertised version string alone does not. A radio is also only offered
   once it has registered this session (so the server knows its MAC and variant),
   which is what keeps an already-flashed radio from being briefly re-offered
   after a server restart before it re-identifies itself. To re-flash the
   byte-identical image, pass `--readvertise` (or clear the state file).

Recovery from a bad flash is USB-DFU
([`re/hardware/HARDWARE-ROOT-NOTES.md`](re/hardware/HARDWARE-ROOT-NOTES.md)); NVS
(your Wi-Fi/settings) is never touched by a flash.

## Limitations

- It does not need to verify the radio's credential — but it **does** craft
  the `pure:Response` blobs in the register/login replies (Blowfish-CBC +
  HMAC-SHA256 under the firmware's register key, then under the session key it
  hands out), because a reply whose `Response` fails that check makes the radio
  loop `X_RegisterDevice` → `X_Login` forever (see re/FIRMWARE-RE-NOTES.md).
- Album art / slideshow images are not served; cover images may be missing.

## The radio (hardware)

Quick facts about the Siesta Flow itself (full detail, plus the root shell and
flashing, in [`re/hardware/HARDWARE-ROOT-NOTES.md`](re/hardware/HARDWARE-ROOT-NOTES.md)):

| | |
|---|---|
| Firmware | **v5.1a** (`conwy` `2.53.1.65.005`), Pure's last V5.1 (Dec 2021) — the base of the v10 telnet/OTA image in `re/hardware/` |
| SoC / CPU | Frontier Silicon **Chorus 2**, Imagination **META** 1.2 @ 133.9 MHz |
| OS | Linux 2.4.34.5, busybox 1.2.1, uClibc 0.9.28, GStreamer 0.10 |
| RAM | 28 MB |
| Flash | **AT45DB321x** SPI DataFlash, **32 Mbit** (`0x420000` = 4,325,376 B, 528-byte pages); read-only SquashFS root (kernel `squashfs 3.1` driver) |
| Wi-Fi | Marvell 88W8686 (GSPI — firmware `gspi8686.bin` + `helper_gspi.bin`) |
| Display | `/dev/alpha_lcd`, on the SoC's byte LCD controller |
| Buttons | mechanical keys: GPIO matrix (`/dev/c2_gpio7..8`); touch and soft keys: QT2160 over I²C. Read by `conwy`, not the Linux input subsystem |
| GPIO map | keys, backlight and WLAN pins: [`HARDWARE-ROOT-NOTES.md`](re/hardware/HARDWARE-ROOT-NOTES.md#gpio-map) |
| Serial | two 16550A UARTs in-kernel (`ttyS0`/`ttyS1`); no populated header |

### Display too dark? Check the light sensor first

If the display is readable during the splash screen but goes very dark as soon as
the radio has started, the display itself may be fine. One of our radios (`.001`
hardware) did this. When we opened it, the ambient light sensor was turned inwards
instead of sitting in the sleeve that leads to the front, so it never got any
light. With the sensor back in its sleeve and the image without the brightness
patch below, the automatic brightness works again.

**Check first, without opening or flashing anything:** press **Source**, then tap the three
soft keys under the display: **right, middle, left, right**. In the hidden "Eng
mode" menu open *Backlight test* and press *Toggle* until it says *On*. If the
display is now bright (it falls back after about 7 seconds), the display is fine
and the sensor is the first thing to check. If it stays dark, the fault is
somewhere else.

**The fix:** open the radio and make sure the light sensor sits in its sleeve and
points to the front.

**Without opening the radio,** or if the sensor really is broken:
[`re/hardware/build_backlight_image.sh`](re/hardware/build_backlight_image.sh)
builds a firmware image from your own dump that keeps the display at 100 %
brightness. We tested it on the affected `.001` radio before we found the cause,
and it works: the display stays bright and readable, also in standby.

The price is that the **automatic brightness no longer works at all**: the display
is always at 100 %, day and night. The image also contains everything from the v10
image (root shell, updated WLAN firmware and `wpa_supplicant`). Flashing is at your
own risk; back up your own firmware first. Details and the build command are under
*Display brightness* in
[`re/hardware/HARDWARE-ROOT-NOTES.md`](re/hardware/HARDWARE-ROOT-NOTES.md).

## Files

- `pure_lounge_server.py` — the server.
- `lounge_crypto.py` — (Blowfish/XTEA helpers used to decode credentials for
  logging; verified against the firmware).
- `tests/test_pure_lounge_server.py`, `tests/test_lounge_crypto.py` — tests.
- `re/FIRMWARE-RE-NOTES.md` — reverse-engineering notes: the radio's protocol, the
  login/crypto details, and firmware tooling.
- `AGENTS.md` — notes for contributors/agents.
- `re/conwy.app.elf`, `re/Siesta-Flow-after-coldboot-play-lounge.pcap` — the firmware
  binary and portal capture used for the reverse engineering.
- Reverse-engineering tooling: `re/disas-conwy.sh`, `re/conwy_scan.py`,
  `re/lounge_re_funcs.py`, `tests/test_conwy_scan.py`, `re/emu-harness/`,
  `re/derive_portal_key.py`, `re/try_key_derivation.py` (see the RE notes).
- `pure-lounge.service` — a hardened systemd unit for running the server (filled
  in for a Raspberry Pi); `pure-lounge.service.example` — the same with
  `<placeholders>` for any other system/user.
- `re/hardware/` — device-side notes and artefacts:
  [`HARDWARE-ROOT-NOTES.md`](re/hardware/HARDWARE-ROOT-NOTES.md) (root shell over
  USB-DFU, flash/partition layout, the hardware map), `dnload.py` (a pyusb DFU
  flasher), and `build_dfu.sh` + `build_wlan_image.sh` (build the current **v10**
  image: telnet + WLAN firmware 9.70.10 + wpa_supplicant upgraded from the stock
  0.5.7 to 0.5.11 with KRACK/EAPOL fixes + an OTA-flashable `.dfu`; the `.bin`/`.dfu` are full-flash material,
  git-ignored wherever you build them). Also the pre-built minimal
  `telnetd_image_v7.bin` (just `telnetd`), `build_telnet_image.sh` + `assemble.py`
  to rebuild it from your own dump, `build_backlight_image.sh` (one script for
  everything in v10 plus a display that stays at full brightness), and `bootlog_v7.txt` (the
  early boot log).

## Further reading

- The radio's protocol, the hourly-wakeup/login quirks, what each endpoint does,
  the recovered credential key, and how to disassemble/emulate the firmware are
  all in [`re/FIRMWARE-RE-NOTES.md`](re/FIRMWARE-RE-NOTES.md).
- `pure_lounge_server.py --help` lists all options.
- Getting a **root shell**, the flash/partition layout, the hardware map, and
  flashing a modified firmware over USB-DFU are in
  [`re/hardware/HARDWARE-ROOT-NOTES.md`](re/hardware/HARDWARE-ROOT-NOTES.md).
- The radio's hidden **"Eng mode" menu** (Source, then the soft keys under the
  display: right, middle, left, right) is described in the same file.

## Credits

This repository is my own project —
[github.com/Oposum01/Pure-The-Lounge-Simple-HTTP-Server](https://github.com/Oposum01/Pure-The-Lounge-Simple-HTTP-Server).
It now brings together:

- **Jan Fuchs ([@Oposum01](https://github.com/Oposum01))** — the original traffic
  capture (`re/Siesta-Flow-after-coldboot-play-lounge.pcap`), the `re/conwy.app.elf`
  extraction, the first `X_Login`/playlist reverse engineering, and the first
  replacement server.
- **David Johnson ([@dj1471](https://github.com/dj1471))** — the
  [`Pure-The-Lounge-Simple-HTTP-Server` fork](https://github.com/dj1471/Pure-The-Lounge-Simple-HTTP-Server)
  merged in here: cracking the login credential crypto by emulating the META
  firmware, getting the session-key login handshake working (the post-registration
  session login, `_credential_session_key`, `Set-Cookie`), correcting the CPU
  architecture (META, not VideoCore), and the
  `pure_lounge_server.py` rewrite (`lounge_crypto.py`, the RE notes and tooling).
- **"FW Hacking"** — https://fwhacking.blogspot.com/search/label/siesta%20flow —
  Siesta Flow / Aluratek firmware, DFU and telnet groundwork.
- FCC internal photos — https://fccid.io/X280055/Internal-Photos/Internal-photos-1387479
