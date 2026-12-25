# Pure Siesta Flow — root shell, flashing & hardware notes

Notes from getting a **persistent root shell** on a Pure Siesta Flow over the
network, plus the flash layout and hardware map discovered along the way. This
complements [`../FIRMWARE-RE-NOTES.md`](../FIRMWARE-RE-NOTES.md) (the Lounge
protocol / login crypto) with the device side.

> These notes and images are for **your own radio**. The images here are modified
> copies of Pure's firmware (Pure shut the service down in 2023). They contain
> **no personal data** — Wi‑Fi credentials live in the NVS partition, which is
> *outside* the region a DFU flash can reach (see below), so they are never part
> of an image and survive every flash.

## The images: full v10, minimal v7

Both images are built from stock v5.1a (EU, `.005`) firmware and flash over
USB-DFU (below); an image you serve yourself can also be delivered **over-the-air**
from the Lounge server (`--advertise-upgrade`), no cable needed:

- **v10 — the current image.** Telnet root **plus** updated WLAN firmware
  (9.70.10) and a patched `wpa_supplicant` (0.5.11, KRACK/EAPOL fixes). (OTA is
  not something the image adds — it is conwy's own built-in flasher, driven by
  the server; see the delivery note above.) You build it yourself with [`build_dfu.sh`](build_dfu.sh)
  (+ [`build_wlan_image.sh`](build_wlan_image.sh)); its `.bin`/`.dfu` are
  full-flash material and git-ignored, so they are not committed.
- **v7 — the minimal pre-built image** (`telnetd_image_v7.bin`, tracked here):
  stock firmware with only `telnetd` added. The quickest root shell when you want
  no toolchain — the quickstart below uses it.

Everything else here (root login, flashing, recovery, flash layout) applies to
both.

## TL;DR — get a root shell

1. Flash `telnetd_image_v7.bin` via USB‑DFU (see *Flashing*). It is stock
   v5.1a firmware with `telnetd` enabled ~60 s after boot.
2. Wait ~90 s after boot, then:
   ```
   telnet <radio-ip>
   login: default            # just press Enter — no password
   $ su root
   Password: test
   #                         # root shell
   ```

### Why `su` and not a direct root login
`/etc/securetty` lists only `console`/`tty1-8`/`ttyS0-3` — **no `pts`** — so
busybox `login` refuses **root** on a telnet pty (non‑root users are fine).
`su` does **not** consult `securetty`, so escalating from the `default` user
works. The root password is `test` (`/etc/shadow` hash
`$1$abcdefg$HTYxxt/4UaHtg/RehGtL51` == `openssl passwd -1 -salt abcdefg test`).

`/etc` is a **tmpfs** repopulated from the squashfs at every boot
(`S10modules.sh`), so editing `/etc` in the squashfs image *does* take effect;
there is no NVS override of `passwd`/`shadow`.

## The full v10 image

The current image — what you build with [`build_dfu.sh`](build_dfu.sh) (+
[`build_wlan_image.sh`](build_wlan_image.sh)). Its `.bin`/`.dfu` are full-flash
material and git-ignored, so they are **not** committed here; this table records
what a stock build is turned into.

| | |
|---|---|
| File | `telnetd_image_v10_wlan.bin` (3 906 144 bytes raw) → `.dfu` (+ 16‑byte DFU suffix, 3 906 160 bytes). Built locally, git‑ignored (no fixed SHA: a repack differs in squashfs timestamps but flashes/boots identically). |
| Base | official **v5.1a** (`.005`, `conwy` string `2.53.1.65.005 v5.1a`) |
| Root shell | same as v7 — `telnetd` + the `test` root password, plus `/bin/pull` (a tiny `nc`‑style download helper) |
| WLAN firmware | `gspi8686.bin` 9.70.3.p24 → **9.70.10** (linux‑firmware libertas `gspi8686_v9.bin`, 126 652 B) |
| wpa_supplicant | 0.5.7‑MSI‑1 → **0.5.11‑MSI‑1‑krack‑r2** — a "lean2" build (Marvell driver, no 802.1X/EAPOL supplicant) carrying the KRACK and EAPOL‑Key (CVE‑2018‑14526) fixes |
| conwy.app.elf | **byte‑identical to stock** — the radio app is untouched; OTA offering lives in the server, not the image |
| Changed region | **only the SQFS slot** (`.005`, `0x273000`); loader, kernel, NVS, partition table and the FREE tail stay byte‑identical |
| Delivery | USB‑DFU, **or** over‑the‑air from the Lounge server (`--advertise-upgrade`) |

**Why "lean2":** the `.005` SQFS slot (`0x273000`) has no room for both the larger
new WLAN firmware and a full `wpa_supplicant`, so wpa is trimmed to the
Marvell/PSK essentials to fit. WPA2‑PSK needs no 802.1X, so the security fixes are
unaffected. A `.008`‑table rebuild would reclaim the headroom — see *Flash layout*
below.

## The minimal v7 image

| | |
|---|---|
| File | `telnetd_image_v7.bin` (3 906 144 bytes, the full flash image) |
| SHA‑256 | `8c887cd016b288c72fe07abeed0423a9f2126d8532d0ec0b62a3c9a029c31d0c` |
| Base | official **v5.1a** (`conwy` string `2.53.1.65.005 v5.1a`) |
| Added | `(/bin/sleep 60; /usr/sbin/telnetd) &` appended to `/etc/init.d/S90conwy.sh`; a boot‑log capture at the top of `/etc/init.d/rcS` (writes `/tmp/bootlog_once.txt` + `/tmp/bootlog.txt`) |

The 60 s delay is a safety window: if `telnetd` ever misbehaves you still have a
minute to reach the firmware‑upgrade menu. `telnetd` starts **after** `conwy`
(the radio app), which is backgrounded with `&`, so nothing blocks the UI.

### Removing the root shell again (back to stock)

Re-flash your own pristine dump (your pre-flashing backup, e.g.
`siesta_v51_backup.bin` — stock build 001, no `telnetd`) with the same
`dnload.py` command as below. DFU never touches NVS, so Wi-Fi, the portal
record and alarms survive; the radio then runs stock firmware with no network
shell. (001 and 005 are functionally identical — see
[`../FIRMWARE-RE-NOTES.md`](../FIRMWARE-RE-NOTES.md) — so the older backup is
a perfectly good long-term image.)

### How it was built (to make your own)
The firmware is **unsigned** (CRC32 only; every partition‑table entry's 4th word
is `0x00000000`), so modified images are accepted.

The script [`build_telnet_image.sh`](build_telnet_image.sh) (with its helper
[`assemble.py`](assemble.py)) does all of the steps below. Run it under
`fakeroot` (so the device nodes survive) with your own dump:

```bash
fakeroot bash build_telnet_image.sh siesta_flow_dump.bin   # needs mksquashfs 3.0 (step 3)
```

The steps it performs:

1. Dump your own firmware first (DFU upload — keep it as your recovery image).
2. Extract the squashfs (`unsquashfs`), edit `/etc/init.d/S90conwy.sh`.
3. **Repack with `mksquashfs` 3.0** — this is the one real trap. The device
   kernel driver is `squashfs 3.1 (2006/08/19)`, which reads native 3.0/3.1
   but **cannot** read the on‑disk encoding that `mksquashfs` 3.4 writes (even
   stamped as 3:0) → the splash hangs. `squashfs-tools` **4.x can't write v3**
   at all. So build `squashfs-tools` **3.0** from source
   (`-std=gnu89 -fcommon -include sys/sysmacros.h` for modern gcc). It reports
   `mksquashfs version 3.0 (2006/03/15)`.
4. Splice the new squashfs into just the **SQFS slot** — raw flash `0x18A740`,
   i.e. offset `0x1241A0` in the DFU dump (the constant `0x665A0` lower), len
   `0x273000`; leave loader/kernel/NVS/FREE byte‑identical. (`assemble.py` does
   exactly this.)

## Flashing (USB‑DFU)

### Recovery — you basically can't brick it
The radio normally enters DFU from its own firmware‑upgrade menu, **but it also
falls back to DFU on its own after a failed boot**, so a bad image is *not* a
brick:

- If a flash boots into a hang — e.g. it stays on the **"Siesta Flow" splash
  screen** — **just wait; do _not_ power‑cycle.** Leave it on the splash for
  roughly **5 minutes** (give it that long; it is not instant) and the radio
  gives up on its own and **re‑enumerates as USB DFU `149a:0158`, the `.005` build's PID** ("Waiting for
  upgrade"), ready for another flash. No menu needed.
- Then re‑flash your backup (or a fixed image). Writing the original dump back is
  byte‑for‑byte identical, so even a *partial* write can't corrupt it.
- DFU only reaches loader + kernel + rootfs; **NVS (your Wi‑Fi and settings) is
  outside that window**, so your configuration survives every flash.

**Always keep a backup of your own unmodified dump before flashing.**

It is plain **DFU 1.01** (not ST DfuSe), block‑sequential, transfer size 528.

**Use the included pyusb scripts, not `dfu-util`** — `dfu-util` often aborts at the
initial status check on this device (a failed attempt writes nothing). The
reliable writer is [`dnload.py`](dnload.py). USB access needs permission: either
run with `sudo`, or install the udev rule once and work unprivileged:

```bash
sudo cp 99-siesta-dfu.rules /etc/udev/rules.d/
sudo udevadm control --reload-rules      # then replug the radio
```

```bash
python3 -m venv venv && venv/bin/pip install pyusb
venv/bin/python -I dnload.py telnetd_image_v7.bin --pid 0x0141   # ~445 s, ~9 KiB/s
```

Pass `--pid` to match the ID `dfu-util`/`lsusb` reports for your unit (the notes
above use `0x0158` (a `.005` radio); the field radio on `0x0141` was running `.001`
(see the build→PID table below). `--vid` defaults to
`0x149a` and `--block` to 528.

It first cleans DFU status to idle (ABORT + a read‑only block‑0 UPLOAD + ABORT
until `bStatus=0,bState=2`), then writes block‑sequentially with a GETSTATUS
poll per block. After a flash the radio sits on "press any key to exit" — press
a key to boot normally.

### Reading the flash back (taking the backup)
The same status‑clean dance is needed to *upload*, so `dfu-util -U` fails the
same way `dfu-util -D` does. Use the included [`upl.py`](upl.py):

```bash
python3 -m venv venv && venv/bin/pip install pyusb
venv/bin/python -I upl.py siesta_v51.bin          # full DFU window, ~445 s
venv/bin/python -I upl.py probe.bin --size 0x10000  # quick 64 KiB probe first
```

It reads the DFU window (`0x665A0 .. 0x420000`: loader + kernel + SQFS + FREE),
which is everything a flash can touch; NVS is below it and is not read.

**The DFU product ID is set by the installed firmware build** (VID is always
`149a`). Pure's update ships three images, each with its own USB product ID in
the DFU suffix, and a radio in DFU mode enumerates with the PID of the build it
is running:

| Firmware build | Version string | Region | DFU product ID | `dnload.py --pid` |
|---|---|---|---|---|
| `…65.0.0.001` | `v5.1` | — | `149a:0141` | `0x0141` |
| `…65.0.0.005` | `v5.1a` | EU | `149a:0158` | `0x0158` (default) |
| `…65.0.0.008` | `v5.1_US` | US | `149a:0160` | `0x0160` |

Check with `lsusb` / `dfu-util` and pass `--pid` to match. The telnet and
WLAN/OTA **v10** images are built from the **`.005` (EU, v5.1a)** base, so they
carry `0158`; on a `.001` or **`.008` (US, v5.1_US)** radio pass that unit's PID
(`0141` / `0160`) — the PID is read from **below** the DFU window (`LDRS`/`NVS`),
which a window‑only flash never writes, so a radio keeps its original PID
whichever build you flash. Only the `SQFS` rootfs differs between `.001` and
`.005` (otherwise the same program — see `re/FIRMWARE-RE-NOTES.md`), so the
`.005`‑based v10 flashes cleanly onto a `.001`, which then reports that rootfs's
`conwy` version (`v5.1a`) while still DFU‑enumerating as `0141`. The `.008` US
build enlarged the SQFS partition slot by
**94,208 B** (`0x273000` → `0x28A000`), so for a `.008` radio rebuild the image
from a `.008` dump rather than flashing the `.005`-based one. (The disassembly
target `re/conwy.app.elf` is the `.008` US build; see `re/FIRMWARE-RE-NOTES.md`.)

## Flash / partition layout

SPI DataFlash **AT45DB321x**. Kernel command line:
```
mtdparts=spi0.0-AT45DB321x:0x420000@0(raw),0x40F80@0x1080(nvs),0x273000@0x18A740(sqfs)
noinitrd root=/dev/mtdblock2 ro
```
Root FS is a **read‑only SquashFS** on flash (`/dev/mtdblock2`), **no initramfs**.

| /proc/mtd | name | size | contents |
|-----------|------|------|----------|
| mtd0 | raw | `0x420000` | the whole flash |
| mtd1 | nvs | `0x40F80` | settings incl. **Wi‑Fi** (ConfigData blob) |
| mtd2 | sqfs | `0x273000` | the root SquashFS |

**The DFU window does not cover NVS.** DFU exposes only raw `[0x665A0 .. 0x420000)`
(loader + kernel + SQFS + FREE); NVS and the LDRS loader sit *below* `0x665A0`.
Consequences: a DFU flash can never wipe your Wi‑Fi/user settings, and this
image contains none of them. The radio stores the **precomputed 256‑bit WPA
PSK (64 hex)**, not the plaintext passphrase.

### SQFS slot size varies by build (and the FREE space after it)

The SQFS partition size is not fixed — it is set by the installed firmware build,
the same way the DFU product ID is. The loader builds the `mtdparts` command line
above from a small partition table in the flashed image (SQFS size at image offset
`0x58`, FREE start at `0x64`, FREE size at `0x68`; no checksum, the 4th field is
`0`). SQFS always starts at `0x18A740`; what changes is how the space up to the end
of the flash (`0x420000`) is split between SQFS and the empty FREE region after it:

| Build | SQFS slot | SQFS end (= FREE start) | FREE … `0x420000` |
|---|---|---|---|
| `.005` (EU, v5.1a) | `0x273000` (2,568,192 B) | `0x3FD740` | `0x228C0` = 141,504 B (~138 KiB) |
| `.008` (US, v5.1_US) | `0x28A000` (2,662,400 B) | `0x414740` | `0xB8C0` = 47,296 B (~46 KiB) |

So `.008` moved **94,208 B (`0x17000`, 92 KiB)** of the EU build's FREE tail into
the SQFS slot. The chip tops out at `0x420000` (4,325,376 B; AT45DB321x, 528-byte
DataFlash pages), so the absolute maximum SQFS (FREE = 0) is `0x2958C0`. The telnet
and v10 images use the `.005` slot (`0x273000`), which is why the WLAN build shrinks
`wpa_supplicant` ("lean2") to fit; rebuilding with the `.008` table would reclaim
the 92 KiB. Per the firmware RE notes the `.005` and `.008` loader + kernel are
byte-identical (only the partition table differs), so the `.005` loader should
honour the bigger slot — untested on a `.005` unit, so validate by flashing.

## Hardware map

- **CPU:** Imagination **META** 1.2 @ 133.9 MHz, Linux 2.4.34.5, busybox 1.2.1,
  uClibc 0.9.28, GStreamer 0.10. (`re/conwy.app.elf` is a META binary with a stale
  `e_machine=0x5f`; patch it to `0xae` and `metag-linux-gnu-objdump` decodes it
  — see `../FIRMWARE-RE-NOTES.md`.)
- **Display:** `/dev/alpha_lcd` (char 249) + `/dev/fb0..3` (char 29), driven by
  the SoC's byte LCD controller (`metag-linux-c2-lcd.o`).
- **Buttons:** the mechanical keys are read by `conwy` directly over the GPIO
  driver **`/dev/c2_gpio4..8`** (char 252), the touch and soft keys over I²C
  (see [GPIO map](#gpio-map)) — **not** via the Linux input subsystem
  (`/dev/input/event*` are present but unbound/ENODEV; the keys never reach
  them). `conwy` also holds `/dev/ctreg`, `/dev/flash0`, `/dev/i2c-1`,
  `/dev/alpha_lcd` open.
- **USB host port** (separate from the micro‑USB DFU port): EHCI, one downstream
  port. **No `usb-storage`/`vfat` modules**, so a stick enumerates but can't be
  mounted with stock firmware.
- **Serial:** two **16550A UARTs** exist in‑kernel — `ttyS00 @0x02020000`
  (irq 76) and `ttyS01 @0x02021000` (irq 77). No pin header is populated, but if
  you find the pads, `ttyS0` is a live console (handy for deeper debugging).

## GPIO map

Ports D to H are `/dev/c2_gpio4` to `/dev/c2_gpio8` (`conwy`'s banks 3 to 7).
The map comes from the pin tables in the `.005` build of `conwy` and from
`wifi_setup.sh`. The touch interrupt on H8 was confirmed on a radio. The key
matrix was read from `conwy`'s tables and not confirmed by measurement.

**Key matrix.** `conwy` pulls one drive line low at a time and reads the sense
lines; a pressed key reads low. Each line is low for only about 1 ms while
`conwy` busy-waits, so a program that only reads the pins practically never sees
a key press.

| Drive \ Sense | G9 | G6 | H11 | H5 |
|---|---|---|---|---|
| **G14** | Alarm 3 | Alarm 1 | Alarm 2 | Standby |
| **G13** | Alarm 4 | – | – | Snooze |
| **G11** | Volume Up | Source | Sleep | Volume Down |

**Everything else**

| Function | Connection |
|---|---|
| Up, Down, Select, Back, soft keys 1–3 | QT2160 touch controller, I²C `0x6b`, interrupt on H8 (active low) |
| Backlight | G10 (line A), H1 (line B), see [Display brightness](#display-brightness) |
| Ambient light sensor | no software-readable value found, see [Display brightness](#display-brightness) |
| Display data | byte LCD controller, `/dev/alpha_lcd` |
| WLAN (gSPI) | F9 interrupt, F13 reset, F8 power-down |
| Audio chip | AK4370 (DAC and amplifier), I²C `0x11`, power-down pin H14 |
| Aux in | analog, line input 1 (LIN1) of the AK4370 |
| DAB / FM | not on GPIO, see below |
| Speaker/headphone select | H12 (input, low = speaker), apparently unused on this model, see below |
| Amplifier enable/mute (inferred) | F12: high when awake, low in standby, see below |
| Unknown outputs | D11, F10 (set high at start) |

**Audio.** DAB, FM and internet radio reach the AK4370 as digital audio from the
Chorus 2; for aux, `conwy` switches the chip to LIN1 over I²C. This comes from
`conwy`'s tables and was not measured. `conwy` also reads H12 to choose between
speaker and headphone output, but the Siesta Flow has no headphone jack, and
plugging a cable into the aux jack did not change H12 (tested on a radio).
F12 went low for about 2 s twice while the source was being changed to aux in the
menu, so it probably mutes or enables the amplifier (inferred from the timing).

**DAB / FM.** The baseband runs as separate firmware on the Chorus 2, next to
Linux. It is stored compressed in the loader area (`LDLZ`) and has not been
unpacked. The tuner chip and how it is controlled are unknown.

**Reading the pins:** `ioctl(fd, 0x80044711, &val)` returns the state of one
port. This works while `conwy` is running and does not disturb it. Do not write
to pins you have not identified.

## The hidden "Eng mode" menu

The radio app (`conwy`) has a built-in engineering menu. It needs no patch, no
telnet and no flash, only a key sequence:

1. Press **Source**. The top-level menu opens; do not select anything in it.
2. On the three soft keys **under the display**, tap **right, middle, left,
   right**.

Use short taps (a held key breaks the sequence) and press nothing in between.
A failed attempt does not block the next one. Confirmed on a real radio.

The menu only lists entries that fit the **active source**:

| Shown | Entries |
|---|---|
| always | Audio Mute/Unmute, Backlight test, Clock accelerator, Clock auto-update, Keyboard test, NVS usage stats, Pool usage, Processor status, Screen test, System watchdog test |
| only on DAB | DAB Freq Test, DAB Manual Tune |
| only on FM | FM Freq Test, FM gain threshold Test, FM seek threshold |
| only on The Lounge | Display portal url, Monitor RSSI and SNR, Unregister radio |

So to reach the DAB or FM entries, first press **Source** and select DAB or FM,
then press **Source** again and enter the key sequence. Confirmed on a real radio
for DAB and FM.

"Unregister radio" only shows "Not available" and, as far as the code shows,
sends nothing. The menu opens a state (`0x10012b60`) that draws this fixed text,
although `conwy` also contains a page (`0x10089a40`) that would send
`X_UnregisterDevice` to the portal. "System watchdog test" reboots the radio.

**Factory reset** is not part of the Eng mode menu. While The Lounge is playing,
hold the right soft key under the display (*Options*) for more than 3 seconds; a
Yes / No prompt appears. According to the
[owner's manual](https://manualslib.com/manual/600079/Pure-Siesta-Flow.html?page=41),
it clears the DAB and FM presets, the DAB station list and all Wi-Fi settings and
resets all options, but keeps the internet favourites.

What the entries do. "Code" means read from the disassembly, "radio" means tried
on a real radio; anything else is marked as inferred.

| Entry | What it does | Basis |
|---|---|---|
| Audio Mute/Unmute | mutes / unmutes the audio and shows the state | code, radio |
| Backlight test | *Toggle* cycles Auto / On / Off; leaving the page (it closes by itself after about 7 s) sets *Auto* again | code, radio |
| Clock accelerator | makes the radio's **clock** run 1, 10, 20, 30 or 60 times as fast (not the CPU), see below | code; page opened on the radio |
| Clock auto-update | *Off* makes the clock ignore received time (sources inferred: DAB, FM/RDS, portal); leave it *On* | code |
| DAB Freq Test | fixed DAB test frequencies (inferred from the name) | page opens on the radio |
| DAB Manual Tune | choose a DAB channel by hand (inferred from the name) | page opens on the radio |
| Display portal url | portal server address (inferred from the name); the screen stayed black here | radio |
| FM Freq Test | three keys that tune to 88, 98 and 106.9 MHz | code; page opens on the radio |
| FM gain threshold Test | changes a gain threshold of the FM receiver; exact effect unknown | code; page opens on the radio |
| FM seek threshold | changes the threshold for station seek (probably the minimum signal) | code; page opens on the radio |
| Keyboard test | shows the pressed key and the kind of press (down, long, repeat) | code, radio |
| Monitor RSSI and SNR | signal strength and signal-to-noise ratio, probably of the WLAN; values are only drawn once a reply arrives, and the screen stayed black here | code, radio |
| NVS usage stats | read and write counts per area of the settings storage | code, radio |
| Pool usage | item size, item count, current and maximum use of the internal memory pools | code, radio |
| Processor status | CPU load and data cache figures, for threads 0-3 and in total | code, radio |
| Screen test | fills the screen; the up / down keys switch between all white and all black | code, radio |
| System watchdog test | *Reset* crashes `conwy` on purpose (a write to address 0); after a while the radio reboots | code, radio |
| Unregister radio | only shows "Not available" | code, radio |

**Clock accelerator:** the factor is the number of seconds the clock advances per
real second, so at 60x a minute takes one second. It stays active when you leave
the page; opening the page again or a reboot sets it back to 1x. The clock is
wrong afterwards until it receives the time again, and alarms may go off at the
wrong moment.

**Reading "Processor status":** each value is a pair such as `24% / 44%`: the
1-second average, then probably the peak since *Reset* (inferred). *Proc. use* is
the load, *DCache stalls* the time spent waiting for memory, *DCache misses* the
accesses that missed the data cache. The highest totals seen here were 44% load,
18% stalls and 1% misses. Threads 0-3 are probably the META hardware threads.

How it works (addresses are for the `.005` build's `conwy`): the menu state at
`0x1002b738` compares every key event with a four-entry table at `0x101ca630`,
`{8,up} {7,up} {6,up} {8,up}`, where key ids 6/7/8 are Soft Key 1/2/3 = left /
middle / right. A full match posts UI event `0x26`, which opens the "Eng mode"
menu (text id `0x104a`). The same table is present in the `.008` binary in this
repo.

The entries are 16-byte records at `0x101eac08`; the third word is the source an
entry belongs to: `0x48` always, `0xd` DAB, `0xe` FM, `0x10` The Lounge. The list
code at `0x1011236c` skips records that match neither `0x48` nor the active
source. The clock accelerator page (`0x10089670`) sends message `0x1b` with a
factor from the table at `0x10204dc0`; the clock module stores it at `0x1010aa50`
and adds it to the seconds on every 1-second tick (`0x10105d78`).

## Display brightness

`conwy` switches the display with two GPIO lines, written with ioctl
`0x40044711`: line A is G10 (`/dev/c2_gpio7`, `conwy`'s bank 6, bit 10), line B
is H1 (`/dev/c2_gpio8`, bank 7, bit 1). See the [GPIO map](#gpio-map).

| State | Line A | Line B | `.005` function |
|---|---|---|---|
| full brightness (briefly, on key use) | high | high | `0x100de5c8` |
| normal operation ("Auto") | high | low | `0x100de570` |
| display off | low | low | `0x100de59c` |

`conwy` never reads a brightness value: in "Auto" it only sets these two lines, so
the dimming is probably done by an analog circuit around the ambient light sensor
(inferred, not measured).

One of our radios, a `.001` unit, went very dark as soon as `conwy` started,
while a second radio is well readable in the same "Auto" state. Setting
*Backlight test* to *On* in the [Eng mode menu](#the-hidden-eng-mode-menu) made
the dark one bright, so its display was fine. The cause was mechanical: inside the
radio, the ambient light sensor was turned inwards instead of sitting in the
sleeve that leads to the front, so it got no light. With the sensor back in place
and the plain v10 image, the automatic brightness works again. Check this before
you flash anything.

If you do not want to open the radio, or the sensor really is broken,
[`build_backlight_image.sh`](build_backlight_image.sh) works around it. From an
unmodified dump of your radio it builds the complete image in one go: everything
in the v10 image (telnet, `wpa_supplicant` 0.5.11 with the KRACK/EAPOL fixes, WLAN
firmware 9.70.10, `/bin/pull`) **plus** four patched instructions in
`conwy.app.elf` that keep both lines high.

```bash
MKSQUASHFS=/path/to/mksquashfs30 DFU_PID=0x0141 \
    fakeroot bash build_backlight_image.sh your_dump.bin backlight_image.bin
```

Set `DFU_PID` to the product ID your radio shows in DFU mode, then flash the
result as described under *Flashing*. `mksquashfs` 3.0 is described under *How it
was built*. Components that do not exist yet are downloaded or built; building
needs the metag toolchain and the same local build helpers as `build_dfu.sh`
(they are not in this repo, see the script header). Things to know:

- The automatic brightness no longer works: the display is always at 100 %, **also
  in standby**, and the firmware can no longer dim it or turn it off. `KEEP_STANDBY=1` leaves the "display off" state
  as it was.
- Flashing any other image, including over the air, removes the patch.
- Built from a `.005` dump, the root filesystem has the same contents as the one
  tested and working on the affected `.001` radio. Images from a `.001` dump and the
  `KEEP_STANDBY` variant have been built and checked, but not flashed. For
  `.008` only the patch locations have been checked, in the binary in this repo.

## The boot log, and how it was captured
Full early boot log: [`bootlog_v7.txt`](bootlog_v7.txt).

`dmesg` after boot is too late: the moment userspace starts, a recurring
`*Write fault to cached page …` line — a **benign** META MMU cache‑write‑fault
retry, not an error — floods and overwrites the small ring buffer within
milliseconds. So the v7 image captures the log from inside the boot: at the
**top of `/etc/init.d/rcS`** (before `conwy`) it does `dmesg >
/tmp/bootlog_once.txt`, then drains `dmesg -c >> /tmp/bootlog.txt` in a short
loop — writing the real kernel messages out before the spam overwrites them.
Read them after boot with `cat /tmp/bootlog_once.txt`. (A populated `ttyS0`
console — see *Serial* — is the other way.)

Key facts it revealed: 28 MB RAM; flash is an **AT45DB321x** SPI DataFlash; the
kernel's own `squashfs: version 3.1 (2006/08/19)` driver (why a repack needs
mksquashfs 3.0); and the two 16550A UARTs.

## WLAN power-save — leave it off

The Marvell Libertas 8686 driver supports WLAN power-save (`iwconfig eth0 power
on`), tempting as a power saver — but **leave it off** (the stock boot default).
Nothing in stock userspace touches it (`/bin/wifi_setup.sh` only does `insmod` +
`iwpriv setregioncode` + `wpa_supplicant`; conwy has no `SIOCSIWPOWER` code), so
an explicit `iwconfig … power on` line would stick — but you don't want it to:
with power-save on, an otherwise-idle radio repeatedly **disassociated and
reassociated** (~5 s gaps, high `Tx excessive retries`) despite a strong signal
(~−59 dBm). `iwconfig eth0 power off` stops it.

So the v10 image deliberately leaves power-save off. To enable it anyway you would
append the `iwconfig` line to `/bin/wifi_setup.sh` in the build — not recommended.

## Tooling notes
The on‑device busybox is minimal: it has `cat`, `ls`, `cp`, `mount`, `ping`,
`nslookup`, `udhcpc`, but **no** `dd`/`nc`/`wget`/`tftp`/`od`/`grep`/`sed`/
`strings`/`i2c-tools`/compiler. Byte‑exact binary transfer over the telnet pty
is impossible (cooked‑mode OPOST expands TABs lossily); text streams fine. DFU is one clean binary channel —
[`meta-toolchain/README.md`](meta-toolchain/README.md) shows another (echo-octal
in, a small dump binary streaming out over TCP) that bypasses the pty entirely.
