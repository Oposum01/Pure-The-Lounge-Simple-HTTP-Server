# Pure Siesta Flow — root shell, flashing & hardware notes

Notes from getting a **persistent root shell** on a Pure Siesta Flow over the
network, plus the flash layout and hardware map discovered along the way. This
complements [`../FIRMWARE-RE-NOTES.md`](../FIRMWARE-RE-NOTES.md) (the Lounge
protocol / login crypto) with the device side.

> These notes and the image here are for **your own radio**. `telnetd_image_v7.bin`
> is a modified copy of Pure's firmware (Pure shut the service down in 2023). It
> contains **no personal data** — Wi‑Fi credentials live in the NVS partition,
> which is *outside* the region a DFU flash can reach (see below), so they are
> never part of this image and survive every flash.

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

## The image

| | |
|---|---|
| File | `telnetd_image_v7.bin` (3 906 144 bytes, the full flash image) |
| SHA‑256 | `8c887cd016b288c72fe07abeed0423a9f2126d8532d0ec0b62a3c9a029c31d0c` |
| Base | official **v5.1a** (`conwy` string `2.53.1.65.005 v5.1a`) |
| Added | `(/bin/sleep 60; /usr/sbin/telnetd) &` appended to `/etc/init.d/S90conwy.sh`; a boot‑log capture at the top of `/etc/init.d/rcS` (writes `/tmp/bootlog_once.txt` + `/tmp/bootlog.txt`) |

The 60 s delay is a safety window: if `telnetd` ever misbehaves you still have a
minute to reach the firmware‑upgrade menu. `telnetd` starts **after** `conwy`
(the radio app), which is backgrounded with `&`, so nothing blocks the UI.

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
  gives up on its own and **re‑enumerates as USB DFU `149a:0158`** ("Waiting for
  upgrade"), ready for another flash. No menu needed.
- Then re‑flash your backup (or a fixed image). Writing the original dump back is
  byte‑for‑byte identical, so even a *partial* write can't corrupt it.
- DFU only reaches loader + kernel + rootfs; **NVS (your Wi‑Fi and settings) is
  outside that window**, so your configuration survives every flash.

This isn't theory: during development a broken rootfs hung at the splash and the
radio recovered itself this way every single time. **Keep a backup, take your
time, and don't be afraid to experiment.**

**One caveat to the fallback, worth knowing before you modify `conwy` itself.**
The auto‑DFU trigger is the *watchdog firing* (see *Hardware map → Watchdog*), which
needs conwy to stop kicking it. A **clean** failure recovers: conwy crashing, or
never starting (e.g. a broken rootfs, as above), stops the kick → reset → DFU. But a
**soft hang** — conwy's watchdog thread still running while the UI is wedged — would
keep the watchdog fed and **not** fall back to DFU. So when patching conwy, prefer
changes that fail *early and hard* (conwy doesn't start at all) over ones that could
leave it half‑alive. The one strong backstop: the **first‑stage loader `LDRS` sits
*below* `0x665A0`, outside the DFU window** (see *Flash / partition layout*), so no
DFU or OTA write can ever corrupt it — the earliest boot‑vs‑DFU decision is
unflashable. (The main loader `LDLK`/`LDLZ` *is* inside the window; the on‑screen
"Waiting for upgrade" strings live there, in a custom‑compressed multi‑stage image,
not in `conwy`.)

It is plain **DFU 1.01** (not ST DfuSe), block‑sequential, transfer size 528.

**`dfu-util` is unreliable for *writing* here** — it often aborts at the initial
status check (`status(14)`/`status(15)`) *before* writing anything (a failed
attempt writes nothing, so it's safe). The reliable writer is the included
pyusb script [`dnload.py`](dnload.py):

```bash
python3 -m venv venv && venv/bin/pip install pyusb
venv/bin/python -I dnload.py telnetd_image_v7.bin --pid 0x0141   # ~445 s, ~9 KiB/s
```

Pass `--pid` to match the ID `dfu-util`/`lsusb` reports for your unit (the notes
above use `0x0158`; the field radio enumerated as `0x0141`). `--vid` defaults to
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

**Product ID varies by unit/session.** The notes above refer to `149a:0158`, but
a radio seen in the field enumerated as **`149a:0141`**. `dfu-util` prints the
actual ID when it claims the device — pass it to the scripts with
`--pid 0x0141` (or `dnload.py`-style `idProduct`, which you may need to edit).
If `dfu-util` reports `Device ID 149a:0141` followed by
`DFU state(2) = dfuIDLE, status(14) = Something went wrong…`, that is exactly the
case these scripts handle.

> **Always keep a backup** of your own unmodified dump before flashing. Writing
> the original back is self‑identical, so a partial write can't corrupt it.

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

## Hardware map

- **CPU:** Imagination **META** 1.2 @ 133.9 MHz, Linux 2.4.34.5, busybox 1.2.1,
  uClibc 0.9.28, GStreamer 0.10. (`conwy.app.elf` is a META binary with a stale
  `e_machine=0x5f`; patch it to `0xae` and `metag-linux-gnu-objdump` decodes it
  — see `../FIRMWARE-RE-NOTES.md`.)
- **Display:** `/dev/alpha_lcd` (char 249) + `/dev/fb0..3` (char 29), driven
  over SPI.
- **Buttons:** read by `conwy` directly over the GPIO driver
  **`/dev/c2_gpio4..8`** (char 252) — **not** via the Linux input subsystem
  (`/dev/input/event*` are present but unbound/ENODEV; the keys never reach
  them). `conwy` also holds `/dev/ctreg`, `/dev/flash0`, `/dev/i2c-1`,
  `/dev/alpha_lcd` open.
- **USB host port** (separate from the micro‑USB DFU port): EHCI, one downstream
  port. **No `usb-storage`/`vfat` modules**, so a stick enumerates but can't be
  mounted with stock firmware.
- **Serial:** two **16550A UARTs** exist in‑kernel — `ttyS00 @0x02020000`
  (irq 76) and `ttyS01 @0x02021000` (irq 77). No pin header is populated, but if
  you find the pads, `ttyS0` is a live console (handy for deeper debugging).
- **Watchdog:** there is **no `/dev/watchdog` and no watchdog kernel module** —
  conwy runs its own from userspace. A timer thread (`0x1012d86c`) waits on a timed
  semaphore and, on each timeout, fires a callback that kicks the watchdog through
  the SoC **control registers** (`/dev/ctreg`, `ioctl 0x80044300`, MMIO at
  `0x02000004`/`0x02000008`) — an **on‑SoC watchdog**, not a GPIO‑toggled external
  supervisor (the `c2_gpio` lines are general I/O for buttons/LEDs, read/written as
  ASCII). It is hardware‑enforced: ptrace‑attaching to a *single* conwy thread does
  **not** reset the radio, because the other threads keep kicking; stop all kicking
  and it resets. That reset is what leads to DFU recovery after a hung boot.

## The boot log, and how it was captured
Full early boot log: [`bootlog_v7.txt`](bootlog_v7.txt).

Capturing it is not as simple as `dmesg` after boot. The moment userspace
starts, the kernel log fills with a recurring `*Write fault to cached page (addr
0x80ab45c, pc 0x80040a4, …)` line — a **benign** META MMU cache‑write‑fault retry
from the first userspace instruction, not an error — which overwrites the small
ring buffer within milliseconds, so by the time you can `telnet` in the real boot
messages are long gone.

So `telnetd_image_v7.bin` captures the log from inside the boot itself: at the
**very top of `/etc/init.d/rcS`** (before `conwy` starts) it does `dmesg >
/tmp/bootlog_once.txt`, then drains `dmesg -c >> /tmp/bootlog.txt` in a short loop.
That writes the real kernel boot messages to a file *before* the write‑fault spam
can overwrite them; the 60 s telnet delay then no longer matters. After booting,
`cat /tmp/bootlog_once.txt`. (A populated `ttyS0` serial console would be the
other way to get it — see *Serial* above.)

Key facts it revealed: 28 MB RAM; flash is an **AT45DB321x** SPI DataFlash; the
kernel's own `squashfs: version 3.1 (2006/08/19)` driver (the reason a repack
needs mksquashfs 3.0); and the two 16550A UARTs.

## Tooling notes
The on‑device busybox is minimal: it has `cat`, `ls`, `cp`, `mount`, `ping`,
`nslookup`, `udhcpc`, but **no** `dd`/`nc`/`wget`/`tftp`/`od`/`grep`/`sed`/
`strings`/`i2c-tools`/compiler. The *raw* telnet pty mangles bytes (cooked‑mode
OPOST expands TABs lossily), so a naïve binary copy fails; text streams fine. But
binary transfer **does** work with an encoding workaround — `push_run.py` gets code
in and the dump tool gets bytes out (see below) — and DFU is the clean channel.

**Running your own code without flashing** — see
[`meta-toolchain/`](meta-toolchain/) (developer tooling). It cross-builds small
Meta binaries and runs them from `/tmp` (tmpfs) over telnet, which works around
the limits above: bytes go *in* via busybox `echo -ne '\NNN'` (reconstructs raw
bytes exactly), and *out* via a tiny Meta binary that `read()`s a device and
streams it over a TCP socket — bypassing the pty entirely. That is how the
byte-exact flash dumps were made, and how to build custom on-device tools. It
also documents the `e_machine` patch in both directions (`0x5f` to run on the
radio, `0xae` to disassemble a device binary).

**Live memory is read‑only to a debugger on this kernel.** You can *read* another
process's memory (ptrace `ATTACH` + `wait4` reaps the stop, then read `/proc/PID/mem`),
and that is how the offer oracle above was observed. But you **cannot write** it:
ptrace `POKETEXT`/`POKEDATA` return 0 yet change nothing (verified against read‑only
text, fresh bss, and resident RW data, value‑ and pointer‑form), and writing
`/proc/PID/mem` returns `EINVAL` (the 2.4 vendor kernel's `mem` file has no write
method). Note too that the raw ptrace `PEEK` syscall stores the word *through* the
`data` pointer (pass a real buffer, not `0`), unlike the glibc wrapper. The practical
upshot: **live code patching / software breakpoints are not possible** — to change
conwy's behaviour you must patch the on‑flash image and DFU it, not poke the running
process.
