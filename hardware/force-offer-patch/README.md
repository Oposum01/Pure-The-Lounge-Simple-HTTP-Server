# Force-offer patch for `conwy.app.elf`

Interim bridge that makes the Pure Siesta Flow **offer a (fake) WLAN firmware
upgrade on-device**, bypassing the broken `SoftwareUpgrades` parse. It proved
the rest of the OTA chain works: *server advertises → forced offer → UI prompt
→ download trigger*. See [`../../FIRMWARE-RE-NOTES.md`](../../FIRMWARE-RE-NOTES.md)
→ "UPDATE (2026-12-14): the radio CAN be made to offer" for the full RE story.

> Goal this serves: enable **WLAN (OTA) updates** so future flashes avoid the
> USB-DFU path, and reverse-engineer `conwy.app.elf` to fix the *actual* parse
> bug so a plain server-driven offer works without any patch. This patch is the
> bridge, not the destination.

## Files

| File | What |
|---|---|
| `force_offer.s` | Meta (META 1.2) assembly: the 132-byte patch body |
| `force_dev.ld` | Linker script: splice vaddr + external call targets (device addresses) |
| `force_dev.bin` | Assembled 132-byte patch (raw `.text`) |
| `conwy.app.elf` | The **device** conwy (2 104 456 B) with the patch spliced in — *local only, git-ignored* |
| `telnetd_image_v9_force.bin` | Ready-to-flash DFU image (patched conwy + telnet@60s) — *local only, git-ignored* |
| `build_v9_force_offer.sh` | Rebuild the DFU image from the patched conwy + device rootfs |

> **Note:** the two firmware blobs above are intentionally kept out of this
> **public** repo (a DFU image is full-flash material; the vendor app binary is
> copyrighted) and are `.gitignore`d. They live locally in this folder and in
> `~/pure-siesta-backup/`. Rebuild them from the sources here + the device dumps.

## How the patch works

The device build of `conwy.app.elf` (2 104 456 B — **not** dj1471's 2 036 832 B
build) has its upgrade handler at vaddr `0x100b70d8`. The patch is spliced over
the handler body at **`0x100b70f8` (fileoff `0xb20f8`)**, right after the
prologue saved `result` (D1.7) and `ctx` (`[A0StP-8]`). It overwrites the
original decode → reparse → field-parse and instead:

1. zero-inits the 480-byte local "advertised upgrade" struct (`CALLR 0x100b841c`),
2. writes the version array `2.53.1.66.0.0.5` + valid flag directly
   (`[+4..+0x1c]` = comp0..comp6, `[+0x20]` = valid),
3. replicates the handler's own decision call
   (`current = *(ctx+0x1d98)`, `&local`, `CALLR 0x100b8834`; on offer `[result+4]++`),
4. branches to the handler epilogue `0x100b7304`.

It uses only same-vaddr device functions + inline immediates + a handler-relative
branch, so it is robust to the layout difference vs other builds. The decision
(`0x100b8834`) offers iff the advertised struct is valid and strictly newer than
the live version (`0x101b0aa0[+0xc]` = `2.53.1.65.0.0.5.1`), which `2.53.1.66`
satisfies; on offer it links a 480-byte node into `0x101b0aa0` and bumps its
count — the runtime oracle we read back by ptrace.

## Reproduce the patch (needs the Meta cross-toolchain + a clean device conwy)

```sh
TC=~/pure-siesta-backup/metag-tc/bin/metag-unknown-linux-uclibc
$TC-as  -o force_offer.o force_offer.s
$TC-ld  -T force_dev.ld -e _start -o force_dev.elf force_offer.o
$TC-objcopy -O binary -j .text force_dev.elf force_dev.bin      # 132 bytes
# splice into a clean DEVICE conwy at fileoff 0xb20f8 (vaddr 0x100b70f8):
python3 -I - <<'PY'
p=open("force_dev.bin","rb").read(); off=0x100b70f8-0x10005000
d=bytearray(open("conwy.orig.elf","rb").read())   # the unpatched 2104456 B device conwy
d[off:off+len(p)]=p
open("conwy.app.elf","wb").write(d)
PY
```

(To disassemble/verify, patch `e_machine` at file offset `0x12` from `0x5f` to
`0xAE` on a scratch copy, then `metag-...-objdump -d`.)

## Build the image & flash

```sh
# image (fakeroot keeps the 201 /dev nodes); needs device SQFS.bin + linear dump
# + mksquashfs30 in $BK (default ~/pure-siesta-backup), see the script header:
fakeroot bash build_v9_force_offer.sh
# flash over USB-DFU (radio in DFU mode), ~445 s:
<pyusb-venv>/bin/python -I ../dnload.py telnetd_image_v9_force.bin
```

`telnetd_image_v9_force.bin` sha256 `655433703acfaf3e6ee0d252e8194b184d9f66374b65f0cadcd179edd8c837a4`.

## On-device result & open item

With the server advertising (`--advertise-upgrade`): the offer fires
(`0x101b0aa0` count=1), conwy stays stable, the display shows
**"WLAN-Upgrade / Neue Version verfügbar"**, and OK starts **"Download …"**.

**Open:** on OK the radio made no request to our server — conwy downloads from
the offer node's own `Url` field (`+0x60`), which this minimal patch leaves
empty (same for `UserVersion` `+0x4d`, hence the blank version line). Next: fill
the node's `Url`/`UserVersion` (+`Level`/`BuildNumber`/`Description`) and serve a
firmware at `/firmware/update.dfu`, then test the radio's WLAN-OTA flasher
(image lands in `/tmpramfs/dfuimage`, CRC-checked, unsigned).

**Recovery:** SQFS-only change → a bad boot returns to DFU; reflash the original
linear dump with `dnload.py` to revert.
