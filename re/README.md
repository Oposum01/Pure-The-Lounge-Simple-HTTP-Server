# Reverse engineering

Everything here is background for the Lounge server in the repo root — how the
radio's protocol and crypto were recovered. A normal user of the server does not
need any of it.

## What's in here

| Path | What |
|---|---|
| [`FIRMWARE-RE-NOTES.md`](FIRMWARE-RE-NOTES.md) | The main notes: firmware identity, located routines, the login/crypto pipeline, the upgrade path. |
| `conwy.app.elf` | The radio's Lounge application (Imagination **META** binary). Input to all the tools here. |
| `Siesta-Flow-after-coldboot-play-lounge.pcap` | Ground-truth capture of the real portal handshake. |
| `disas-conwy.sh` | Reproduce a correct META disassembly (`conwy.dis`) with `metag-linux-gnu-objdump` (needs podman). |
| `decompile-conwy.sh` | Decompile `conwy.app.elf` to readable C (builds `unlace`; **output is not committed**, see below). |
| `conwy_scan.py`, `lounge_re_funcs.py` | Helpers over the disassembly / ELF (string → VA, route finding). |
| `derive_portal_key.py`, `try_key_derivation.py` | Exploratory key-derivation scripts, kept for the record. |
| [`hardware/`](hardware/) | Device-side notes: root shell over USB-DFU, flashing, the gSPI Wi-Fi, the Meta cross-toolchain. |
| `emu-harness/` | META user-mode emulator harness that *ran* the firmware's key routine to recover the Lounge key. |

## Decompiling conwy to C

`conwy.app.elf` can be decompiled to readable C (3435 functions, 0 errors) — as far
as is known, a first for this firmware. The decompiled sources are **not committed**:
they are derived from Pure's proprietary firmware, so `re/decompile-conwy.sh`
produces them locally (git-ignored) instead.

```bash
./re/decompile-conwy.sh                 # build unlace once, decompile the whole binary
./re/decompile-conwy.sh 0x101206b4      # one function (here: Blowfish_Init) to stdout
```

Tool: [unlace](https://github.com/coleleavitt/unlace) with its META SLEIGH module
(`META:LE:32:default`). Ground-truth: Blowfish_Init `0x101206b4` and the device-
independent key derivation `0x100a8f00` decompile exactly to what
`FIRMWARE-RE-NOTES.md` describes.

Note on the ELF: `conwy.app.elf` carries `e_machine = 0x5f` — the stale vendor value,
coincidentally Alphamosaic VideoCore's number (the origin of the old "VideoCore"
misguess). It is META (`EM_METAG = 174/0xAE`); the tools force that.
