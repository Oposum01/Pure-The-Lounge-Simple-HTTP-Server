# AGENTS.md

Guidance for AI coding agents (and humans) working in this repository.

## What this project is

A **local replacement for Pure's retired "The Lounge" portal**. A Pure Siesta
Flow (and similar) Wi-Fi radio still calls `radio.thelounge.com`,
`p.flowlive.com`, etc.; this repo's server answers those HTTP requests locally so
internet radio and the alarm "Lounge" source keep working, without the radio
touching Pure or any third party.

The repo also contains reverse-engineering material for the radio's firmware
application (`re/conwy.app.elf`) and a loosely-related META emulation harness.

### Hard constraints (do not violate)

- **The server must never push firmware to the radio.** The portal server's job
  is to answer requests, never to replace the device's code — never emit a
  `<SoftwareUpgrade>`/`Url` (see below). The firmware itself is **not signed**
  (CRC32 only) and modified images flashed over USB-DFU do boot — that separate,
  deliberate, user-driven route (a telnet root shell, the flash layout) is
  documented in [`re/hardware/HARDWARE-ROOT-NOTES.md`](re/hardware/HARDWARE-ROOT-NOTES.md)
  and is out of scope for this server. (The original author's "can't disassemble
  it" was a mistaken CPU assumption — it is Imagination META, now disassembled.)
- **Answer only the radio's own endpoints.** Never fetch anything from Pure (or
  anywhere) on the radio's behalf. No outbound network calls from the server.
- **Advertise nothing dangerous.** In particular, never emit a
  `<SoftwareUpgrade>` entry / `Url` in `X_GetSoftwareUpgradeList` or
  `X_GetInfo` (it would make the radio try to download firmware). The update
  check must stay "none available".
- **Don't fabricate protocol details.** The captured portal exchange in
  `re/Siesta-Flow-after-coldboot-play-lounge.pcap` and the firmware disassembly are
  the source of truth. Match response *element names* exactly — e.g.
  `GetSystemUpdateID`/`Browse`/`Search` responses have **no** `X_` prefix, while
  most others do (`X_GetInfoResponse`, …). Getting this wrong makes the radio
  retry forever.

## Layout

| Path | What it is |
|------|-----------|
| `pure_lounge_server.py` | **The deliverable**: the local portal server. |
| `tests/test_pure_lounge_server.py` | Tests for the server (replay the pcap request shapes). |
| `lounge_crypto.py` | Verified Blowfish + XTEA primitives (tables read from the ELF). `--selftest`. |
| `tests/test_lounge_crypto.py` | Tests for the crypto primitives (incl. a firmware-derived CBC vector). |
| `re/conwy_scan.py`, `re/lounge_re_funcs.py` | Helpers to analyse `re/conwy.dis`. |
| `tests/test_conwy_scan.py` | Tests for the ELF/META facts. |
| `re/disas-conwy.sh` | Reproduces a correct META disassembly (`re/conwy.dis`). |
| `re/emu-harness/` | META user-mode emulator harness that ran the firmware's key routine. |
| `re/derive_portal_key.py`, `re/try_key_derivation.py` | Exploratory key-derivation scripts (kept for the record). |
| `README.md` | User-facing docs: setup, DNS/firewall, protocol, limits. |
| `re/FIRMWARE-RE-NOTES.md` | Firmware identity, tooling, located routines, findings. |
| `re/conwy.app.elf` | The radio's Lounge application binary (input to the RE tools). |
| `re/Siesta-Flow-after-coldboot-play-lounge.pcap` | Ground-truth capture of the portal. |

Generated artifacts (git-ignored): `re/conwy.dis`, `re/.conwy_metag.elf`,
`re/emu-harness/harness`, `re/emu-harness/enc2`, `re/emu-harness/seg*.bin`, caches.

## Environment & tooling

- **Runtime: Python 3.9+** (standard library only; the Raspberry Pi ships 3.9).
  The lint/format/type-check tooling below targets 3.14.
- Lint/format/type-check: **ruff**, **black**, **mypy**, configured in
  `pyproject.toml` (`target-version = py314`, line length 88).
- Containers: **podman** is used for tools not on the host (Fedora image for
  `binutils-metag-linux-gnu`; `python:3.14-slim` for black/ruff/mypy). If a tool
  is missing, prefer a podman container over installing on the host.
- **Run black under Python 3.14** — its AST-equivalence safety check refuses to
  run on older interpreters when targeting 3.14.

## Commands

```bash
# Tests (all of them; run from the repo root)
python3 -m pytest            # tests/ (conftest.py puts the repo root and re/ on sys.path)

# Crypto self-check (verifies the Blowfish tables/vectors and XTEA round-trip)
python3 lounge_crypto.py --selftest

# Lint / format / types
ruff check .            # or: ruff check *.py re/emu-harness/*.py
black --check .         # run under Python 3.14
mypy *.py

# Try the server locally without root
python3 pure_lounge_server.py --host 127.0.0.1 --port 8080 \
    --radio-url http://radio.example.org:8000/stream.m3u --debug
```

`--radio-url` is optional and may be a direct audio stream **or** a
Shoutcast/Icecast `.m3u`/`.pls` playlist (the radio follows playlists). If it is
unset the server returns an empty playlist (nothing to play) but still answers
every other request.

Firmware RE (optional; needs podman):
```bash
./re/disas-conwy.sh        # writes re/conwy.dis
python3 re/lounge_re_funcs.py
# Decompile conwy to C (builds unlace locally; output is git-ignored, not committed):
./re/decompile-conwy.sh
```

## Conventions

- Public entry points and non-trivial functions get docstrings; explain *why*
  when the behaviour encodes a protocol quirk (e.g. why phase-2 login must carry
  `Set-Cookie`, why `GetTime` is plain text not XML). Keep over-explaining and
  security-theatre comments out of the code — put rationale in `README.md`.
- Keep the server dependency-free (stdlib + `lounge_crypto`). Bind to `0.0.0.0`
  by default (the radio is another device); `--host` pins an interface.
- Logging: one human-readable INFO line per request; detailed request/response
  and decrypted-credential output only under `--debug`.
- The login is identified by credential length only; the MAC/PV fields are
  ignored and not logged.

## Change checklist

1. Run the tests, `ruff check`, `black --check`, `mypy`.
2. If you touch an endpoint's response, cross-check the element name against
   the pcap (and `re/lounge_re_funcs.py`/`re/conwy.dis` when needed).
3. Update `README.md` (user-facing) and/or `re/FIRMWARE-RE-NOTES.md` (RE) rather
   than leaving knowledge only in code comments.
