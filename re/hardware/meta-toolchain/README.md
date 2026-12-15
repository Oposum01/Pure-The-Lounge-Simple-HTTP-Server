# Meta toolchain — build & run your own binaries on the Siesta Flow

Everything needed to **cross-build small Meta binaries, run them on the radio
without touching flash, and dump any flash partition byte-exact** over the
network. This is the tooling that produced the `flash-dump/` images; it
complements [`../HARDWARE-ROOT-NOTES.md`](../HARDWARE-ROOT-NOTES.md) (root shell,
flashing, flash layout).

> For **your own radio**. Needs the telnet image flashed and a root shell
> (see HARDWARE-ROOT-NOTES.md). Nothing here writes flash — binaries run from
> `/tmp` (tmpfs) — so it can't brick anything.

The target: Imagination **Meta 1.2** (ATP) @ 133.9 MHz, vendor **Linux 2.4.34.5**,
busybox 1.2.1, uClibc 0.9.28. That busybox has **no `dd`/`nc`/`wget`/`chmod`/
compiler**, and the kernel is a non-mainline Meta port — which is why each step
below needs a small trick.

## Files

| | |
|---|---|
| `build-toolchain.sh` | build metag gas+ld from GNU binutils 2.30 (asm-only; C needs GCC 4.2.4, and code linked against the radio's libs needs `binutils-2.30-siesta-plt.patch` — see the script header) |
| `link.ld` | linker script (code at `0x10000054`, `_buf` scratch symbol) |
| `wrap_elf.py` | turn `objcopy -O binary` output into a kernel-loadable ELF |
| `build_meta.sh` | `.s` → runnable `.tiny` (assemble, link, objcopy, wrap) |
| `examples/exit42.s` | smallest example: `exit(42)` → `RC=42` |
| `dump_partition.s` | socket→connect→read(dev)→stream-to-host dump binary |
| `build_dumper.py` | bake a dumper for a given device + listener IP:port |
| `host/radio.py` | root-telnet shell helper (IAC, login, upload, run) |
| `host/telnet_shell.py` | run a shell-command batch on the radio |
| `host/push_run.py` | upload a `.tiny` to `/tmp/t` and run it |
| `host/recv_dump.py` | TCP listener that saves the streamed bytes to a file |

## 0. Build the toolchain (once)

```bash
./build-toolchain.sh ~/metag-tc
export PATH="$HOME/metag-tc/bin:$PATH"     # gives metag-unknown-linux-uclibc-*
```

`build_meta.sh`/`build_dumper.py` find the tools via `$TCPREFIX`
(default `metag-unknown-linux-uclibc`) on `PATH`.

## 1. Hello world: `exit(42)`

```bash
./build_meta.sh examples/exit42.s exit42.tiny 0 5    # bss=0, flags=5 (R+X)
./host/push_run.py 192.168.0.140 exit42.tiny         # -> ... RC=42
```

A clean `RC=42` proves the whole chain (toolchain → ELF wrapper → upload → exec)
before you trust anything bigger.

## 2. Dump a partition byte-exact

```bash
# listener on THIS host (pick your host's LAN IP; the radio connects back to it)
./host/recv_dump.py 9000 nvs.bin 150 &

# build a dumper that reads /dev/mtd1 and streams to <this-host>:9000, run it
./build_dumper.py --host 192.168.0.42 --port 9000 --dev /dev/mtd1 --out dump_mtd1.tiny
./host/push_run.py 192.168.0.140 dump_mtd1.tiny      # radio connects back, streams
sha256sum nvs.bin
```

Partitions (from `/proc/mtd`): `mtd0` raw (whole flash, 0x420000), `mtd1` nvs
(0x40f80), `mtd2` sqfs (0x273000). Dump each by changing `--dev` and the output
file. **Read the CHAR device `/dev/mtdN`, never `/dev/mtdblockN`:** the block
device rounds down to whole 512-byte sectors and silently drops the tail of any
partition whose size isn't a 512-multiple (nvs loses its last 896 bytes). The
char device gives the exact size.

Consistency check that the dumps are faithful: the sqfs partition equals the
sqfs slot inside the whole-flash dump —
`cmp <(dd if=mtd0.bin bs=1 skip=$((0x18a740)) count=$((0x273000))) mtd2.bin`.

---

## How it works — the tricks that make each step possible

### The syscall ABI (vendor Meta Linux)

Read out of the device's own `libuClibc` stubs. It uses **traditional** Linux
syscall numbers, not the modern metag/asm-generic ones:

| | |
|---|---|
| syscall number | `MOV D1Re0,#N` |
| trap | `SWITCH #0x440000` (instruction word `af 44 00 00`) |
| return value | `D0Re0` |
| args | `D1Ar1, D0Ar2, D1Ar3, D0Ar4, D1Ar5, D0Ar6` |
| numbers | exit=1, read=3, write=4, open=5, close=6, socketcall=102 |

Across a `SWITCH` the kernel preserves everything except `D0Re0`, so the local
registers `D0.5`/`D1.5`/`D0.6`/`D1.6`/`D0.7` survive as scratch.

**32-bit address load** (ld fills the relocs): `MOVT reg,#HI(sym)` then
`ADD reg,reg,#LO(sym)`.

**socketcall** (i386-style, from the libc stubs): `socketcall(call, args)` =
syscall 102 with the **call number in `D1Ar1`** and a **pointer to a 3-word
args array in `D0Ar2`**. Call numbers: SOCKET=1, CONNECT=3, SEND=9. Build the
args array on the stack: `ADD A0StP,A0StP,#0x40` to reserve, `SETD [A0StP+#-16],reg`
to fill, `SUB D0Ar2,A0StP,#16` for the pointer. (Loads/stores need an
**address** register as base — `A0StP` — not a data register.) `write(4)` works
on the socket fd, so only `socket` and `connect` actually need socketcall.

### The ELF `e_machine` trap (both directions)

Mainline metag binutils emit `e_machine = 174` (EM_METAG). **The vendor 2.4
loader rejects that** — genuine device executables carry a stale
`e_machine = 95` (0x5f, "VideoCore") with `e_flags = 0`. So:

* **To RUN on the radio:** the loader only needs `e_machine = 95`.
  * *Dynamically linked* programs (against the radio's libs): keep `ld`'s own ELF
    and just set `e_machine` to 95 — that is what `link.sh` does.
  * *Standalone / hand-wrapped* code: `objcopy -O binary` the code and bolt on a
    hand-made 84-byte ELF (52-byte header + one `PT_LOAD`) with `e_machine = 95`,
    load vaddr `0x10000000`, entry `0x10000054` — what `wrap_elf.py` does (and why
    `link.ld` links to `0x10000054`).
* **To DISASSEMBLE a device binary:** the opposite patch — copy it and write
  `174` (`0xae 0x00`) at file offset `0x12`, then
  `metag-...-objdump -d` decodes it:
  ```bash
  cp /path/conwy.app.elf conwy_m.elf
  printf '\xae\x00' | dd of=conwy_m.elf bs=1 seek=18 count=2 conv=notrunc
  metag-unknown-linux-uclibc-objdump -d conwy_m.elf
  ```

`wrap_elf.py` sets `p_memsz = p_filesz + bss`, so `link.ld`'s `_buf` symbol
points at a zero-filled, writable scratch region (the dump tool's read buffer)
without storing it in the file. Segment flags default to `7` (RWX) so a
`read()`/`recv()` can write into `_buf`.

### Running without flashing — the exec harness

`push_run.py` (via `host/radio.py`) gets a custom binary onto the radio and runs
it, working around three busybox gaps:

1. **No clean binary channel.** The telnet pty mangles raw binary *out* (cooked
   OPOST), but busybox `echo -ne '\NNN'` writes raw bytes **in** faithfully
   (incl. NUL and 0xFF). So the binary is reconstructed with octal escapes,
   ~32 bytes per line.
2. **No `chmod`.** Copy a 0755 file to inherit its mode
   (`cp -p /bin/busybox /tmp/t`), truncate it with `>` (truncation keeps the
   mode), then append the real bytes with `>>`.
3. **Where to run it.** `/tmp` is tmpfs and exec-capable; nothing touches flash.
   Run `/tmp/t; echo RC=$?`.

This is the clean, non-DFU way to iterate on device code — and it supersedes the
"byte-exact binary transfer is impossible" note in HARDWARE-ROOT-NOTES.md: *in*
is solved by echo-octal, and *out* byte-exact is solved by the dump tool (a Meta
binary that `read()`s the device and streams it over a TCP socket, bypassing the
pty entirely).

### The dump tool, end to end

`dump_partition.s` = `open(dev) → socket → connect(host:port) → loop{ read 4096;
write-all } → close`. Two things that bite:

* **Partial socket writes.** On the slow link `write()` to a TCP socket returns
  fewer bytes than asked once the send buffer fills; the inner `wloop` resends
  the remainder until the whole block is out. (Without it you lose a few hundred
  bytes across a multi-MB dump.)
* **mtdblock truncation** — see §2; always read `/dev/mtdN`.

`build_dumper.py` just rewrites the device path and the `sockaddr_in`
(`AF_INET`, port big-endian, listener IP big-endian) in the `.data` block, then
builds with a 4096-byte bss for the buffer.
