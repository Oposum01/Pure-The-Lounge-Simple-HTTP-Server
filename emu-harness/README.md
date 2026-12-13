# META emulation harness

Runs conwy.app.elf routine `0x100a8f00` (the portal key derivation) directly,
to recover the Lounge credential key. Verified result:
`out_key = "super secret key 54321 pure 2007"`, `out2 = "50501212"`,
**constant for every device**.

## Build qemu-meta (user-mode META emulator)
`./build_qemu_meta.sh` clones qemu-meta-src into this directory, applies the
patches needed for a modern toolchain, builds in an Ubuntu 20.04 container, and
installs the binary as `./qemu-meta`. Both the source and the binary are
git-ignored, so they survive reboots but are not committed.

The script handles the old-glibc issues:
- `user-exec.c`: add `_GNU_SOURCE`; use `ucontext_t` instead of `struct ucontext`
- `linux-user/strace.c`: include `<sys/sysmacros.h>`
- `linux-user/syscall.c`: drop the local `_syscall0(int,gettid)` (glibc has it)
- old qemu configure requires Python 2 (installed in the container)

## Build & run the harness
```
python3 make_harness.py          # extracts seg0/seg1, patches internal malloc, links
./qemu-meta harness                 # prints the derived key
```

The harness links conwy's two PT_LOAD segments at their original VAs, patches
the internal allocator `0x1009191c` and the `memcpy` GOT slot to small local
stubs, sets up a stack, and calls `0x100a8f00` with the serial number.

## Encrypt harness (`encrypt.s` -> `enc2`)
Runs the firmware's Blowfish credential core directly
(`0x1012019c` init, `0x10120294` pad, `0x10120304`/`0x10120970` encrypt) on
`"0123456789abcdef"` with the recovered key, and prints the ciphertext. This
confirmed the mode is **Blowfish-CBC with a zero IV** — the output
`903d37b23298eed847aee9851e23cf9c` is reproduced exactly by
`lounge_crypto.Blowfish(b"super secret key 54321 pure 2007").encrypt_cbc(...)`.
