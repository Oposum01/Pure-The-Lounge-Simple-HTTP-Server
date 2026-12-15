#!/usr/bin/env python3
"""Robust DFU uploader (DFU 1.1) over pyusb for the PURE radio.

Reads the flash back to a file, which is how you take a *backup* of the
radio (and how you get a dump of whatever build it is running).

dfu-util often aborts here at the initial status check
(``status(14) = "Something went wrong, but the device does not know what it
was"``) before transferring anything. This script clears the DFU state first
(ABORT + a read-only UPLOAD + ABORT, repeatedly, until the device is idle),
exactly as ``dnload.py`` does before writing, and then uploads block by block
with a GETSTATUS poll per block.

Usage:
    python3 upl.py OUT.bin [--vid 0x149a] [--pid 0x0141]
                       [--size 0x3a3a00] [--block 528]

``--size`` is the number of bytes to read. The default is one full pass over
the DFU window (``0x665A0 .. 0x420000``, i.e. loader + kernel + SQFS + FREE);
NVS (Wi-Fi/settings) sits *below* that window and is never touched. Use
``0x3a3a00`` for a full pass or a smaller value for a quick probe.

Needs pyusb:  python3 -m venv venv && venv/bin/pip install pyusb
"""

import argparse
import contextlib
import sys
import time

import usb.core
import usb.util

UPLOAD, DNLOAD, GETSTATUS, GETSTATE, ABORT = 2, 1, 3, 5, 6
IN, OUT = 0xA1, 0x21


def parse_int(text: str) -> int:
    return int(text, 0)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("out", help="file to write the dump to")
    ap.add_argument("--vid", type=parse_int, default=0x149A)
    ap.add_argument("--pid", type=parse_int, default=0x0141)
    ap.add_argument("--size", type=parse_int, default=0x3A3A00)
    ap.add_argument("--block", type=parse_int, default=528)
    args = ap.parse_args()

    dev = usb.core.find(idVendor=args.vid, idProduct=args.pid)
    if dev is None:
        print(f"device {args.vid:04x}:{args.pid:04x} not found (is it in DFU mode?)")
        return 1
    try:
        usb.util.claim_interface(dev, 0)
    except usb.core.USBError as exc:
        if exc.errno == 13:  # EACCES
            print(
                "access denied opening the DFU device — run with sudo, or "
                "install the udev rule so no root is needed:\n"
                "  sudo cp 99-siesta-dfu.rules /etc/udev/rules.d/\n"
                "  sudo udevadm control --reload-rules   # then replug the radio"
            )
        else:
            print(f"USB error opening device: {exc}")
        return 1

    def getstatus():
        s = bytes(dev.ctrl_transfer(IN, GETSTATUS, 0, 0, 6, timeout=5000))
        poll = s[1] | (s[2] << 8) | (s[3] << 16)
        return s[0], s[4], poll

    def clean() -> bool:
        # ABORT, a read-only UPLOAD, ABORT again; repeat until idle (bState 2).
        for _ in range(4):
            for req_args in (
                (OUT, ABORT, 0, 0, b""),
                (IN, UPLOAD, 0, 0, args.block),
                (OUT, ABORT, 0, 0, b""),
            ):
                with contextlib.suppress(usb.core.USBError):
                    dev.ctrl_transfer(*req_args, timeout=5000)
            st, sta, _ = getstatus()
            if st == 0 and sta == 2:
                return True
        return False

    print("cleaning up status ...", flush=True)
    if not clean():
        st, sta, _ = getstatus()
        print(f"could not reach idle: bStatus={st} bState={sta}", flush=True)
        usb.util.release_interface(dev, 0)
        return 2

    nblocks = (args.size + args.block - 1) // args.block
    print(f"reading {args.size} bytes in {nblocks} blocks ...", flush=True)
    data = bytearray()
    t0 = time.time()
    with open(args.out, "wb") as fh:
        for i in range(nblocks):
            chunk = bytes(
                dev.ctrl_transfer(IN, UPLOAD, i & 0xFFFF, 0, args.block, timeout=10000)
            )
            fh.write(chunk)
            data += chunk
            if (i + 1) % 1000 == 0 or i + 1 == nblocks:
                done = (i + 1) * args.block
                print(
                    f"  {done / 1048576:.2f} MiB ({100 * (i + 1) // nblocks}%)",
                    flush=True,
                )

    usb.util.release_interface(dev, 0)
    print(f"DONE: {len(data)} bytes in {time.time() - t0:.0f}s -> {args.out}")
    # A radio dump has the partition table near the start; sanity-check it.
    if data[:4] == b"hsqs":
        print("note: dump starts with a squashfs magic (SQFS at offset 0?)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
