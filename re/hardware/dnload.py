#!/usr/bin/env python3
"""Robust DFU downloader (DFU 1.1) over pyusb for the PURE radio.

Writes an image block-sequentially. More reliable than dfu-util on this device
(dfu-util often aborts at the initial status check, before writing anything).

Usage:
    python3 dnload.py IMAGE [--vid 0x149a] [--pid 0x0158] [--block 528]

The product ID is set by the installed firmware build (VID is always 149a):
``.001`` (v5.1)->``0141``, ``.005`` (v5.1a, EU)->``0158``, ``.008`` (v5.1_US,
US)->``0160``. These notes use ``149a:0158`` (a .005 EU radio); a field radio on
``149a:0141`` was running .001.
Pass ``--pid`` to match what dfu-util/lsusb reports.

The DFU state is cleared first (ABORT + a read-only UPLOAD + ABORT, repeated
until idle) because the device otherwise reports ``status(14)`` at the initial
GETSTATUS and refuses the transfer.
"""

import argparse
import contextlib
import sys
import time

import usb.core
import usb.util

DNLOAD, GETSTATUS, GETSTATE, ABORT = 1, 3, 5, 6
UPLOAD = 2
IN, OUT = 0xA1, 0x21


def parse_int(text: str) -> int:
    return int(text, 0)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("image", help="image to write (multiple of the block size)")
    ap.add_argument("--vid", type=parse_int, default=0x149A)
    ap.add_argument("--pid", type=parse_int, default=0x0158)
    ap.add_argument("--block", type=parse_int, default=528)
    args = ap.parse_args()

    with open(args.image, "rb") as fh:
        img = fh.read()
    if len(img) % args.block:
        print(f"size {len(img)} is not a multiple of {args.block}")
        return 1
    nblocks = len(img) // args.block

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
    clean()
    st, sta, _ = getstatus()
    print(f"before download: bStatus={st} bState={sta}", flush=True)

    print(f"writing {len(img)} bytes in {nblocks} blocks ...", flush=True)
    t0 = time.time()
    for i in range(nblocks):
        block = img[i * args.block : (i + 1) * args.block]
        dev.ctrl_transfer(OUT, DNLOAD, i & 0xFFFF, 0, block, timeout=10000)
        while True:
            st, sta, poll = getstatus()
            if st != 0:
                print(f"\nERROR at block {i}: bStatus={st} bState={sta}", flush=True)
                usb.util.release_interface(dev, 0)
                return 2
            if sta == 4:  # dfuDNBUSY
                time.sleep(poll / 1000.0)
                continue
            break
        if (i + 1) % 1000 == 0 or i + 1 == nblocks:
            done = (i + 1) * args.block
            print(
                f"  {done / 1048576:.2f} MiB ({100 * (i + 1) // nblocks}%)", flush=True
            )

    print("finishing (manifest) ...", flush=True)
    dev.ctrl_transfer(OUT, DNLOAD, nblocks & 0xFFFF, 0, b"", timeout=10000)
    for _ in range(60):
        st, sta, poll = getstatus()
        if sta == 2:
            break
        if st != 0:
            print(f"manifest error: bStatus={st} bState={sta}", flush=True)
            break
        time.sleep(max(poll, 100) / 1000.0)
    print(f"final status: bStatus={st} bState={sta}", flush=True)
    usb.util.release_interface(dev, 0)
    print(f"DONE: {len(img)} bytes in {time.time() - t0:.0f}s", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
