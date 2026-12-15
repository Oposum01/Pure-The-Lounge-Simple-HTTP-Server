#!/usr/bin/env python3
"""Build a dump_partition binary for a specific device path + host listener.

It rewrites the two @@-marked lines in dump_partition.s (the device path and
the sockaddr_in = AF_INET + port + listener IP), then calls build_meta.sh with
a 4096-byte bss for the read buffer.

    build_dumper.py --host 192.168.0.42 --port 9000 --dev /dev/mtd1 --out dump_mtd1.tiny

Then on the host run `host/recv_dump.py <port> <out.bin>` (the listener) and
`host/push_run.py <out.tiny>` (push+run on the radio). See the README.
"""
import argparse
import ipaddress
import os
import re
import subprocess
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))


def sockaddr_bytes(ip: str, port: int) -> str:
    """Return the 16 `.byte` values of a sockaddr_in (network byte order)."""
    a = ipaddress.IPv4Address(ip).packed  # 4 bytes, big-endian
    vals = [2, 0, (port >> 8) & 0xFF, port & 0xFF, *a, 0, 0, 0, 0, 0, 0, 0, 0]
    return ", ".join(str(v) for v in vals)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--host", required=True, help="listener IP the radio connects back to")
    ap.add_argument("--port", type=int, default=9000)
    ap.add_argument("--dev", default="/dev/mtd1", help="device to read (use the CHAR mtd, not mtdblock)")
    ap.add_argument("--out", required=True, help="output .tiny binary")
    a = ap.parse_args()

    src = open(os.path.join(HERE, "dump_partition.s")).read()
    src = re.sub(
        r'^path:.*@@PATH@@.*$',
        f'path:\t.asciz "{a.dev}"                                  /* @@PATH@@ */',
        src,
        count=1,
        flags=re.M,
    )
    src = re.sub(
        r'^addr:.*@@SOCKADDR@@.*$',
        f'addr:\t.byte {sockaddr_bytes(a.host, a.port)}     /* @@SOCKADDR@@ family=AF_INET, port(BE), ip(BE), pad */',
        src,
        count=1,
        flags=re.M,
    )
    if "@@PATH@@" not in src or "@@SOCKADDR@@" not in src:
        raise SystemExit("template markers not found/substituted")

    with tempfile.NamedTemporaryFile("w", suffix=".s", delete=False) as tf:
        tf.write(src)
        tmp_s = tf.name
    try:
        subprocess.run(
            ["sh", os.path.join(HERE, "build_meta.sh"), tmp_s, a.out, "4096", "7"],
            check=True,
        )
    finally:
        os.unlink(tmp_s)
    print(f"built {a.out}  ->  dumps {a.dev} to {a.host}:{a.port}")


if __name__ == "__main__":
    main()
