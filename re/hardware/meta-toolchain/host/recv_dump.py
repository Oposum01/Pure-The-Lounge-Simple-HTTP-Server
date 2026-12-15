#!/usr/bin/env python3
"""TCP listener that writes everything the dump binary streams to a file.

    recv_dump.py <port> <out.bin> [timeout_seconds]
    recv_dump.py 9000 nvs.bin 150

Bind this on the host IP you baked into the dumper (build_dumper.py --host),
start it, then push_run.py the dump binary. The radio connects back, streams the
partition raw, and closes; the bytes land in <out.bin> byte-exact. TCP is
lossless, so the file is a faithful image (verify with sha256sum).
"""
import socket
import sys


def main() -> None:
    port = int(sys.argv[1])
    out = sys.argv[2]
    tmo = int(sys.argv[3]) if len(sys.argv) > 3 else 120

    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", port))
    srv.listen(1)
    srv.settimeout(tmo)
    print("LISTEN :%d" % port, flush=True)
    try:
        conn, addr = srv.accept()
    except socket.timeout:
        print("NO CONNECTION (timeout)")
        sys.exit(1)

    conn.settimeout(30)
    data = bytearray()
    try:
        while True:
            chunk = conn.recv(65536)
            if not chunk:
                break
            data += chunk
    except OSError:
        pass
    with open(out, "wb") as fh:
        fh.write(data)
    print("RECV %d bytes from %s -> %s" % (len(data), addr[0], out))


if __name__ == "__main__":
    main()
