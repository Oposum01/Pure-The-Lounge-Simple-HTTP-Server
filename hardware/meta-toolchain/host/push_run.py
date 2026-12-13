#!/usr/bin/env python3
"""Push a Meta binary to the radio's tmpfs and run it, over telnet.

    push_run.py <radio-ip> <binary.tiny> [args...]
    push_run.py 192.168.0.140 exit42.tiny          # -> RC=42

Uploads the binary to /tmp/t byte-exact (echo-octal, no chmod needed — see
radio.py), runs it, and prints `ls -l` plus the exit code (RC=$?). /tmp is a
tmpfs and is exec-capable, so nothing touches flash. For the dump tool, start
recv_dump.py first; the binary connects back to that listener.
"""
import argparse

from radio import RadioShell


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("host", help="radio IP, e.g. 192.168.0.140")
    ap.add_argument("binary", help="the .tiny binary to run")
    ap.add_argument("args", nargs="*", help="arguments to pass to the binary")
    ap.add_argument("--password", default=None, help="root password (default: env RADIO_PW or 'test')")
    ap.add_argument("--dest", default="/tmp/t", help="path on the device (default /tmp/t)")
    a = ap.parse_args()

    blob = open(a.binary, "rb").read()
    runargs = " ".join(a.args)

    sh = RadioShell(a.host, **({"password": a.password} if a.password else {}))
    sh.login_root()
    sh.push_file(blob, dest=a.dest)
    transcript = sh.run_batch(
        [f"ls -l {a.dest}", f"{a.dest} {runargs}; echo RC=$?"]
    )
    print(f"pushed {len(blob)} bytes to {a.dest}")
    print("=" * 60)
    print(transcript)
    sh.close()


if __name__ == "__main__":
    main()
