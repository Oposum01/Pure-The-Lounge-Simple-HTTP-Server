#!/usr/bin/env python3
"""Run a batch of shell commands on the radio as root, over telnet.

    telnet_shell.py <radio-ip> <commands-file>
    telnet_shell.py 192.168.0.140 probe.txt

The commands file is one command per line; blank lines and `#` comments are
ignored. They are joined with `; ` and run in one go; the transcript is printed.
Handy for probing (`cat /proc/mtd`, `ls -l /dev`, ...) without a custom binary.
"""
import argparse

from radio import RadioShell


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("host", help="radio IP, e.g. 192.168.0.140")
    ap.add_argument("cmdfile", help="file of shell commands, one per line")
    ap.add_argument("--password", default=None, help="root password (default: env RADIO_PW or 'test')")
    a = ap.parse_args()

    with open(a.cmdfile) as fh:
        cmds = [ln.rstrip("\n") for ln in fh if ln.strip() and not ln.lstrip().startswith("#")]

    sh = RadioShell(a.host, **({"password": a.password} if a.password else {}))
    ok = sh.login_root()
    print("root_prompt_reached:", ok)
    print("=" * 60)
    print(sh.run_batch(cmds))
    sh.close()


if __name__ == "__main__":
    main()
