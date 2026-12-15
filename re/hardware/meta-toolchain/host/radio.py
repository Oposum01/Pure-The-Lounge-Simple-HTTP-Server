#!/usr/bin/env python3
"""Shared host-side helper: a root telnet shell on the Siesta Flow.

The telnet image (see ../../HARDWARE-ROOT-NOTES.md) starts telnetd ~60 s after
boot. Login is the `default` user (empty password), then `su` to root with the
public firmware default password `test`. This module handles the Telnet IAC
negotiation (it refuses every option), the two-step login, running a command
batch, and the chmod-free binary upload used to run custom Meta binaries.

Used by telnet_shell.py and push_run.py. The root password is Pure's published
default, not a secret; override it with --password / RADIO_PW if you changed it.
"""
import os
import socket
import time

DEFAULT_PW = os.environ.get("RADIO_PW", "test")


class RadioShell:
    def __init__(self, host, password=DEFAULT_PW, port=23, timeout=2.0):
        self.pw = password
        self.s = socket.create_connection((host, port), timeout=10)
        self.s.settimeout(timeout)
        self.acc = bytearray()

    # -- Telnet IAC: refuse every option so the stream stays clean -----------
    def _process_iac(self, data):
        out = bytearray(); reply = bytearray(); i = 0; n = len(data)
        while i < n:
            b = data[i]
            if b == 255:  # IAC
                if i + 1 >= n:
                    break
                c = data[i + 1]
                if c in (251, 252, 253, 254):  # WILL WONT DO DONT
                    if i + 2 >= n:
                        break
                    o = data[i + 2]
                    # DO/DONT -> WONT ; WILL/WONT -> DONT
                    reply += bytes([255, 252, o]) if c in (253, 254) else bytes([255, 254, o])
                    i += 3
                elif c == 250:  # SB .. SE
                    j = i + 2
                    while j + 1 < n and not (data[j] == 255 and data[j + 1] == 240):
                        j += 1
                    i = j + 2
                elif c == 255:
                    out.append(255); i += 2
                else:
                    i += 2
            else:
                out.append(b); i += 1
        if reply:
            self.s.sendall(bytes(reply))
        return bytes(out)

    def read_until(self, subs, timeout=8):
        if isinstance(subs, str):
            subs = [subs]
        subs = [x.encode() for x in subs]
        end = time.time() + timeout
        while time.time() < end:
            try:
                data = self.s.recv(4096)
                if not data:
                    break
                self.acc.extend(self._process_iac(data))
            except socket.timeout:
                pass
            if any(sub in self.acc for sub in subs):
                return True
        return False

    def send(self, line):
        self.s.sendall(line.encode() + b"\r\n")

    def drain(self, seconds=1.0):
        self.read_until(["\x00_never_"], seconds)

    # -- login: default user -> su root --------------------------------------
    def login_root(self):
        self.read_until(["login:", "ogin:"], 12); self.send("default")
        self.read_until(["assword", "#", "$"], 6); self.send("")
        self.read_until(["#", "$"], 8); self.send("su")
        self.read_until(["assword"], 8); self.send(self.pw)
        return self.read_until(["# "], 10)

    # -- run a list of commands, return the transcript -----------------------
    def run_batch(self, cmds, done_timeout=35):
        mark = len(self.acc)
        # The split "__DO""NE__" makes the marker appear only in OUTPUT, not in
        # the command echo, so read_until does not stop on the echoed line.
        batch = "; ".join(list(cmds) + ['echo "__DO""NE__"'])
        self.send(batch)
        self.read_until(["__DONE__"], done_timeout)
        self.drain(1.5)
        return bytes(self.acc[mark:]).decode("latin-1")

    # -- upload a binary and make it executable WITHOUT chmod ----------------
    def push_file(self, blob, dest="/tmp/t", chunk=32, pace=0.12):
        """Reconstruct `blob` byte-exact on the device via `echo -ne` octal
        escapes (busybox echo writes raw bytes incl. NUL/0xFF). busybox here has
        no chmod, so: copy a 0755 file to inherit its mode, truncate it with `>`
        (truncation keeps the mode), then append the bytes with `>>`."""
        self.send(f"cp -p /bin/busybox {dest}"); time.sleep(0.4)
        self.send(f"echo -ne '' > {dest}"); time.sleep(0.4)
        for i in range(0, len(blob), chunk):
            esc = "".join("\\%03o" % b for b in blob[i:i + chunk])
            self.send(f"echo -ne '{esc}' >> {dest}")
            time.sleep(pace)
            try:
                self.acc.extend(self._process_iac(self.s.recv(4096)))
            except socket.timeout:
                pass

    def close(self):
        try:
            self.s.close()
        except OSError:
            pass
