#!/bin/bash
# Build the complete PURE Siesta Flow image in one go, from YOUR OWN unmodified
# firmware dump:
#   - display always at full brightness (4 instructions in conwy.app.elf), for a
#     radio whose display goes dark once the radio app (conwy) has started
#   - wpa_supplicant 0.5.7 -> 0.5.11 with the KRACK and EAPOL-Key fixes
#   - WLAN firmware 9.70.3 -> 9.70.10
#   - telnetd 60 s after boot, boot log in /tmp, /bin/pull download helper
# Only the root filesystem slot of the image changes. Nothing is flashed.
# Background: HARDWARE-ROOT-NOTES.md.
#
# Run under fakeroot (or as root) so the device nodes are preserved:
#     fakeroot bash build_backlight_image.sh your_dump.bin [output.bin]
#
# Inputs:
#   $1            unmodified full DFU dump, raw .bin without DFU suffix [required]
#   $2            output image (default: ./backlight_image.bin); a .dfu for
#                 dfu-util / over-the-air use is written next to it
#   $DFU_PID      USB product ID for the .dfu (default 0x0158). Use the one your
#                 radio shows in DFU mode: 0x0141, 0x0158 or 0x0160.
#                 (Not called PID: fakeroot overwrites that variable.)
#   $KEEP_STANDBY 1 = leave the "display off" state alone, so the display can
#                 still go dark in standby (default 0: always on)
#   $MKSQUASHFS   mksquashfs 3.0 binary (default: ./mksquashfs30 next to this
#                 script, else `mksquashfs` on PATH). 3.4 and 4.x do NOT work, the
#                 radio's kernel cannot read what they write.
#
# Components; each one that does not exist yet is made and kept for next time:
#   $MG           folder with the META build helpers: build-wpa-lean2.sh, link.sh,
#                 pull.c, ... (default ~/pure-siesta-backup/meta-gcc)
#   $WPA          default $MG/wpa_supplicant-lean2  (built, needs the toolchain)
#   $FW           default $MG/gspi8686_v9.bin       (downloaded, checksum verified)
#   $PULL         default $MG/pull                  (built, needs the toolchain;
#                 set the address of your own PC in pull.c first)
#   $METAG        bin folder of the metag toolchain (default ~/metag-gcc/bin)
# Also needs: unsquashfs (any version), python3, curl for the download.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)

[ $# -ge 1 ] && [ -f "$1" ] || { echo "usage: fakeroot bash $0 your_dump.bin [output.bin]"; exit 1; }
IN=$(realpath "$1")
OUT=$(realpath -m "${2:-backlight_image.bin}")
DFU="${OUT%.bin}.dfu"
DFU_PID="${DFU_PID:-0x0158}"
KEEP_STANDBY="${KEEP_STANDBY:-0}"
[ "$IN" != "$OUT" ] && [ "$IN" != "$DFU" ] || { echo "ERROR: output would overwrite the input"; exit 1; }

MKSQUASHFS="${MKSQUASHFS:-}"
if [ -z "$MKSQUASHFS" ]; then
    if [ -x "$HERE/mksquashfs30" ]; then MKSQUASHFS="$HERE/mksquashfs30"
    else MKSQUASHFS=$(command -v mksquashfs || true); fi
fi
[ -x "$MKSQUASHFS" ] || { echo "ERROR: mksquashfs 3.0 not found - set \$MKSQUASHFS"; exit 1; }
MKSQUASHFS=$(realpath "$MKSQUASHFS")

MG="${MG:-$HOME/pure-siesta-backup/meta-gcc}"
METAG="${METAG:-$HOME/metag-gcc/bin}"
WPA=$(realpath -m "${WPA:-$MG/wpa_supplicant-lean2}")
FW=$(realpath -m "${FW:-$MG/gspi8686_v9.bin}")
PULL=$(realpath -m "${PULL:-$MG/pull}")
FW_URL="https://git.kernel.org/pub/scm/linux/kernel/git/firmware/linux-firmware.git/plain/libertas/gspi8686_v9.bin"
FW_SHA=bc2e8c1d2a5ca6e8de7316d237d26f6757c66315c6fed80b274d481a1b599f70
WPA_SHA=2b90cbc8ff21cb6d3eeebce10f2f201ea6419631638a3913a50cee270b787f28   # our lean2 build

WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT; cd "$WORK"

cat > tool.py <<'PY'
import hashlib, os, re, struct, sys, zlib

DFU_BASE = 0x665A0                  # raw flash address of image offset 0

def slot(img):
    """(offset, size) of the root filesystem, from the image's partition table."""
    if img[-8:-5] == b"UFD":
        sys.exit("ERROR: this file has a DFU suffix; pass the raw .bin")
    tag, start, size = struct.unpack("<4sII", img[0x50:0x5C])
    off = start - DFU_BASE
    if tag != b"SQFS" or off <= 0 or off + size > len(img) or img[off:off + 4] != b"hsqs":
        sys.exit("ERROR: not a full Siesta Flow DFU image")
    return off, size

def carve(image, out):
    img = open(image, "rb").read()
    off, size = slot(img)
    open(out, "wb").write(img[off:off + size])

def patch(path, keep_standby):
    # The display hangs on two GPIO lines, A (bank 6, bit 10) and B (bank 7,
    # bit 1). conwy has one function per state, each with the same shape:
    #   write(6, 0x400, a); write(7, 0x2, b)
    # Find them by their code instead of by address, so this works for every
    # firmware variant, and copy the values from the "full brightness" one.
    A_HIGH, B_HIGH = bytes.fromhex("04201003"), bytes.fromhex("14001003")
    LOW = bytes.fromhex("04001003")                     # MOV D1Ar3,#0
    line_a, line_b = bytes.fromhex("3400180304201802"), bytes.fromhex("3c00180314001802")
    CALL = b".{4}"
    def state(a, b):
        return re.escape(line_a + a) + CALL + re.escape(line_b + b)
    # The Eng mode backlight page sets "Auto" (again) when it is left.
    auto = (re.escape(bytes.fromhex("226a2106220019c622692106240019c605161001")) + CALL
            + re.escape(bytes.fromhex("226b2106240019c6226c2106220019c6") + LOW))

    st = os.stat(path)
    old = open(path, "rb").read()
    def find(name, pattern):
        hits = [m.start() for m in re.finditer(pattern, old, re.S)]
        if len(hits) != 1:
            sys.exit("ERROR: '%s' code found %d times, expected once "
                     "(already patched, or unknown firmware)" % (name, len(hits)))
        return hits[0]

    find("full brightness", state(A_HIGH, B_HIGH))
    normal = find("normal", state(A_HIGH, LOW))
    off = find("display off", state(LOW, LOW))
    page = find("Eng mode auto", auto)

    sites = {normal + 24: B_HIGH, page + 40: B_HIGH}
    if not keep_standby:
        sites.update({off + 8: A_HIGH, off + 24: B_HIGH})
    new = bytearray(old)
    for pos, word in sites.items():
        assert new[pos:pos + 4] == LOW, hex(pos)
        new[pos:pos + 4] = word
    open(path, "wb").write(new)
    os.utime(path, (st.st_atime, st.st_mtime))
    print("patched file offsets:", ", ".join(hex(p) for p in sorted(sites)))
    print("conwy sha256:", hashlib.sha256(new).hexdigest())

def splice(image, fs, out):
    img = open(image, "rb").read()
    new = open(fs, "rb").read()
    off, size = slot(img)
    if new[:4] != b"hsqs" or new[0x1C:0x20] != b"\x03\x00\x00\x00":
        sys.exit("ERROR: not a squashfs 3.0 - wrong mksquashfs version")
    if len(new) > size:
        sys.exit("ERROR: filesystem too big: %d > %d bytes" % (len(new), size))
    res = img[:off] + new.ljust(size, b"\0") + img[off + size:]
    assert len(res) == len(img)
    open(out, "wb").write(res)
    print("filesystem: %d of %d bytes used" % (len(new), size))

def compare(a, b):
    """Only the files this script means to change may differ."""
    def files(top):
        return {os.path.join(r, n)[len(top):] for r, _, names in os.walk(top) for n in names}
    def data(p):
        return open(p, "rb").read() if os.path.isfile(p) and not os.path.islink(p) else None
    old, new = files(a), files(b)
    changed = sorted(f for f in old & new if data(a + f) != data(b + f))
    print("changed files:", " ".join(changed))
    print("added files:  ", " ".join(sorted(new - old)))
    if changed != ["/bin/conwy.app.elf", "/etc/init.d/S90conwy.sh", "/etc/init.d/rcS",
                   "/lib/firmware/gspi8686.bin", "/sbin/wpa_supplicant"] \
            or new - old != {"/bin/pull"} or old - new:
        sys.exit("ERROR: unexpected changes")

def dfu(image, out, pid):
    raw = open(image, "rb").read()
    raw += struct.pack("<HHHH", 0, int(pid, 0), 0x149A, 0x0100) + b"UFD\x10"
    open(out, "wb").write(raw + struct.pack("<I", zlib.crc32(raw) ^ 0xFFFFFFFF))

cmd, args = sys.argv[1], sys.argv[2:]
if cmd == "patch":
    patch(args[0], args[1] == "1")
else:
    {"carve": carve, "splice": splice, "compare": compare, "dfu": dfu}[cmd](*args)
PY
tool() { python3 -I tool.py "$@"; }
nodes() { unsquashfs -lls "$1" | grep -E '^[bc]' | sort; }
perms() { unsquashfs -lls "$1" | grep -E '^[-dbclsp]' | awk '{print $1, $2, $NF}' | sort; }

echo "===== 1) unpack the root filesystem ====="
tool carve "$IN" in.sqfs
unsquashfs -d rootfs in.sqfs >/dev/null 2>&1 || true        # checked right below
WANT=$(nodes in.sqfs | wc -l)
HAVE=$(ls -laR rootfs | grep -cE '^[bc]' || true)
echo "device nodes: $HAVE of $WANT"
[ "$WANT" -gt 0 ] && [ "$HAVE" -eq "$WANT" ] \
    || { echo "ERROR: device nodes missing - run this under fakeroot or as root"; exit 1; }

if grep -q telnetd rootfs/etc/init.d/S90conwy.sh || [ -e rootfs/bin/pull ]; then
    echo "ERROR: this image is already modified - pass an unmodified dump"; exit 1
fi

echo "===== 2) components ====="
build_env() {
    export PATH="$METAG:$PATH"
    command -v metag-unknown-linux-uclibc-gcc >/dev/null \
        || { echo "ERROR: $1 is missing and there is no metag toolchain in $METAG to build it"; exit 1; }
    [ -f "$MG/link.sh" ] || { echo "ERROR: $1 is missing and $MG has no build helpers"; exit 1; }
}
if [ ! -f "$FW" ]; then echo "downloading $FW"; curl -fsSL -o fw.bin "$FW_URL"; else cp "$FW" fw.bin; fi
echo "$FW_SHA  fw.bin" | sha256sum -c - || { echo "ERROR: wrong WLAN firmware"; exit 1; }
[ -f "$FW" ] || cp fw.bin "$FW"
if [ ! -f "$WPA" ]; then
    build_env "$WPA"; echo "building $WPA"
    # The helper links the binary first and its test programs after that. With the
    # lean2 options the tests may not link; the binary is then still fine if it is
    # exactly the known one.
    mkdir tmp
    ( cd "$MG" && TMPDIR="$WORK/tmp" ./build-wpa-lean2.sh "$WORK/rootfs" "$WORK/wpa" ) > wpa.log 2>&1 \
        || echo "$WPA_SHA  wpa" | sha256sum -c - \
        || { tail -20 wpa.log; echo "ERROR: building wpa_supplicant failed"; exit 1; }
    cp wpa "$WPA"
fi
if [ ! -f "$PULL" ]; then
    build_env "$PULL"; echo "building $PULL"
    ( cd "$MG" && ./link.sh "$WORK/rootfs" "$WORK/pull" pull.c )
    cp pull "$PULL"
fi
sha256sum "$WPA" "$PULL"

echo "===== 3) change the root filesystem ====="
install -m 0644 fw.bin  rootfs/lib/firmware/gspi8686.bin
install -m 0755 "$WPA"  rootfs/sbin/wpa_supplicant
install -m 0755 "$PULL" rootfs/bin/pull
cat >> rootfs/etc/init.d/S90conwy.sh <<'CONWY'

# telnetd 60 s after conwy starts -> safety window (upgrade mode stays reachable).
(sleep 60; /usr/sbin/telnetd) &
CONWY
python3 -I - <<'PY'
p = "rootfs/etc/init.d/rcS"
s = open(p).read()
assert s.startswith("#!/bin/sh"), "rcS does not start with the expected shebang"
inject = """#!/bin/sh

# --- boot-log capture: save the kernel ring buffer from earliest userspace ---
/bin/dmesg > /tmp/bootlog_once.txt 2>/dev/null
( N=0; while [ $N -lt 50 ]; do /bin/dmesg -c >> /tmp/bootlog.txt 2>/dev/null; /bin/sleep 1; N=$((N+1)); done ) &
"""
open(p, "w").write(inject + s[len("#!/bin/sh"):])
PY
tool patch rootfs/bin/conwy.app.elf "$KEEP_STANDBY"

echo "===== 4) repack and put it back into the image ====="
"$MKSQUASHFS" rootfs out.sqfs -noappend -b 65536 >/dev/null
tool splice "$IN" out.sqfs new.bin

echo "===== 5) check the finished image ====="
tool carve new.bin check.sqfs
perms in.sqfs > before.txt; perms check.sqfs > after.txt
if diff before.txt after.txt | grep '^[<>]' | grep -v ' squashfs-root/bin/pull$'; then
    echo "ERROR: permissions or owners changed"; exit 1
fi
unsquashfs -d orig in.sqfs >/dev/null
unsquashfs -d check check.sqfs >/dev/null
tool compare orig check

cp new.bin "$OUT"
tool dfu "$OUT" "$DFU" "$DFU_PID"
echo; echo "DONE (nothing has been flashed)"
sha256sum "$OUT" "$DFU"
