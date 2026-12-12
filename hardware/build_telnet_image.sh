#!/bin/bash
# Build a telnet-root image (like telnetd_image_v7.bin) from YOUR OWN firmware
# dump: stock v5.1a with telnetd enabled ~60 s after boot, plus an optional
# boot-log capture in rcS. Only the SQFS slot is changed; loader/kernel/NVS/FREE
# stay byte-for-byte identical, so your Wi-Fi/settings (in NVS) are untouched.
#
# Run under fakeroot (or as root) so the ~201 device nodes are preserved:
#     fakeroot bash build_telnet_image.sh /path/to/your_dump.bin
#
# Inputs:
#   $1 / $DUMP    your own DFU dump of the radio (e.g. siesta_flow_dump.bin) [required]
#   $MKSQUASHFS   mksquashfs 3.0 binary (default: ./mksquashfs30, else `mksquashfs`
#                 on PATH). v3.1 / v3.4 / v4.x do NOT work -- the 2006 kernel driver
#                 only reads native 3.0. Build squashfs-tools 3.0 from source
#                 (see HARDWARE-ROOT-NOTES.md, "How it was built").
#   $OUT          output image (default: ./telnetd_image.bin)
# Also needs: unsquashfs (any version), python3, dd, and assemble.py (next to this).
set -e
HERE=$(cd "$(dirname "$0")" && pwd)

DUMP="${1:-$DUMP}"
[ -n "$DUMP" ] && [ -f "$DUMP" ] || { echo "ERROR: pass your own firmware dump as arg 1 (or set \$DUMP)"; exit 1; }

MKSQUASHFS="${MKSQUASHFS:-}"
if [ -z "$MKSQUASHFS" ]; then
    if [ -x "$HERE/mksquashfs30" ]; then MKSQUASHFS="$HERE/mksquashfs30"
    else MKSQUASHFS=$(command -v mksquashfs || true); fi
fi
[ -n "$MKSQUASHFS" ] && { [ -x "$MKSQUASHFS" ] || command -v "$MKSQUASHFS" >/dev/null 2>&1; } \
    || { echo "ERROR: mksquashfs 3.0 not found -- set \$MKSQUASHFS (see HARDWARE-ROOT-NOTES.md)"; exit 1; }

OUT="${OUT:-$PWD/telnetd_image.bin}"
SQ_OFF=$((0x1241A0)); SQ_SLOT=$((0x273000))   # SQFS slot inside the DFU-linear dump

WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT; cd "$WORK"
echo "work dir: $WORK"

echo "===== 1) carve the SQFS slot out of the dump ====="
dd if="$DUMP" of=sqfs_in.bin bs=4096 iflag=skip_bytes,count_bytes \
   skip=$SQ_OFF count=$SQ_SLOT status=none

echo "===== 2) unpack the rootfs ====="
unsquashfs -d rootfs sqfs_in.bin >/dev/null
# fakeroot-compatible node count: ls uses lstat (faked); find -type uses statx (not faked)
NODES=$(ls -laR rootfs | grep -cE '^[bc]')
echo "device nodes: $NODES (original: 201)"
[ "$NODES" -ge 190 ] || { echo "ERROR: too few nodes - are you running under fakeroot/root?"; exit 1; }

echo "===== 3) start telnetd AFTER conwy (60 s delay) in S90conwy.sh ====="
cat >> rootfs/etc/init.d/S90conwy.sh <<'CONWY'

# telnetd 60 s after conwy starts -> safety window (upgrade mode stays reachable).
(sleep 60; /usr/sbin/telnetd) &
CONWY

echo "===== 4) (optional) boot-log capture at the top of rcS ====="
# Delete this step for a plain telnet image without the boot log.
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
print("rcS patched")
PY

echo "===== 5) repack with squashfs 3.0 (zlib, 64K blocks) ====="
"$MKSQUASHFS" rootfs out.sqfs -noappend -b 65536 >/dev/null
python3 -I -c "
d=open('out.sqfs','rb').read(); assert d[:4]==b'hsqs', 'not a squashfs'
assert d[0x1c:0x20]==b'\x03\x00\x00\x00', 'wrong version @0x1c: '+d[0x1c:0x20].hex()+' (want 03000000 = 3:0); use mksquashfs 3.0'
print('ok: squashfs 3:0,', len(d), 'bytes')
"

echo "===== 6) check size and splice into the dump ====="
NEW=$(stat -c %s out.sqfs)
echo "new fs $NEW bytes, slot $SQ_SLOT, fits: $([ "$NEW" -le $SQ_SLOT ] && echo yes || echo NO)"
[ "$NEW" -le $SQ_SLOT ] || { echo "ERROR: new fs does not fit the slot"; exit 1; }
python3 -I "$HERE/assemble.py" "$DUMP" out.sqfs "$OUT"

echo "===== 7) verify ====="
echo "nodes in image:   $(unsquashfs -lls out.sqfs 2>/dev/null | grep -cE '^[bc]') (want 201)"
echo "rcS boot-log:     $(grep -c bootlog rootfs/etc/init.d/rcS) line(s)"
echo "S90conwy telnetd: $(grep -c telnetd rootfs/etc/init.d/S90conwy.sh) line(s)"
echo; echo "DONE -> $OUT"; sha256sum "$OUT"
