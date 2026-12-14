#!/bin/bash
# build_v9_force_offer.sh -- build the DFU image that carries the force-offer conwy.
#
# = the proven telnet-image recipe (unsquashfs the original rootfs, re-add
#   telnet@60s + bootlog + conwy.log->/tmp, re-pack with squashfs 3.0, graft the
#   SQFS slot into the linear dump) PLUS swapping /bin/conwy.app.elf for the
#   force-offer-patched conwy (see force_offer.s / README.md). SQFS-only change,
#   so a bad boot is recoverable via auto-DFU.
#
# Run as fakeroot or root so the 201 /dev nodes survive the repack:
#     fakeroot bash build_v9_force_offer.sh        # or: sudo bash ...
#
# PREREQUISITES that are NOT in this repo (device dumps + the squashfs-3.0 tool);
# they live in the local backup. Point BK at it (default ~/pure-siesta-backup):
#     $BK/SQFS.bin            original device squashfs (clean rootfs base)
#     $BK/siesta_flow_dump.bin  linear flash dump (assemble.py grafts into this)
#     $BK/tools/mksquashfs30   mksquashfs 3.0 (writes native 3:0 superblock)
# In-repo inputs (resolved relative to this script):
#     ./conwy.app.elf          the force-offer-patched conwy (2 104 456 B)
#     ../assemble.py           SQFS-slot graft tool
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
BK=${BK:-$HOME/pure-siesta-backup}
MKSQ=${MKSQ:-$BK/tools/mksquashfs30}
PATCHED=${PATCHED:-$HERE/conwy.app.elf}
ASSEMBLE=${ASSEMBLE:-$HERE/../assemble.py}
ORIG_SQFS=${ORIG_SQFS:-$BK/SQFS.bin}
LINEAR_DUMP=${LINEAR_DUMP:-$BK/siesta_flow_dump.bin}
OUT=${OUT:-$BK/telnetd_image_v9_force.bin}
for f in "$MKSQ:mksquashfs30" "$PATCHED:patched conwy" "$ASSEMBLE:assemble.py" \
         "$ORIG_SQFS:original SQFS.bin" "$LINEAR_DUMP:linear dump"; do
  p=${f%%:*}; n=${f#*:}; [ -e "$p" ] || { echo "FEHLT ($n): $p"; exit 1; }
done
WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT; cd "$WORK"
echo "WORK=$WORK  BK=$BK"

echo "===== 1) Original-rootfs entpacken ====="
/usr/bin/unsquashfs -d rootfs "$ORIG_SQFS" >/dev/null
NODES=$(ls -laR rootfs | grep -cE '^[bc]'); echo "Geraeteknoten: $NODES (soll >=190)"
[ "$NODES" -ge 190 ] || { echo "FEHLER: zu wenige Nodes - als root/fakeroot ausfuehren!"; exit 1; }

echo "===== 2) conwy.app.elf durch FORCE-OFFER-Patch ersetzen ====="
OSZ=$(stat -c%s rootfs/bin/conwy.app.elf); NSZ=$(stat -c%s "$PATCHED")
echo "orig conwy $OSZ  ->  patched $NSZ"
[ "$OSZ" = "$NSZ" ] || { echo "FEHLER: Groesse weicht ab ($OSZ vs $NSZ)"; exit 1; }
cp "$PATCHED" rootfs/bin/conwy.app.elf
python3 -I - rootfs/bin/conwy.app.elf <<'PY'
import sys
d=open(sys.argv[1],"rb").read()
w=int.from_bytes(d[0xb20f8:0xb20fc],"little")   # MOV D1Ar1,A0StP = 0x01183005
assert w==0x01183005, "Splice-Signatur fehlt (0x%08x)"%w
print("Force-Offer-Splice bestaetigt @0xb20f8")
PY

echo "===== 3) conwy-Ausgabe -> /tmp/conwy.log ====="
python3 -I - <<'PY'
p="rootfs/etc/init.d/S90conwy.sh"; s=open(p).read()
old="LD_LIBRARY_PATH=/usr/lib/gstreamer-0.10 /bin/conwy.app.elf &"
new="LD_LIBRARY_PATH=/usr/lib/gstreamer-0.10 /bin/conwy.app.elf > /tmp/conwy.log 2>&1 &"
assert s.count(old)==1; open(p,"w").write(s.replace(old,new))
PY

echo "===== 4) telnetd 60s nach conwy ====="
cat >> rootfs/etc/init.d/S90conwy.sh <<'CONWY'

(sleep 60; /usr/sbin/telnetd) &
CONWY

echo "===== 5) Bootlog-Capture in rcS ====="
python3 -I - <<'PY'
p="rootfs/etc/init.d/rcS"; s=open(p).read()
assert s.startswith("#!/bin/sh")
inj="""#!/bin/sh

/bin/dmesg > /tmp/bootlog_once.txt 2>/dev/null
( N=0; while [ $N -lt 50 ]; do /bin/dmesg -c >> /tmp/bootlog.txt 2>/dev/null; /bin/sleep 1; N=$((N+1)); done ) &
"""
open(p,"w").write(inj+s[len("#!/bin/sh"):])
PY

echo "===== 6) squashfs 3.0 packen ====="
"$MKSQ" rootfs out.sqfs -noappend -b 65536 >/dev/null
python3 -I -c "d=open('out.sqfs','rb').read(); assert d[:4]==b'hsqs'; print('hsqs ver@0x1c',d[0x1c:0x20].hex(),'size',len(d))"
NEW=$(stat -c%s out.sqfs); echo "neue fs $NEW (Slot 2568192)"
[ "$NEW" -le 2568192 ] || { echo "FEHLER: passt nicht in Slot"; exit 1; }

echo "===== 7) DFU-Image zusammenbauen ====="
python3 -I "$ASSEMBLE" "$LINEAR_DUMP" out.sqfs "$OUT"

echo "===== 8) Gegenprobe ====="
rm -rf verify; /usr/bin/unsquashfs -d verify out.sqfs >/dev/null 2>&1
python3 -I -c "d=open('verify/bin/conwy.app.elf','rb').read(); print('Force-Offer-Splice im Image:', int.from_bytes(d[0xb20f8:0xb20fc],'little')==0x01183005)"
echo "telnetd 60s: $(grep -c 'sleep 60' verify/etc/init.d/S90conwy.sh)"
echo; echo "FERTIG -> $OUT"; sha256sum "$OUT"
