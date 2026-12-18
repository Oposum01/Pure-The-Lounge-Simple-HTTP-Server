#!/bin/bash
# =============================================================================
# build_wlan_image.sh  -  PURE Siesta Flow: builds the flashable WLAN test image
# telnetd_image_v10_wlan.bin (HW-confirmed: USB-DFU flash 2026-12-15, full OTA
# flash + boot on the real radio 2026-12-18; build reproduced + content-verified
# byte-for-byte against that image 2026-12-19).
# =============================================================================
# Result = stock dump with ONLY the SQFS slot replaced; loader/kernel/NVS/FREE
# stay BYTE-IDENTICAL (WLAN creds + settings in NVS untouched).
#
# Changes vs stock (siesta_flow_dump.bin):
#   1. WLAN firmware  /lib/firmware/gspi8686.bin : 9.70.3.p24 -> 9.70.10
#      (linux-firmware libertas gspi8686_v9.bin, sha bc2e8c1d...b599f70).
#      helper_gspi.bin kept (version-independent, bit-identical).
#   2. wpa_supplicant /sbin/wpa_supplicant : 0.5.7-MSI-1 -> v0.5.11-MSI-1-krack-r2
#      (0.5.11 + Marvell + KRACK + EAPOL-Key fixes). Built MINIMAL ("lean2") with
#      build-wpa-lean2.sh: CONFIG_DRIVER_MARVELL/WEXT/WIRELESS_EXTENSION/CTRL_IFACE
#      + CONFIG_NO_STDOUT_DEBUG, deliberately WITHOUT CONFIG_IEEE8021X_EAPOL.
#      Reason: the SQFS slot is a FIXED MTD partition (0x273000, root=/dev/mtdblock2)
#      and cannot be exceeded; the incompressible new firmware eats the tight
#      headroom, so wpa has to shrink. Enterprise/802.1X is not needed for WPA2-PSK;
#      the KRACK/EAPOL key fixes live in the 4-way handshake (wpa.c) and ARE
#      preserved. Result 124300 B, fits with ~8 KB to spare.
#   3. /bin/pull : nc download tool baked in (connects out to <YOUR-HOST>:9001;
#      the target IP is compiled into pull.c -> change it there).
#   4. Telnet root: telnetd starts 60 s after conwy (S90conwy.sh) + rcS boot log.
#
# DELIBERATELY NOT changed: conwy.app.elf stays BYTE-IDENTICAL to stock
# (sha fd8b1dcb...1d7beb) -> no force-offer / no OTA patch, so the
# SoftwareUpgrades/OTA parse code is original. vivaldi_wifiupgrade is kept
# (part of the OTA/reflash flow: LCD progress "Wi-Fi upgrade").
#
# ---- Inputs (all durable) ---------------------------------------------------
#   $BK/siesta_flow_dump.bin                              stock dump (base)
#   $BK/tools/mksquashfs30                                squashfs 3.0 (kernel driver is 3.1, reads 3.0)
#   re/hardware/assemble.py                               splice SQFS -> image
#   $BK/meta-gcc/wpa_supplicant-lean2   (build-wpa-lean2.sh)
#   $BK/meta-gcc/gspi8686_v9.bin        (9.70.10)
#   $BK/meta-gcc/pull                   (pull.c, META e_machine=95)
#
# ---- Usage ------------------------------------------------------------------
#   DUMP=/path/to/your_dump.bin fakeroot bash re/hardware/build_wlan_image.sh
#   (fakeroot needed for the 201 device nodes + root ownership in the squashfs)
#   Output overridable:  OUT=/path/to/image.bin fakeroot bash build_wlan_image.sh
#   Usually this script is called via build_dfu.sh (the `bin` stage).
#
# ---- Flashing (NOT with dfu-util -D, it aborts here at the status check!) ----
#   python3 -I re/hardware/dnload.py  telnetd_image_v10_wlan.bin   # USB-DFU, ~445 s, PID 0x0158
#   then on the radio "press any key to exit" -> key -> it boots.
#   Roll back via dnload.py with an earlier image or your stock dump.
# =============================================================================
set -e
HERE=$(cd "$(dirname "$0")" && pwd)

# ---- Inputs (override any via env; defaults assume ~/pure-siesta-backup) ------
# Bring your OWN firmware dump + the three swapped artefacts (built by build_dfu.sh
# `components`, which needs the metag toolchain). None of these are in this repo.
BK="${BK:-$HOME/pure-siesta-backup}"            # where your local build deps live
DUMP="${DUMP:-$BK/siesta_flow_dump.bin}"        # YOUR OWN stock DFU dump (the base)
MKSQUASHFS="${MKSQUASHFS:-}"                     # squashfs-tools 3.0 (v3.1/4.x do NOT work)
if [ -z "$MKSQUASHFS" ]; then
    if   [ -x "$HERE/mksquashfs30" ];     then MKSQUASHFS="$HERE/mksquashfs30"
    elif [ -x "$BK/tools/mksquashfs30" ]; then MKSQUASHFS="$BK/tools/mksquashfs30"
    else MKSQUASHFS=$(command -v mksquashfs || true); fi
fi
ASSEMBLE="${ASSEMBLE:-$HERE/assemble.py}"       # splice SQFS back into the dump
MG="${MG:-$BK/meta-gcc}"  # metag build helpers (toolchain)
NEW_WPA="${NEW_WPA:-$MG/wpa_supplicant-lean2}"  # wpa_supplicant 0.5.11 lean2 (META)
NEW_FW="${NEW_FW:-$MG/gspi8686_v9.bin}"         # libertas gspi8686_v9.bin 9.70.10
NEW_PULL="${NEW_PULL:-$MG/pull}"                # nc-pull helper (META, e_machine=95)
OUT="${OUT:-telnetd_image_v10_wlan.bin}"        # output image (cwd by default)

for f in "$DUMP" "$MKSQUASHFS" "$ASSEMBLE" "$NEW_WPA" "$NEW_FW" "$NEW_PULL"; do
    [ -n "$f" ] && [ -f "$f" ] || { echo "MISSING: ${f:-<unset>}  (set the matching env var; see header)"; exit 1; }
done

SQ_OFF=$((0x1241A0)); SQ_SLOT=$((0x273000))   # SQFS slot inside the DFU-linear dump
WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT; cd "$WORK"
echo "work dir: $WORK"

echo "===== 1) carve the SQFS slot out of the STOCK dump ====="
dd if="$DUMP" of=sqfs_in.bin bs=4096 iflag=skip_bytes,count_bytes \
   skip=$SQ_OFF count=$SQ_SLOT status=none

echo "===== 2) unpack the rootfs ====="
unsquashfs -d rootfs sqfs_in.bin >/dev/null
NODES=$(ls -laR rootfs | grep -cE '^[bc]')
echo "device nodes: $NODES (original: 201)"
[ "$NODES" -ge 190 ] || { echo "ERROR: too few nodes - run under fakeroot/root"; exit 1; }
cp rootfs/bin/conwy.app.elf conwy_stock.elf   # keep stock conwy for the unchanged-check

echo "===== 3) telnetd AFTER conwy (60 s delay) in S90conwy.sh ====="
cat >> rootfs/etc/init.d/S90conwy.sh <<'CONWY'

# telnetd 60 s after conwy starts -> safety window (upgrade mode stays reachable).
(sleep 60; /usr/sbin/telnetd) &
CONWY

echo "===== 4) boot-log capture at the top of rcS ====="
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

echo "===== 4b) *** swap WLAN firmware 9.70.10 + wpa_supplicant (lean2) + bake pull *** ====="
echo "  old fw : $(stat -c %s rootfs/lib/firmware/gspi8686.bin) B -> $(stat -c %s "$NEW_FW") B"
echo "  old wpa: $(stat -c %s rootfs/sbin/wpa_supplicant) B -> $(stat -c %s "$NEW_WPA") B"
cp "$NEW_FW"  rootfs/lib/firmware/gspi8686.bin ; chmod 0644 rootfs/lib/firmware/gspi8686.bin
cp "$NEW_WPA" rootfs/sbin/wpa_supplicant        ; chmod 0755 rootfs/sbin/wpa_supplicant
# helper_gspi.bin is version-independent (bit-identical) -> left untouched.
echo "  + bake nc-pull tool -> /bin/pull ($(stat -c %s "$NEW_PULL") B)"
cp "$NEW_PULL" rootfs/bin/pull                   ; chmod 0755 rootfs/bin/pull

echo "===== 4c) verify conwy binary is BYTE-IDENTICAL to stock (no OTA/force patch) ====="
cmp conwy_stock.elf rootfs/bin/conwy.app.elf \
    && echo "  conwy.app.elf UNCHANGED (stock) OK" \
    || { echo "ERROR: conwy changed!"; exit 1; }

echo "===== 5) repack with squashfs 3.0 (zlib, 64K blocks) ====="
"$MKSQUASHFS" rootfs out.sqfs -noappend -b 65536 >/dev/null
python3 -I -c "
d=open('out.sqfs','rb').read(); assert d[:4]==b'hsqs', 'not a squashfs'
assert d[0x1c:0x20]==b'\x03\x00\x00\x00', 'wrong version @0x1c: '+d[0x1c:0x20].hex()
print('ok: squashfs 3:0,', len(d), 'bytes')
"

echo "===== 6) size check + splice into the stock dump ====="
NEW=$(stat -c %s out.sqfs)
echo "new fs $NEW bytes, slot $SQ_SLOT, free $((SQ_SLOT-NEW)), fits: $([ "$NEW" -le $SQ_SLOT ] && echo yes || echo NO)"
[ "$NEW" -le $SQ_SLOT ] || { echo "ERROR: new fs does not fit the slot (MTD partition is fixed!)"; exit 1; }
python3 -I "$ASSEMBLE" "$DUMP" out.sqfs "$OUT"

echo "===== 7) verify contents in the finished image ====="
unsquashfs -lls out.sqfs > lls.txt 2>/dev/null || true
echo "nodes in image:   $(grep -cE '^[bc]' lls.txt) (want 201)"
echo "wpa_supplicant:   $(grep -E ' squashfs-root/sbin/wpa_supplicant$' lls.txt)"
echo "gspi8686.bin:     $(grep -E ' squashfs-root/lib/firmware/gspi8686.bin$' lls.txt)"
echo "pull (baked):     $(grep -E ' squashfs-root/bin/pull$' lls.txt)"
echo "vivaldi (kept):   $(grep -E ' squashfs-root/bin/vivaldi_wifiupgrade.app.elf$' lls.txt)"
echo "S90conwy telnetd: $(grep -c telnetd rootfs/etc/init.d/S90conwy.sh) line(s)"
echo "conwy sha (img):  $(sha256sum conwy_stock.elf | cut -d' ' -f1)"
echo; echo "DONE -> $OUT"; sha256sum "$OUT"; stat -c '%s bytes' "$OUT"
