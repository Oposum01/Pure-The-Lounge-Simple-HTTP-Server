#!/bin/bash
# =============================================================================
# build_dfu.sh — builds the flashable OTA firmware image for the PURE Siesta Flow
# as a .dfu (telnetd_image_v10_wlan.dfu), including all components.
# =============================================================================
# Pipeline (3 stages):
#
#   components ──> bin ──> dfu
#
#   1) components : build/fetch the three swapped-in artefacts
#        - WLAN firmware   gspi8686_v9.bin  9.70.10  (linux-firmware/libertas)
#        - wpa_supplicant  0.5.11 "lean2"  (+ Marvell + KRACK + EAPOL-Key fix)
#        - /bin/pull       nc download tool (META binary)
#   2) bin        : produces telnetd_image_v10_wlan.bin (calls build_wlan_image.sh,
#                   replaces ONLY the SQFS slot; loader/kernel/NVS byte-identical)
#   3) dfu        : appends the 16-byte DFU suffix -> telnetd_image_v10_wlan.dfu
#                   (stock format: VID 0x149A, PID 0x0158, bcdDFU 0x0100,
#                    dwCRC = ~zlib.crc32, dfu-util convention; verified against
#                    the stock .dfu)
#
# ---- What's inside (v10, changes vs stock) ----------------------------------
#   1. WLAN firmware  /lib/firmware/gspi8686.bin : 9.70.3.p24 -> 9.70.10
#      Source: linux-firmware libertas/gspi8686_v9.bin (126652 B)
#      sha256 bc2e8c1d2a5ca6e8de7316d237d26f6757c66315c6fed80b274d481a1b599f70
#      helper_gspi.bin is left unchanged (version-independent).
#   2. wpa_supplicant /sbin/wpa_supplicant : 0.5.7-MSI-1 -> 0.5.11-MSI-1-krack-r2
#      = wpa_supplicant 0.5.11 + 3 patches (meta-gcc/../):
#        - wpa_supplicant-0.5.11-1-marvell.patch  (Marvell driver)
#        - wpa_supplicant-0.5.11-2-krack.patch    (KRACK: 4-way/group key)
#        - wpa_supplicant-0.5.11-3-eapol.patch    (EAPOL-Key, CVE-2018-14526 etc.)
#      Build "lean2": CONFIG_DRIVER_MARVELL/WEXT/WIRELESS_EXTENSION/CTRL_IFACE
#      + CONFIG_NO_STDOUT_DEBUG, deliberately WITHOUT CONFIG_IEEE8021X_EAPOL
#      (enterprise/802.1X). Reason: the SQFS slot is a FIXED MTD partition
#      (0x273000) and the incompressible new firmware eats the headroom -> wpa
#      has to shrink. WPA2-PSK needs no 802.1X; the KRACK/EAPOL fixes live in the
#      4-way handshake (wpa.c) and are preserved. Result 124300 B (~8 KB spare).
#   3. /bin/pull  : nc download tool (connects out to <YOUR-HOST>:9001; IP in pull.c).
#   4. Telnet root: telnetd starts 60 s after conwy (S90conwy.sh) + rcS boot log.
#   NOT changed: conwy.app.elf byte-identical to stock (no OTA/force patch);
#                vivaldi_wifiupgrade.app.elf kept (part of the OTA reflash flow).
#
# ---- Prerequisites ----------------------------------------------------------
#   * metag toolchain in ~/metag-gcc/bin  (metag-unknown-linux-uclibc-gcc)
#   * fakeroot (for the 201 device nodes + root ownership in the squashfs)
#   * curl, python3, unsquashfs
#   * $BK/rootfs = unpacked stock rootfs (to link against the radio libs)
#   * $BK/siesta_flow_dump.bin = stock dump (base), $BK/tools/mksquashfs30
#
# ---- Usage ------------------------------------------------------------------
#   bash build_dfu.sh [all|components|bin|dfu|full]
#       all   (default) = bin + dfu  (uses the already-built components)
#       full           = components + bin + dfu  (everything from sources)
#       components     = rebuild only the 3 artefacts (wpa/fw/pull)
#       bin            = only telnetd_image_v10_wlan.bin (under fakeroot)
#       dfu            = only wrap the .dfu from an existing .bin
#   Overridable:  BIN=/path/image.bin DFU=/path/image.dfu bash build_dfu.sh ...
#
# ---- OTA flash (after building) ---------------------------------------------
#   Server (e.g. on a Pi):  python3 pure_lounge_server.py --advertise-upgrade \
#       --upgrade-url http://radio.thelounge.com/firmware/update.dfu \
#       --upgrade-image /path/to/telnetd_image_v10_wlan.dfu
#   Radio: WLAN upgrade menu -> offer -> OK -> downloads the .dfu, CRC-checks, flashes.
#   (The 600 s socket timeout in the server is required: the radio downloads slowly.)
#   NOTE: after a successful flash, restart the server WITHOUT --advertise-upgrade,
#   or it keeps offering the update (a flash does not change the reported version).
#
# ---- USB-DFU recovery (if needed) -------------------------------------------
#   python3 -I re/hardware/dnload.py  <image.bin>   # NOT dfu-util -D (aborts at the status check)
#   Roll back via dnload.py with an earlier image or your stock dump.
# =============================================================================
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)

# ---- Paths (override any via env; defaults assume ~/pure-siesta-backup) -------
BK="${BK:-$HOME/pure-siesta-backup}"                 # where your local build deps live
MG="${MG:-$BK/meta-gcc}"  # metag build helpers (toolchain)
ROOTFS="${ROOTFS:-$BK/rootfs}"                       # unpacked stock rootfs (to link against)
METAG="${METAG:-$HOME/metag-gcc/bin}"                # metag-unknown-linux-uclibc-* toolchain
DUMP="${DUMP:-$BK/siesta_flow_dump.bin}"             # YOUR OWN stock dump (base, needed by `bin`)

BIN="${BIN:-telnetd_image_v10_wlan.bin}"             # output .bin (cwd by default)
DFU="${DFU:-${BIN%.bin}.dfu}"

# swapped-in artefacts (stage 1)
WPA=$MG/wpa_supplicant-lean2
FW=$MG/gspi8686_v9.bin
PULL=$MG/pull

# linux-firmware libertas gspi8686_v9.bin (9.70.10)
FW_URL="https://git.kernel.org/pub/scm/linux/kernel/git/firmware/linux-firmware.git/plain/libertas/gspi8686_v9.bin"
FW_SHA=bc2e8c1d2a5ca6e8de7316d237d26f6757c66315c6fed80b274d481a1b599f70

say() { printf '\n==== %s ====\n' "$*"; }

build_components() {
    say "STAGE components: wpa 0.5.11-lean2 + WLAN fw 9.70.10 + pull"
    export PATH="$METAG:$PATH"
    command -v metag-unknown-linux-uclibc-gcc >/dev/null \
        || { echo "ERROR: metag toolchain not in PATH ($METAG)"; exit 1; }
    [ -d "$ROOTFS/lib" ] || { echo "ERROR: $ROOTFS missing (stock rootfs to link against)"; exit 1; }

    say "1/3 WLAN firmware gspi8686_v9.bin (linux-firmware libertas)"
    if [ ! -f "$FW" ]; then
        echo "  download: $FW_URL"
        curl -fsSL -o "$FW" "$FW_URL"
    else
        echo "  already present: $FW"
    fi
    echo "$FW_SHA  $FW" | sha256sum -c -

    say "2/3 wpa_supplicant 0.5.11 lean2 (+marvell +krack +eapol)"
    ( cd "$MG" && ./build-wpa-lean2.sh "$ROOTFS" "$WPA" )

    say "3/3 pull (nc download tool, META e_machine=95)"
    ( cd "$MG" && ./link.sh "$ROOTFS" "$PULL" pull.c )

    echo "components done:"
    for f in "$FW" "$WPA" "$PULL"; do printf '  %10d  %s\n' "$(stat -c %s "$f")" "$f"; done
}

build_bin() {
    say "STAGE bin: telnetd_image_v10_wlan.bin (SQFS swap, fakeroot)"
    for f in "$WPA" "$FW" "$PULL"; do
        [ -f "$f" ] || { echo "ERROR: component missing: $f  (-> bash $0 components)"; exit 1; }
    done
    command -v fakeroot >/dev/null || { echo "ERROR: fakeroot is required"; exit 1; }
    OUT="$BIN" DUMP="$DUMP" BK="$BK" MG="$MG" fakeroot bash "$HERE/build_wlan_image.sh"
}

build_dfu() {
    say "STAGE dfu: append 16-byte DFU suffix -> $DFU"
    [ -f "$BIN" ] || { echo "ERROR: $BIN missing  (-> bash $0 bin)"; exit 1; }
    python3 -I - "$BIN" "$DFU" <<'PY'
import sys, zlib, struct
raw = open(sys.argv[1], "rb").read()
# Stock DFU suffix: bcdDevice=0x0000 idProduct=0x0158 idVendor=0x149a bcdDFU=0x0100
# + "UFD" + bLength(16); dwCRC = ~zlib.crc32 (dfu-util convention, verified vs stock).
suf12 = struct.pack("<HHHH", 0x0000, 0x0158, 0x149a, 0x0100) + b"UFD" + bytes([0x10])
crc = zlib.crc32(raw + suf12) ^ 0xffffffff
open(sys.argv[2], "wb").write(raw + suf12 + struct.pack("<I", crc))
print("  raw %d B  ->  dfu %d B  (crc=0x%08x)" % (len(raw), len(raw) + 16, crc))
PY
    echo "  sha256: $(sha256sum "$DFU" | cut -d' ' -f1)"
    echo "DONE -> $DFU"
}

case "${1:-all}" in
    components) build_components ;;
    bin)        build_bin ;;
    dfu)        build_dfu ;;
    all)        build_bin; build_dfu ;;
    full)       build_components; build_bin; build_dfu ;;
    *) echo "usage: bash $0 [all|components|bin|dfu|full]"; exit 1 ;;
esac
