/*
 * force_offer.s -- Meta (META 1.2) assembly patch for conwy.app.elf.
 *
 * Purpose: force the firmware to offer a (fake) "2.53.1.66" WLAN upgrade,
 * bypassing the device's broken SoftwareUpgrades parse. This is the interim
 * bridge that proves the rest of the OTA chain (UI prompt + download trigger)
 * works; see ../../FIRMWARE-RE-NOTES.md ("the radio CAN be made to offer").
 *
 * It is spliced into the DEVICE build of conwy.app.elf (2 104 456 B) over the
 * upgrade handler's body, starting at vaddr 0x100b70f8 (fileoff 0xb20f8) --
 * right after the prologue has saved result (D1.7) and ctx ([A0StP-8]) and
 * before the original decode/reparse/field-parse (which this patch replaces).
 *
 * At the splice point the frame is already set up: the 480-byte local
 * "advertised upgrade" struct lives at A0StP-488, ctx at [A0StP-8].
 *
 * External targets (resolved by force_dev.ld to absolute device vaddrs):
 *   zero_init = 0x100b841c  488-byte struct zero-init (the handler's own)
 *   decision  = 0x100b8834  version decision: offer iff advertised is valid and
 *                           strictly newer than current (links node + count++)
 *   epilog    = 0x100b7304  the handler's return epilogue (restores + MOV PC)
 *
 * Advertised version-array layout inside the local struct (what `decision`
 * reads): [+4..+0x1c] = comp0..comp6, [+0x20] = valid flag (must be != 0).
 * current = *(ctx+0x1d98) = 0x101b0aa0, whose [+0xc] holds the live version
 * [2,53,1,65,0,0,5,1]; advertising 2.53.1.66 makes both predicates pass.
 */
.text
.global _start
_start:
    /* zero the 480-byte local advertised struct (A0StP-488) */
    MOV   D1Ar1,A0StP
    ADD   D1Ar1,D1Ar1,#-488
    CALLR D1RtP,zero_init

    /* write version array 2.53.1.66.0.0.5 + valid=1 directly into the struct */
    MOV   D1Ar1,A0StP
    ADD   D1Ar1,D1Ar1,#-488
    MOV   D0Re0,#2
    SETD  [D1Ar1+#4],D0Re0      /* comp0 = 2  */
    MOV   D0Re0,#53
    SETD  [D1Ar1+#8],D0Re0      /* comp1 = 53 */
    MOV   D0Re0,#1
    SETD  [D1Ar1+#12],D0Re0     /* comp2 = 1  */
    MOV   D0Re0,#66
    SETD  [D1Ar1+#16],D0Re0     /* comp3 = 66 (> current 65 -> "newer") */
    MOV   D0Re0,#0
    SETD  [D1Ar1+#20],D0Re0     /* comp4 = 0  */
    SETD  [D1Ar1+#24],D0Re0     /* comp5 = 0  */
    MOV   D0Re0,#5
    SETD  [D1Ar1+#28],D0Re0     /* comp6 = 5  */
    MOV   D0Re0,#1
    SETD  [D1Ar1+#32],D0Re0     /* valid flag = 1 (offset +0x20) */

    /* decision(current = *(ctx+0x1d98), adv = &local) */
    GETD  D0Ar6,[A0StP+#-8]     /* ctx */
    MOV   D0Ar2,A0StP
    MOV   D0FrT,D0Ar6
    ADD   D0FrT,D0FrT,#0x1d98
    GETD  D1Ar1,[D0FrT]         /* current */
    ADD   D0Ar2,D0Ar2,#-488     /* &local (advertised) */
    CALLR D1RtP,decision
    CMP   D0Re0,#0
    BEQ   .Lskip
    GETD  D0FrT,[D1.7+#4]       /* on offer: result.count++ (D1.7 = result) */
    ADD   D0FrT,D0FrT,#1
    SETD  [D1.7+#4],D0FrT
.Lskip:
    B     epilog
