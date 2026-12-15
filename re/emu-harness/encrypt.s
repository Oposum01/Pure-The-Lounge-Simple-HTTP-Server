    .section .harness,"ax"
    .global _start
/* Call the device's Blowfish credential primitives directly:
     0x1012019c  Blowfish_Init(ctx, key, keylen, flag=1)
     0x10120294  padded_len(ctx, len)
     0x10120304  encrypt(ctx, src, srclen, dst, dstlen)
   Prints the 16-byte ciphertext of `plain` under the recovered key so it can
   be compared with lounge_crypto.Blowfish. */
_start:
    SUB     A0StP,A0StP,#0x100
    ADD     A0FrP,A0StP,#0
    MOVT    A1.2,#0x10a3            /* bump-allocator cursor */

    /* patch memcpy GOT slot 0x101f6db4 -> my_memcpy @0x10a00180 */
    MOVT    D0.5,#0x101f
    ADD     D0.5,D0.5,#0x6db4
    MOVT    D1.5,#0x10a0
    ADD     D1.5,D1.5,#0x0180
    SETD    [D0.5],D1.5

    /* Blowfish_Init(ctx=0x10a20000, key=0x10a10200, keylen=32, flag=1) */
    MOVT    D1Ar1,#0x10a2
    ADD     D1Ar1,D1Ar1,#0x0000
    MOVT    D0Ar2,#0x10a1
    ADD     D0Ar2,D0Ar2,#0x0200
    MOV     D1Ar3,#32
    MOVT    D0Ar4,#0x10a3
    ADD     D0Ar4,D0Ar4,#0x0000     /* scratch buffer for key-schedule */
    MOV     D1Ar5,#1
    MOVT    D1RtP,#0x10a0
    ADD     D1RtP,D1RtP,#ret1
    MOVT    A0.3,#0x1012
    JUMP    A0.3,#0x019c
ret1:
    /* padded_len(ctx, 16) -> D0Re0 (expect 16) */
    MOVT    D1Ar1,#0x10a2
    ADD     D1Ar1,D1Ar1,#0x0000
    MOV     D0Ar2,#16
    MOVT    D1RtP,#0x10a0
    ADD     D1RtP,D1RtP,#ret2
    MOVT    A0.3,#0x1012
    JUMP    A0.3,#0x0294
ret2:
    /* encrypt(ctx, src=plain, 16, dst=out, 16) */
    MOVT    D1Ar1,#0x10a2
    ADD     D1Ar1,D1Ar1,#0x0000
    MOVT    D0Ar2,#0x10a1
    ADD     D0Ar2,D0Ar2,#0x0000
    MOV     D1Ar3,#16
    MOVT    D0Ar4,#0x10a1
    ADD     D0Ar4,D0Ar4,#0x0100
    MOV     D1Ar5,#16
    MOVT    D1RtP,#0x10a0
    ADD     D1RtP,D1RtP,#ret3
    MOVT    A0.3,#0x1012
    JUMP    A0.3,#0x0304
ret3:
    MOV     D1Re0,#64
    MOV     D1Ar1,#1
    MOVT    D0Ar2,#0x10a1
    ADD     D0Ar2,D0Ar2,#0x0100
    MOV     D1Ar3,#16
    SWITCH  #0x440001
    MOV     D1Re0,#93
    MOV     D1Ar1,#0
    SWITCH  #0x440001

    .org 0x0140
my_alloc:
    MOV     D0Re0,A1.2
    ADD     A1.2,A1.2,D1Ar1
    ADD     A1.2,A1.2,#32
    MOV     PC,D1RtP
    .org 0x0180
my_memcpy:
    MOV     D0Re0,D1Ar1
1:  CMP     D1Ar3,#0
    BEQ     2f
    GETB    D0.5,[D0Ar2]
    SETB    [D1Ar1],D0.5
    ADD     D0Ar2,D0Ar2,#1
    ADD     D1Ar1,D1Ar1,#1
    SUB     D1Ar3,D1Ar3,#1
    B       1b
2:  MOV     PC,D1RtP

    .section .memory,"aw"
    .org 0x0000
plain:  .ascii "0123456789abcdef"
    .org 0x0100
out:    .space 32,0
    .org 0x0200
key:    .ascii "super secret key 54321 pure 2007"
