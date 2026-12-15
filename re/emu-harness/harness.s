    .section .harness,"ax"
    .global _start
_start:
    SUB     A0StP,A0StP,#0x100
    ADD     A0FrP,A0StP,#0
    MOV     D1Re0,#64
    MOV     D1Ar1,#1
    MOVT    D0Ar2,#0x10a1
    ADD     D0Ar2,D0Ar2,#0x0500
    MOV     D1Ar3,#1
    SWITCH  #0x440001
    MOVT    A1.2,#0x10a2          /* bump allocator cursor = heap 0x10a20000 */
    ADD     A1.2,A1.2,#0x0

    /* memcpy GOT 0x101f6db4 -> my_memcpy @0x10a00200 */
    MOVT    D0.5,#0x101f
    ADD     D0.5,D0.5,#0x6db4
    MOVT    D1.5,#0x10a0
    ADD     D1.5,D1.5,#0x0200
    SETD    [D0.5],D1.5

    MOVT    D1Ar1,#0x10a2
    ADD     D1Ar1,D1Ar1,#0x0000
    MOVT    D0Ar2,#0x10a1
    ADD     D0Ar2,D0Ar2,#0x0100
    MOVT    D1Ar3,#0x10a1
    ADD     D1Ar3,D1Ar3,#0x0200
    MOVT    D0Ar4,#0x10a1
    ADD     D0Ar4,D0Ar4,#0x0300
    MOVT    D1Ar5,#0x10a1
    ADD     D1Ar5,D1Ar5,#0x0400
    MOV     D0Ar6,#0
    MOVT    D1RtP,#0x10a0
    ADD     D1RtP,D1RtP,#after_call
    MOVT    A0.3,#0x100a
    JUMP    A0.3,#0x8f00
after_call:
    MOV     D1Re0,#64
    MOV     D1Ar1,#1
    MOVT    D0Ar2,#0x10a1
    ADD     D0Ar2,D0Ar2,#0x0100
    MOV     D1Ar3,#32
    SWITCH  #0x440001
    /* dump keylen */
    MOV     D1Re0,#64
    MOV     D1Ar1,#1
    MOVT    D0Ar2,#0x10a1
    ADD     D0Ar2,D0Ar2,#0x0200
    MOV     D1Ar3,#4
    SWITCH  #0x440001
    /* dump out2(8) */
    MOV     D1Re0,#64
    MOV     D1Ar1,#1
    MOVT    D0Ar2,#0x10a1
    ADD     D0Ar2,D0Ar2,#0x0300
    MOV     D1Ar3,#8
    SWITCH  #0x440001
    /* dump out2len */
    MOV     D1Re0,#64
    MOV     D1Ar1,#1
    MOVT    D0Ar2,#0x10a1
    ADD     D0Ar2,D0Ar2,#0x0400
    MOV     D1Ar3,#4
    SWITCH  #0x440001
    MOV     D1Re0,#93
    MOV     D1Ar1,#0
    SWITCH  #0x440001
    .org 0x100
my_alloc:                     /* 0x1009191c jumps here; D1Ar1=size -> D0Re0=ptr */
    MOV     D0Re0,A1.2
    ADD     A1.2,A1.2,D1Ar1
    ADD     A1.2,A1.2,#16
    MOV     PC,D1RtP
    .org 0x200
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
serial:     .ascii "REDACTED-SERIAL"
            .byte 0
    .org 0x0100
keybuf:     .space 64,0
    .org 0x0200
keylen:     .long 0
    .org 0x0300
out2:       .space 16,0
    .org 0x0400
out2len:    .long 0
    .org 0x0500
mk: .byte 0x48
