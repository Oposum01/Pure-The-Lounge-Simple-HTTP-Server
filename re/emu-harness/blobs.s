    .section .conwy_text,"a"
    .incbin "seg0.bin"
    .section .conwy_data,"aw"
    .incbin "seg1.bin"
    .section .conwy_bss,"aw"
    .space 0x39ab68
