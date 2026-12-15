/*
 * force_dev.ld -- linker script for force_offer.s against the DEVICE build of
 * conwy.app.elf (2 104 456 B). Places .text at the splice vaddr and resolves
 * the external call targets to their absolute device vaddrs. (Using absolute
 * symbols this way avoids metag-as "target out of range" on CALLR.)
 */
SECTIONS {
  . = 0x100b70f8;           /* splice point (fileoff 0xb20f8) */
  zero_init = 0x100b841c;   /* 488-byte struct zero-init */
  decision  = 0x100b8834;   /* version decision */
  epilog    = 0x100b7304;   /* handler return epilogue */
  .text : { *(.text) }
}
