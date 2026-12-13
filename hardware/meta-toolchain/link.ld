/*
 * Linker script for freestanding Meta binaries that run on the Siesta Flow.
 *
 * The image is wrapped into a minimal ELF by wrap_elf.py, which places an
 * 84-byte prefix (52-byte ELF header + one 32-byte program header) in front of
 * the linked code at load vaddr 0x10000000. So the code itself must be linked
 * to start at 0x10000000 + 84 = 0x10000054.
 *
 * `_buf` marks the first byte past .text/.data; wrap_elf.py maps extra,
 * zero-filled (.bss-like) space there by setting p_memsz > p_filesz, giving the
 * program a writable scratch buffer without bloating the file. Reference it
 * from asm as a normal symbol (e.g. a read() destination).
 */
SECTIONS
{
  . = 0x10000054;
  .text : { *(.text) }
  .data : { *(.data) }
  _buf = . ;
}
