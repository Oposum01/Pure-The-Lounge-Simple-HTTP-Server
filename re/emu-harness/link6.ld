ENTRY(_start)
SECTIONS
{
  . = 0x10005000; .conwy_text : { *(.conwy_text) }
  . = 0x101838f8; .conwy_data : { *(.conwy_data) }
  . = 0x101f70e8; .conwy_bss (NOLOAD) : { . = 0x34ab68; }
  . = 0x10a00000; .harness : { *(.harness) }
  . = 0x10a10000; .memory : { *(.memory) }
  . = 0x10a20000; .heap (NOLOAD) : { . = 0x20000; }
}
