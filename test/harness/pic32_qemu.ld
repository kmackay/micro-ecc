/* Linker script for running PIC32M (XC32) programs under qemu-mipsel user mode. */
ENTRY(__start)
SECTIONS
{
  . = 0x00400000;
  .text : { *(.text.__start) *(.text*) *(.init) *(.fini) }
  .rodata : { *(.rodata*) }
  . = ALIGN(0x10000) + (. & 0xffff);
  .data : { *(.data*) }
  _gp = ALIGN(16) + 0x7ff0;
  .sdata : { *(.sdata*) *(.lit8) *(.lit4) }
  .sbss : { *(.sbss*) *(.scommon) }
  .bss : { *(.bss*) *(COMMON) }
  _end = .;
  /DISCARD/ : { *(.__vector_offset_*) *(.vector_*) *(.config_*) }
}
