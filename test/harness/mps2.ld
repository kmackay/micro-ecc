MEMORY {
  FLASH (rx) : ORIGIN = 0x00000000, LENGTH = 4M
  RAM (rwx)  : ORIGIN = 0x20000000, LENGTH = 4M
}
__StackTop = ORIGIN(RAM) + LENGTH(RAM);
ENTRY(Reset_Handler)
SECTIONS {
  .text : {
    KEEP(*(.isr_vector))
    *(.text*)
    *(.rodata*)
  } > FLASH
  .ARM.exidx : { *(.ARM.exidx*) } > FLASH
  __etext = ALIGN(4);
  .data : AT (__etext) {
    __data_start__ = .;
    *(.data*)
    __data_end__ = .;
  } > RAM
  .bss : {
    __bss_start__ = .;
    *(.bss*)
    *(COMMON)
    __bss_end__ = .;
  } > RAM
  end = .;
  _end = .;
}
__end__ = .;
