/* Text and constants in the first 2 MiB block (read and execute, both
   privilege levels); data in the second (read and write, never execute). */
ENTRY(start)
SECTIONS {
  . = 0x40000000;
  .text : { KEEP(*(.text.start)) *(.text .text.*) *(.rodata .rodata.*) }
  . = 0x40200000;
  .data : { *(.data .data.*) *(.got .got.*) *(.bss .bss.*) *(COMMON) }
  /DISCARD/ : { *(.eh_frame*) *(.comment*) *(.note*) }
}
