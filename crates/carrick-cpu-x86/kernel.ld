/* A kernel file for x86-64. RAM starts at 4 GiB, the file goes there, and the kernel sees all of it
   at one fixed distance. Code and constants come first, and nothing can write them. Everything else
   starts at the next boundary, and none of it runs. */
RAM = 0x100000000;
DIRECT = 0xffff800000000000;
CODE = code_blocks * 2M; /* CODE_BLOCKS in src/lib.rs, by way of map.s */
ENTRY(start)
PHDRS {
  code PT_LOAD FLAGS(5);
  data PT_LOAD FLAGS(6);
  note PT_NOTE FLAGS(4);
}
SECTIONS {
  . = DIRECT + RAM;
  .text : AT(ADDR(.text) - DIRECT) { KEEP(*(.text.start)) *(.text .text.*) } :code
  .rodata : AT(ADDR(.rodata) - DIRECT) { *(.rodata .rodata.*) } :code
  .note.carrick : AT(ADDR(.note.carrick) - DIRECT) { KEEP(*(.note.carrick)) } :code :note
  ASSERT(. <= DIRECT + RAM + CODE, "the kernel's code needs more blocks: CODE_BLOCKS")
  . = DIRECT + RAM + CODE;
  .tables : AT(ADDR(.tables) - DIRECT) { KEEP(*(.tables)) } :data
  ASSERT(kernel_root == DIRECT + RAM + CODE, "the note says that the first table is here")
  .data : AT(ADDR(.data) - DIRECT) { *(.data .data.*) *(.got .got.*) } :data
  .bss : AT(ADDR(.bss) - DIRECT) { *(.bss .bss.*) *(COMMON) } :data
  /* The rest is for tools on the host: how to follow a stack, if the file has names, and where the threads are. It's in no segment, so no machine loads it. */
  .eh_frame : { KEEP(*(.eh_frame .eh_frame.*)) } :NONE
  .carrick.threads : { KEEP(*(.carrick.threads)) } :NONE
  /DISCARD/ : { *(.comment*) *(.note.gnu*) }
}
