// The kernel's own page tables, finished before the first instruction runs. After that only
// stacks change in them: `map_stack` adds one, and `unmap_stack` takes it away. A table stays.

.macro table_at name
    .quad \name - {DIRECT} + {TABLE}
.endm

// What `cpu.rs` names, and the linker script.
.global kernel_root, stacks_2, no_user, code_blocks
.set code_blocks, {CODE_BLOCKS}

.section .tables, "aw"
.balign 4096
kernel_root:
    table_at direct_1
    table_at stacks_1
    .fill 510, 8, 0

// The direct window: each GiB of guest memory at DIRECT plus its address. RAM starts at 4 GiB, so
// what is below it is only devices.
direct_1:
    .set at, 0
    .rept 4
    .quad at + {DEVICE_BLOCK}
    .set at, at + (1 << 30)
    .endr
    table_at kernel_2
    .set at, at + (1 << 30)
    .rept 507
    .quad at + {DATA_BLOCK}
    .set at, at + (1 << 30)
    .endr
// The first GiB of RAM, where the kernel file is. Only its code runs, and nothing writes there.
kernel_2:
    .set at, {RAM}
    .rept {CODE_BLOCKS}
    .quad at + {CODE_BLOCK}
    .set at, at + (2 << 20)
    .endr
    .rept 512 - {CODE_BLOCKS}
    .quad at + {DATA_BLOCK}
    .set at, at + (2 << 20)
    .endr

stacks_1:
    table_at stacks_2
    .fill 511, 8, 0
stacks_2:
    table_at cpu_stacks_3
    .fill 511, 8, 0
// Each CPU's place, from the bottom: nothing, its trap stack, nothing, the stack it starts on.
cpu_stacks_3:
    .set at, 0
    .rept 64
    .quad 0
    .rept 2
    .quad cpu_stacks + at - {DIRECT} + {STACK_PAGE}
    .set at, at + 4096
    .endr
    .quad 0
    .rept 4
    .quad cpu_stacks + at - {DIRECT} + {STACK_PAGE}
    .set at, at + 4096
    .endr
    .endr

.section .bss, "aw", @nobits
.balign 4096
// What programs' addresses mean while no program's space is active: nothing.
no_user:
    .skip 4096
cpu_stacks:
    .skip 64 * 6 * 4096
.text
