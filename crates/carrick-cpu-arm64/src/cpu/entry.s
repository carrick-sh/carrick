// Which stack is in use says which kind of code runs. A kernel thread runs on its own stack, in
// SP_EL0. An exception always lands on this CPU's trap stack, in SP_EL1, so it has somewhere to go
// even when the thread's stack is full.
//
// The top 16 bytes of the trap stack belong to `enter_user_asm`: where the program's registers go,
// and the kernel stack to return on. An exception from the kernel pushes below them.

.arch_extension lse
.arch_extension pan

// The `.cfi` lines are no code. They say where a function has put what its caller goes on with, for a tool that follows a stack from
// outside. It believes them, so whoever moves the stack pointer here says so there. DWARF's numbers: x0 is 0, and so on, and sp is 31.
// What has none of them ends the stack that such a tool sees. An exception from the kernel is like that: where it came from is in registers
// of the CPU, and nobody outside has those.

// What `cpu.rs` names, and the linker script.
.global start, vectors, enter_user_asm, switch_asm, switched, thread_start
.global copy_in_asm, copy_out_asm, user_load_asm, user_swap_asm, recovery, recovery_end

.section .text.start, "ax"
// Every CPU starts here, with translation on and interrupts masked. x0 = the boot record, x1 = this
// CPU's number.
start:
    .cfi_startproc
    .cfi_undefined 30 // nobody has called it
    ldr x2, ={CPU_STACKS}
    add x2, x2, x1, lsl #{SLOT_SHIFT}
    add x3, x2, #{TRAP_STACK_END}
    sub x3, x3, #16
    msr spsel, #1
    mov sp, x3
    add x2, x2, #{SLOT}
    msr spsel, #0
    mov sp, x2
    mov x29, xzr
    mov x30, xzr
    b {boot}
    .cfi_endproc
.ltorg

.text
.macro vector to
    .balign 128
    b \to
.endm
.balign 2048
vectors:
    // From a kernel thread: a fault, an interrupt.
    vector kernel_fault
    vector kernel_interrupt
    vector dead
    vector dead
    // From an exception handler. Nothing in one may fault, and interrupts are masked.
    vector dead
    vector dead
    vector dead
    vector dead
    // From a program.
    vector user_trap
    vector user_interrupt
    vector dead
    vector dead
    // From a 32-bit program. There are none.
    vector dead
    vector dead
    vector dead
    vector dead

// What a Rust function may change.
.macro save_volatile
    sub sp, sp, #160
    stp x0, x1, [sp]
    stp x2, x3, [sp, #16]
    stp x4, x5, [sp, #32]
    stp x6, x7, [sp, #48]
    stp x8, x9, [sp, #64]
    stp x10, x11, [sp, #80]
    stp x12, x13, [sp, #96]
    stp x14, x15, [sp, #112]
    stp x16, x17, [sp, #128]
    stp x18, x30, [sp, #144]
.endm
.macro restore_volatile
    ldp x2, x3, [sp, #16]
    ldp x4, x5, [sp, #32]
    ldp x6, x7, [sp, #48]
    ldp x8, x9, [sp, #64]
    ldp x10, x11, [sp, #80]
    ldp x12, x13, [sp, #96]
    ldp x14, x15, [sp, #112]
    ldp x16, x17, [sp, #128]
    ldp x18, x30, [sp, #144]
    ldp x0, x1, [sp], #160
.endm

kernel_interrupt:
    save_volatile
    bl {on_interrupt}
    restore_volatile
    eret

// Returns to wherever `on_kernel_fault` says, if it returns.
kernel_fault:
    save_volatile
    mov x0, x29
    bl {on_kernel_fault}
    msr elr_el1, x0
    restore_volatile
    eret

// Whatever went wrong may have used up the trap stack, so start it again.
dead:
    mov x0, x29
    mov x1, sp
    mrs x2, tpidr_el1
    ldr x2, [x2, #{CPU_TRAP_STACK}]
    mov sp, x2
    bl {on_dead}

// [u64; 2] enter_user_asm(x0 = the program's registers), with interrupts masked.
enter_user_asm:
    .cfi_startproc
    sub sp, sp, #96
    .cfi_def_cfa_offset 96
    stp x19, x20, [sp]
    stp x21, x22, [sp, #16]
    stp x23, x24, [sp, #32]
    stp x25, x26, [sp, #48]
    stp x27, x28, [sp, #64]
    stp x29, x30, [sp, #80]
    .cfi_offset 19, -96
    .cfi_offset 20, -88
    .cfi_offset 21, -80
    .cfi_offset 22, -72
    .cfi_offset 23, -64
    .cfi_offset 24, -56
    .cfi_offset 25, -48
    .cfi_offset 26, -40
    .cfi_offset 27, -32
    .cfi_offset 28, -24
    .cfi_offset 29, -16
    .cfi_offset 30, -8
    mov x9, sp
    .cfi_def_cfa 9, 96
    msr spsel, #1
    stp x0, x9, [sp]
    ldp x2, x3, [x0, #{REGS_SP}] // and the program counter
    ldr x4, [x0, #{REGS_FLAGS}]
    ldr x5, ={USER_FLAGS}
    and x4, x4, x5
    msr sp_el0, x2
    msr elr_el1, x3
    msr spsr_el1, x4
    ldp x2, x3, [x0, #16]
    ldp x4, x5, [x0, #32]
    ldp x6, x7, [x0, #48]
    .cfi_endproc // from here on nothing says where the kernel's stack is
    ldp x8, x9, [x0, #64]
    ldp x10, x11, [x0, #80]
    ldp x12, x13, [x0, #96]
    ldp x14, x15, [x0, #112]
    ldp x16, x17, [x0, #128]
    ldp x18, x19, [x0, #144]
    ldp x20, x21, [x0, #160]
    ldp x22, x23, [x0, #176]
    ldp x24, x25, [x0, #192]
    ldp x26, x27, [x0, #208]
    ldp x28, x29, [x0, #224]
    ldr x30, [x0, #240]
    ldp x0, x1, [x0]
    eret

user_trap:
    stp x0, x1, [sp, #-16]!
    ldr x0, [sp, #16]
    stp x2, x3, [x0, #16]
    mrs x2, esr_el1
    mrs x3, far_el1
    b leave_user
// It stays pending, and is taken below like any other in the kernel.
user_interrupt:
    stp x0, x1, [sp, #-16]!
    ldr x0, [sp, #16]
    stp x2, x3, [x0, #16]
    mov x2, #{INTERRUPTED}
    mov x3, xzr
leave_user:
    stp x4, x5, [x0, #32]
    stp x6, x7, [x0, #48]
    stp x8, x9, [x0, #64]
    stp x10, x11, [x0, #80]
    stp x12, x13, [x0, #96]
    stp x14, x15, [x0, #112]
    stp x16, x17, [x0, #128]
    stp x18, x19, [x0, #144]
    stp x20, x21, [x0, #160]
    stp x22, x23, [x0, #176]
    stp x24, x25, [x0, #192]
    stp x26, x27, [x0, #208]
    stp x28, x29, [x0, #224]
    str x30, [x0, #240]
    ldp x4, x5, [sp], #16
    stp x4, x5, [x0]
    mrs x4, sp_el0
    mrs x5, elr_el1
    mrs x6, spsr_el1
    ldr x7, ={USER_FLAGS}
    and x6, x6, x7
    stp x4, x5, [x0, #{REGS_SP}]
    str x6, [x0, #{REGS_FLAGS}]
    ldr x9, [sp, #8]
    msr spsel, #0
    mov sp, x9
    // As `enter_user_asm` left it.
    .cfi_startproc
    .cfi_def_cfa_offset 96
    .cfi_offset 19, -96
    .cfi_offset 20, -88
    .cfi_offset 21, -80
    .cfi_offset 22, -72
    .cfi_offset 23, -64
    .cfi_offset 24, -56
    .cfi_offset 25, -48
    .cfi_offset 26, -40
    .cfi_offset 27, -32
    .cfi_offset 28, -24
    .cfi_offset 29, -16
    .cfi_offset 30, -8
    ldp x19, x20, [sp]
    ldp x21, x22, [sp, #16]
    ldp x23, x24, [sp, #32]
    ldp x25, x26, [sp, #48]
    ldp x27, x28, [sp, #64]
    ldp x29, x30, [sp, #80]
    add sp, sp, #96
    .cfi_def_cfa_offset 0
    .cfi_restore 19
    .cfi_restore 20
    .cfi_restore 21
    .cfi_restore 22
    .cfi_restore 23
    .cfi_restore 24
    .cfi_restore 25
    .cfi_restore 26
    .cfi_restore 27
    .cfi_restore 28
    .cfi_restore 29
    .cfi_restore 30
    mov x0, x2
    mov x1, x3
    msr daifclr, #{MASKS}
    cmn x0, #1 // INTERRUPTED
    b.ne 1f
    isb // the interrupt is taken here, before anyone looks at the pending word
1:  ret
    .cfi_endproc

// switch_asm(x0 = where to save this stack pointer, x1 = the one to load)
switch_asm:
    .cfi_startproc
    sub sp, sp, #96
    .cfi_def_cfa_offset 96
    stp x19, x20, [sp]
    stp x21, x22, [sp, #16]
    stp x23, x24, [sp, #32]
    stp x25, x26, [sp, #48]
    stp x27, x28, [sp, #64]
    stp x29, x30, [sp, #80]
    .cfi_offset 19, -96
    .cfi_offset 20, -88
    .cfi_offset 21, -80
    .cfi_offset 22, -72
    .cfi_offset 23, -64
    .cfi_offset 24, -56
    .cfi_offset 25, -48
    .cfi_offset 26, -40
    .cfi_offset 27, -32
    .cfi_offset 28, -24
    .cfi_offset 29, -16
    .cfi_offset 30, -8
    // Only the CPU that started a flush can wait for it, and this thread may go on elsewhere.
    dsb ish
    mov x9, sp
    mov sp, x1
switched: // here every thread stands that has no CPU
    str x9, [x0]
    ldp x19, x20, [sp]
    ldp x21, x22, [sp, #16]
    ldp x23, x24, [sp, #32]
    ldp x25, x26, [sp, #48]
    ldp x27, x28, [sp, #64]
    ldp x29, x30, [sp, #80]
    add sp, sp, #96
    .cfi_def_cfa_offset 0
    .cfi_restore 19
    .cfi_restore 20
    .cfi_restore 21
    .cfi_restore 22
    .cfi_restore 23
    .cfi_restore 24
    .cfi_restore 25
    .cfi_restore 26
    .cfi_restore 27
    .cfi_restore 28
    .cfi_restore 29
    .cfi_restore 30
    ret
    .cfi_endproc
// Where a new thread's first switch returns to.
thread_start:
    .cfi_startproc
    .cfi_undefined 30
    mov x0, x20
    mov x30, xzr
    br x19
    .cfi_endproc

// How many bytes are left = copy_in_asm(x0 = to, x1 = from the program, x2 = len), and
// copy_out_asm(x0 = to the program, x1 = from, x2 = len). Words are aligned on the program's side.
// So none reaches into a second page, a refused one has moved nothing, and each of the program's
// bytes is read or written once.
//
// Eight words for each turn, as long as there are so many. No instruction that asks for the program's
// own rights moves two. If one is refused, `refused_after_\n` knows how many of its turn have gone before it.
copy_in_asm:
    .cfi_startproc
    cbz x2, copied
    tst x1, #7
    b.ne copy_in_byte
    subs x3, x2, #64
    b.lo 2f
1:
    .irp n, 0, 8, 16, 24, 32, 40, 48, 56
copy_in_\n:
    ldtr x4, [x1, #\n]
    str x4, [x0, #\n]
    .endr
    add x0, x0, #64
    add x1, x1, #64
    mov x2, x3
    subs x3, x3, #64
    b.hs 1b
2:  subs x3, x2, #8
    b.lo 3f
copy_in_word:
    ldtr x4, [x1]
    str x4, [x0], #8
    add x1, x1, #8
    mov x2, x3
    b 2b
3:  cbz x2, copied
copy_in_byte:
    ldtrb w4, [x1]
    strb w4, [x0], #1
    add x1, x1, #1
    sub x2, x2, #1
    b copy_in_asm

copy_out_asm:
    cbz x2, copied
    tst x0, #7
    b.ne 4f
    subs x3, x2, #64
    b.lo 2f
1:  ldp x4, x5, [x1]
    ldp x6, x7, [x1, #16]
    ldp x8, x9, [x1, #32]
    ldp x10, x11, [x1, #48]
copy_out_0:
    sttr x4, [x0]
copy_out_8:
    sttr x5, [x0, #8]
copy_out_16:
    sttr x6, [x0, #16]
copy_out_24:
    sttr x7, [x0, #24]
copy_out_32:
    sttr x8, [x0, #32]
copy_out_40:
    sttr x9, [x0, #40]
copy_out_48:
    sttr x10, [x0, #48]
copy_out_56:
    sttr x11, [x0, #56]
    add x0, x0, #64
    add x1, x1, #64
    mov x2, x3
    subs x3, x3, #64
    b.hs 1b
2:  subs x3, x2, #8
    b.lo 3f
    ldr x4, [x1], #8
copy_out_word:
    sttr x4, [x0]
    add x0, x0, #8
    mov x2, x3
    b 2b
3:  cbz x2, copied
4:  ldrb w4, [x1], #1
copy_out_byte:
    sttrb w4, [x0]
    add x0, x0, #1
    sub x2, x2, #1
    b copy_out_asm
copied:
    mov x0, x2
    ret
.irp n, 0, 8, 16, 24, 32, 40, 48, 56
refused_after_\n:
    sub x0, x2, #\n
    ret
.endr
    .cfi_endproc

// What was at x0, or REFUSED. user_swap_asm puts w2 there if it was w1.
user_load_asm:
    .cfi_startproc
    ldtr w0, [x0]
    dmb ishld
    ret
// No swap checks the program's own rights, so the kernel may touch its pages for one instruction.
user_swap_asm:
    msr pan, #0
user_swap:
    casal w1, w2, [x0]
    msr pan, #1
    mov w0, w1
    ret
user_swap_refused:
    msr pan, #1
refused:
    mov x0, #{REFUSED}
    ret
    .cfi_endproc

.section .rodata, "a"
// The only kernel instructions that may fault, and where each goes on. The words of a turn come first: `cpu.rs` counts on it.
.balign 8
recovery:
    .irp n, 0, 8, 16, 24, 32, 40, 48, 56
    .quad copy_in_\n, refused_after_\n
    .quad copy_out_\n, refused_after_\n
    .endr
    .quad copy_in_word, copied
    .quad copy_in_byte, copied
    .quad copy_out_word, copied
    .quad copy_out_byte, copied
    .quad user_load_asm, refused
    .quad user_swap, user_swap_refused
recovery_end:
.text
