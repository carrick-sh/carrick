// Which stack is in use says which kind of code runs. A program always enters the kernel on this
// CPU's trap stack, and leaves it at once. A fault or an interrupt in a kernel thread stays on that
// thread's stack. Only what can't happen lands on the trap stack from there, because the thread's
// own may be full.
//
// GS holds this CPU's own data while the kernel runs, and the program's base while it does.

// The `.cfi` lines are no code. They say where a function has put what its caller goes on with, for a tool that follows a stack from
// outside. It believes them, so whoever moves the stack pointer here says so there. DWARF's numbers: rcx is 2, rdx 1, rbx 3, rsi 4, rdi 5,
// rbp 6, rsp 7, and 16 is where to go back to. What has none of them ends the stack that such a tool sees.

// What `cpu.rs` names, and the linker script.
.global start, syscall_entry, traps, enter_user_asm, switch_asm, switched, thread_start
.global copy_user_asm, user_load_asm, user_swap_asm, recovery, recovery_end

.section .text.start, "ax"
// Every CPU starts here, with paging on and interrupts masked. rdi = the boot record, rsi = this
// CPU's number.
start:
    .cfi_startproc
    .cfi_undefined 16 // nobody has called it
    mov rax, rsi
    shl rax, {SLOT_SHIFT}
    movabs rcx, {CPU_STACKS} + {SLOT}
    lea rsp, [rax + rcx]
    xor ebp, ebp
    call {boot}
    .cfi_endproc

.text
// The CPU pushes, from the top: the stack segment, the stack pointer, the flags, the code segment
// and the program counter. Some exceptions add an error, and the others get a zero here. Then comes
// the exception's number.
.balign 16
traps:
    .set n, 0
    .rept 256
    .balign 16
    .cfi_startproc simple
    .cfi_signal_frame
    .cfi_offset 16, -40
    .cfi_offset 7, -16
    .if !(n == 8 || (n >= 10 && n <= 14) || n == 17 || n == 21)
    .cfi_def_cfa 7, 40 // right above all that the CPU has pushed
    push 0
    .cfi_adjust_cfa_offset 8
    .else
    .cfi_def_cfa 7, 48
    .endif
    push n
    .cfi_adjust_cfa_offset 8
    jmp trap
    .cfi_endproc
    .set n, n + 1
    .endr

trap:
    .cfi_startproc simple
    .cfi_signal_frame
    .cfi_def_cfa 7, 56
    .cfi_offset 16, -40
    .cfi_offset 7, -16
    cld
    clac
    test byte ptr [rsp + 24], 3 // the code segment says who was running
    jz kernel_trap
    swapgs
    .cfi_endproc
leave_user:
    .cfi_startproc
    .cfi_undefined 16 // a program was running, and nobody in the kernel has called this
    push rax
    mov rax, gs:[{CPU_REGS}]
    mov [rax + 8], rcx
    mov [rax + 16], rdx
    mov [rax + 24], rbx
    mov [rax + 32], rbp
    mov [rax + 40], rsi
    mov [rax + 48], rdi
    mov [rax + 56], r8
    mov [rax + 64], r9
    mov [rax + 72], r10
    mov [rax + 80], r11
    mov [rax + 88], r12
    mov [rax + 96], r13
    mov [rax + 104], r14
    mov [rax + 112], r15
    pop qword ptr [rax]
    pop rcx // the cause
    pop rdx // the error
    pop qword ptr [rax + {REGS_RIP}]
    pop rsi
    pop qword ptr [rax + {REGS_RFLAGS}]
    pop qword ptr [rax + {REGS_RSP}]
    mov rsp, gs:[{CPU_KERNEL_SP}]
    .cfi_endproc
    // As `enter_user_asm` left it.
    .cfi_startproc
    .cfi_def_cfa_offset 56
    .cfi_offset 3, -16
    .cfi_offset 6, -24
    .cfi_offset 12, -32
    .cfi_offset 13, -40
    .cfi_offset 14, -48
    .cfi_offset 15, -56
    pop r15
    .cfi_adjust_cfa_offset -8
    .cfi_restore 15
    pop r14
    .cfi_adjust_cfa_offset -8
    .cfi_restore 14
    pop r13
    .cfi_adjust_cfa_offset -8
    .cfi_restore 13
    pop r12
    .cfi_adjust_cfa_offset -8
    .cfi_restore 12
    pop rbp
    .cfi_adjust_cfa_offset -8
    .cfi_restore 6
    pop rbx
    .cfi_adjust_cfa_offset -8
    .cfi_restore 3
    mov rax, rcx
    ret
    .cfi_endproc

// The SYSCALL instruction leaves the program's stack in place, and what to go back to in rcx and
// r11. From here on it looks like any other exception.
syscall_entry:
    .cfi_startproc
    .cfi_undefined 16 // as for `leave_user`
    swapgs
    mov gs:[{CPU_PROGRAM_SP}], rsp
    mov rsp, gs:[{CPU_TRAP_STACK}]
    push {USER_DATA}
    push qword ptr gs:[{CPU_PROGRAM_SP}]
    push r11
    push {USER_CODE}
    push rcx
    push 0
    push {SYSCALL}
    jmp leave_user
    .cfi_endproc

// (cause, error) = enter_user_asm(rdi = the program's registers, rsi = its flags), with interrupts
// masked. They still are when it returns.
enter_user_asm:
    .cfi_startproc
    push rbx
    .cfi_adjust_cfa_offset 8
    .cfi_offset 3, -16
    push rbp
    .cfi_adjust_cfa_offset 8
    .cfi_offset 6, -24
    push r12
    .cfi_adjust_cfa_offset 8
    .cfi_offset 12, -32
    push r13
    .cfi_adjust_cfa_offset 8
    .cfi_offset 13, -40
    push r14
    .cfi_adjust_cfa_offset 8
    .cfi_offset 14, -48
    push r15
    .cfi_adjust_cfa_offset 8
    .cfi_offset 15, -56
    mov gs:[{CPU_KERNEL_SP}], rsp
    mov gs:[{CPU_REGS}], rdi
    push {USER_DATA}
    .cfi_adjust_cfa_offset 8
    push qword ptr [rdi + {REGS_RSP}]
    .cfi_adjust_cfa_offset 8
    push rsi
    .cfi_adjust_cfa_offset 8
    push {USER_CODE}
    .cfi_adjust_cfa_offset 8
    push qword ptr [rdi + {REGS_RIP}]
    .cfi_adjust_cfa_offset 8
    mov rax, [rdi]
    mov rcx, [rdi + 8]
    mov rdx, [rdi + 16]
    mov rbx, [rdi + 24]
    mov rbp, [rdi + 32]
    mov rsi, [rdi + 40]
    mov r8, [rdi + 56]
    mov r9, [rdi + 64]
    mov r10, [rdi + 72]
    mov r11, [rdi + 80]
    mov r12, [rdi + 88]
    mov r13, [rdi + 96]
    mov r14, [rdi + 104]
    mov r15, [rdi + 112]
    mov rdi, [rdi + 48]
    swapgs
    iretq
    .cfi_endproc

// Saves what a Rust function may change. `on_kernel_trap` may move the program counter.
kernel_trap:
    .cfi_startproc simple
    .cfi_signal_frame
    .cfi_def_cfa 7, 56 // right above all that the CPU has pushed
    .cfi_offset 16, -40
    .cfi_offset 7, -16
    push rax
    .cfi_adjust_cfa_offset 8
    .cfi_offset 0, -64
    push rcx
    .cfi_adjust_cfa_offset 8
    .cfi_offset 2, -72
    push rdx
    .cfi_adjust_cfa_offset 8
    .cfi_offset 1, -80
    push rsi
    .cfi_adjust_cfa_offset 8
    .cfi_offset 4, -88
    push rdi
    .cfi_adjust_cfa_offset 8
    .cfi_offset 5, -96
    push r8
    .cfi_adjust_cfa_offset 8
    .cfi_offset 8, -104
    push r9
    .cfi_adjust_cfa_offset 8
    .cfi_offset 9, -112
    push r10
    .cfi_adjust_cfa_offset 8
    .cfi_offset 10, -120
    push r11
    .cfi_adjust_cfa_offset 8
    .cfi_offset 11, -128
    mov rdi, rsp
    mov rsi, rbp
    call {on_kernel_trap}
    pop r11
    .cfi_adjust_cfa_offset -8
    .cfi_same_value 11
    pop r10
    .cfi_adjust_cfa_offset -8
    .cfi_same_value 10
    pop r9
    .cfi_adjust_cfa_offset -8
    .cfi_same_value 9
    pop r8
    .cfi_adjust_cfa_offset -8
    .cfi_same_value 8
    pop rdi
    .cfi_adjust_cfa_offset -8
    .cfi_same_value 5
    pop rsi
    .cfi_adjust_cfa_offset -8
    .cfi_same_value 4
    pop rdx
    .cfi_adjust_cfa_offset -8
    .cfi_same_value 1
    pop rcx
    .cfi_adjust_cfa_offset -8
    .cfi_same_value 2
    pop rax
    .cfi_adjust_cfa_offset -8
    .cfi_same_value 0
    add rsp, 16
    .cfi_adjust_cfa_offset -16
    iretq
    .cfi_endproc

// switch_asm(rdi = where to save this stack pointer, rsi = the one to load)
switch_asm:
    .cfi_startproc
    push rbx
    .cfi_adjust_cfa_offset 8
    .cfi_offset 3, -16
    push rbp
    .cfi_adjust_cfa_offset 8
    .cfi_offset 6, -24
    push r12
    .cfi_adjust_cfa_offset 8
    .cfi_offset 12, -32
    push r13
    .cfi_adjust_cfa_offset 8
    .cfi_offset 13, -40
    push r14
    .cfi_adjust_cfa_offset 8
    .cfi_offset 14, -48
    push r15
    .cfi_adjust_cfa_offset 8
    .cfi_offset 15, -56
    mov rax, rsp
    mov rsp, rsi
switched: // here every thread stands that has no CPU
    mov [rdi], rax
    pop r15
    .cfi_adjust_cfa_offset -8
    .cfi_restore 15
    pop r14
    .cfi_adjust_cfa_offset -8
    .cfi_restore 14
    pop r13
    .cfi_adjust_cfa_offset -8
    .cfi_restore 13
    pop r12
    .cfi_adjust_cfa_offset -8
    .cfi_restore 12
    pop rbp
    .cfi_adjust_cfa_offset -8
    .cfi_restore 6
    pop rbx
    .cfi_adjust_cfa_offset -8
    .cfi_restore 3
    ret
    .cfi_endproc
// Where a new thread's first switch returns to. The word above has a zero, as if somebody had
// called the entry.
thread_start:
    .cfi_startproc
    .cfi_undefined 16
    mov rdi, r12
    jmp rbx
    .cfi_endproc

// How many bytes are left = copy_user_asm(rdi = to, rsi = from, rdx = len). The CPU counts rcx down
// byte by byte, and a fault stops it at the exact place. Each byte is read and written once.
copy_user_asm:
    .cfi_startproc
    mov rcx, rdx
    stac
copy:
    rep movsb
copied:
    clac
    mov rax, rcx
    ret
    .cfi_endproc

// What was at rdi, or REFUSED. user_swap_asm puts edx there if it was esi.
user_load_asm:
    .cfi_startproc
    stac
user_load:
    mov eax, [rdi]
    clac
    ret
user_swap_asm:
    mov eax, esi
    stac
user_swap:
    lock cmpxchg [rdi], edx
    clac
    ret
refused:
    clac
    movabs rax, {REFUSED}
    ret
    .cfi_endproc

.section .rodata, "a"
// The only kernel instructions that may fault, and where each goes on.
.balign 8
recovery:
    .quad copy, copied
    .quad user_load, refused
    .quad user_swap, refused
recovery_end:
.text
