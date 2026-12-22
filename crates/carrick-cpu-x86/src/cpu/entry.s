// Which stack is in use says which kind of code runs. A program always enters the kernel on this
// CPU's trap stack, and leaves it at once. A fault or an interrupt in a kernel thread stays on that
// thread's stack. Only what can't happen lands on the trap stack from there, because the thread's
// own may be full.
//
// GS holds this CPU's own data while the kernel runs, and the program's base while it does.

// What `cpu.rs` names, and the linker script.
.global start, syscall_entry, traps, enter_user_asm, switch_asm, thread_start
.global copy_user_asm, user_load_asm, user_swap_asm, recovery, recovery_end

.section .text.start, "ax"
// Every CPU starts here, with paging on and interrupts masked. rdi = the boot record, rsi = this
// CPU's number.
start:
    mov rax, rsi
    shl rax, {SLOT_SHIFT}
    movabs rcx, {CPU_STACKS} + {SLOT}
    lea rsp, [rax + rcx]
    xor ebp, ebp
    call {boot}

.text
// The CPU pushes, from the top: the stack segment, the stack pointer, the flags, the code segment
// and the program counter. Some exceptions add an error, and the others get a zero here. Then comes
// the exception's number.
.balign 16
traps:
    .set n, 0
    .rept 256
    .balign 16
    .if !(n == 8 || (n >= 10 && n <= 14) || n == 17 || n == 21)
    push 0
    .endif
    push n
    jmp trap
    .set n, n + 1
    .endr

trap:
    cld
    clac
    test byte ptr [rsp + 24], 3 // the code segment says who was running
    jz kernel_trap
    swapgs
leave_user:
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
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    mov rax, rcx
    ret

// The SYSCALL instruction leaves the program's stack in place, and what to go back to in rcx and
// r11. From here on it looks like any other exception.
syscall_entry:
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

// (cause, error) = enter_user_asm(rdi = the program's registers, rsi = its flags), with interrupts
// masked. They still are when it returns.
enter_user_asm:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    mov gs:[{CPU_KERNEL_SP}], rsp
    mov gs:[{CPU_REGS}], rdi
    push {USER_DATA}
    push qword ptr [rdi + {REGS_RSP}]
    push rsi
    push {USER_CODE}
    push qword ptr [rdi + {REGS_RIP}]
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

// Saves what a Rust function may change. `on_kernel_trap` may move the program counter.
kernel_trap:
    push rax
    push rcx
    push rdx
    push rsi
    push rdi
    push r8
    push r9
    push r10
    push r11
    mov rdi, rsp
    mov rsi, rbp
    call {on_kernel_trap}
    pop r11
    pop r10
    pop r9
    pop r8
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rax
    add rsp, 16
    iretq

// switch_asm(rdi = where to save this stack pointer, rsi = the one to load)
switch_asm:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    mov rax, rsp
    mov rsp, rsi
    mov [rdi], rax
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
// Where a new thread's first switch returns to. The word above has a zero, as if somebody had
// called the entry.
thread_start:
    mov rdi, r12
    jmp rbx

// How many bytes are left = copy_user_asm(rdi = to, rsi = from, rdx = len). The CPU counts rcx down
// byte by byte, and a fault stops it at the exact place. Each byte is read and written once.
copy_user_asm:
    mov rcx, rdx
    stac
copy:
    rep movsb
copied:
    clac
    mov rax, rcx
    ret

// What was at rdi, or REFUSED. user_swap_asm puts edx there if it was esi.
user_load_asm:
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

.section .rodata, "a"
// The only kernel instructions that may fault, and where each goes on.
.balign 8
recovery:
    .quad copy, copied
    .quad user_load, refused
    .quad user_swap, refused
recovery_end:
.text
