/* #3229: a member inside a ring syscall when a sibling's exit_group closes
 * the group retires at that syscall's return: the return-work word owes
 * TERMINAL, so the return enters the process and the terminal owner takes
 * it. Linux kills every other thread of a group that calls exit_group;
 * none runs another user instruction (exit_group(2)).
 * Two live members: the worker reports ready, then waits inside
 * INJECT_WAIT_FOR_TERMINAL_REQUEST (in dispatch, before any process entry)
 * until the leader's exit_group has requested its terminal exit. The run
 * ends with the leader's status, 42. If the worker ever runs user code
 * again it loops in ring getppid; if the request never came it exits 66.
 */
#define INJECT_WAIT_FOR_TERMINAL_REQUEST -405  /* 0x...fe6b */
.global _start
.text
_start:
    mov $0x50f00, %edi            /* VM|FS|FILES|SIGHAND|THREAD|SYSVSEM */
    lea stack_top(%rip), %rsi
    xor %edx, %edx
    xor %r10d, %r10d
    xor %r8d, %r8d
    mov $56, %eax
    syscall
    test %rax, %rax
    jz worker
    js failure
wait_ready:
    cmpl $1, ready(%rip)
    je leader_exit
    lea ready(%rip), %rdi
    mov $128, %esi                /* FUTEX_WAIT_PRIVATE */
    xor %edx, %edx
    xor %r10d, %r10d
    mov $202, %eax
    syscall
    jmp wait_ready
leader_exit:
    mov $42, %edi
    mov $231, %eax
    syscall
    ud2
worker:
    movl $1, ready(%rip)
    lea ready(%rip), %rdi
    mov $129, %esi                /* FUTEX_WAKE_PRIVATE */
    mov $1, %edx
    mov $202, %eax
    syscall
    mov $INJECT_WAIT_FOR_TERMINAL_REQUEST, %rax
    syscall
    test %rax, %rax
    jnz no_request
    /* Back in user code after the group closed: wrong. Stay in ring
     * syscalls so a later checkpoint can still be observed. */
after_close:
    mov $110, %eax
    syscall
    jmp after_close
no_request:
    mov $66, %edi
    mov $231, %eax
    syscall
    ud2
failure:
    mov $91, %edi
    mov $231, %eax
    syscall
    ud2
.data
.balign 8
ready:
    .long 0
.bss
.balign 16
stack:
    .skip 16384
stack_top:
.section .note.GNU-stack,"",@progbits
