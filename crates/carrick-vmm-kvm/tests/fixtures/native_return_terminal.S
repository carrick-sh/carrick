/* #3229: a member inside a ring syscall when a sibling's exit_group closes
 * the group retires at that syscall's return: the return-work word owes
 * TERMINAL, so the return enters the process and the terminal owner takes
 * it. Linux kills every other thread of a group that calls exit_group;
 * none runs another user instruction (exit_group(2)).
 * The root forks a child group with two live members. The worker enters
 * INJECT_WAIT_FOR_TERMINAL_REQUEST, which publishes its readiness from
 * inside the wait (in dispatch, before any process entry) and holds it
 * there until its terminal exit is requested. The leader polls that
 * readiness, then calls exit_group(42), so the request lands while the
 * worker is certainly inside that syscall. The root reaps the child, checks
 * status 42, then reads back what the worker's own return of that syscall
 * did (INJECT_QUERY_WINDOW_RETURN: 2 = entered the process).
 * Exit 0: retired at that return. 64: that return took no process entry.
 * 66: the terminal request never came (the worker exited 66). 67: no
 * window return was recorded. 68: the child's status was not 42. 91: a
 * syscall failed.
 */
#define INJECT_QUERY_WINDOW_RETURN -406        /* 0x...fe6a */
#define INJECT_WAIT_FOR_TERMINAL_REQUEST -405  /* 0x...fe6b */
#define INJECT_TERMINAL_WAITER_READY -404      /* 0x...fe6c */
#define WINDOW_SKIPPED 1
#define WINDOW_ENTERED 2
.global _start
.text
_start:
    mov $57, %eax                 /* fork */
    syscall
    test %eax, %eax
    jz child
    js failure
    mov %eax, %r12d
    mov %eax, %edi
    lea status(%rip), %rsi
    xor %edx, %edx
    xor %r10d, %r10d
    mov $61, %eax                 /* wait4 */
    syscall
    cmp %r12d, %eax
    jne failure
    mov status(%rip), %eax
    cmp $(66 << 8), %eax
    je no_request
    cmp $(42 << 8), %eax
    jne bad_status
    mov $INJECT_QUERY_WINDOW_RETURN, %rax
    syscall
    cmp $WINDOW_ENTERED, %rax
    je success
    cmp $WINDOW_SKIPPED, %rax
    je skipped
    mov $67, %edi
    jmp exit
skipped:
    mov $64, %edi
    jmp exit
no_request:
    mov $66, %edi
    jmp exit
bad_status:
    mov $68, %edi
    jmp exit
success:
    xor %edi, %edi
    jmp exit
child:
    mov $0x50f00, %edi            /* VM|FS|FILES|SIGHAND|THREAD|SYSVSEM */
    lea stack_top(%rip), %rsi
    xor %edx, %edx
    xor %r10d, %r10d
    xor %r8d, %r8d
    mov $56, %eax
    syscall
    test %rax, %rax
    jz worker
    js child_failure
wait_ready:
    mov $INJECT_TERMINAL_WAITER_READY, %rax
    syscall
    test %rax, %rax
    jnz leader_exit
    mov $24, %eax                 /* sched_yield */
    syscall
    jmp wait_ready
leader_exit:
    mov $42, %edi
    mov $231, %eax
    syscall
    ud2
worker:
    mov $INJECT_WAIT_FOR_TERMINAL_REQUEST, %rax
    syscall
    test %rax, %rax
    jnz worker_no_request
    /* Back in user code after the group closed: wrong. Stay in ring
     * syscalls so a later checkpoint can still retire it. */
after_close:
    mov $110, %eax
    syscall
    jmp after_close
worker_no_request:
    mov $66, %edi
    mov $231, %eax
    syscall
    ud2
child_failure:
    mov $91, %edi
    mov $231, %eax
    syscall
    ud2
failure:
    mov $91, %edi
exit:
    mov $231, %eax
    syscall
    ud2
.data
.balign 8
status:
    .long 0
.bss
.balign 16
stack:
    .skip 16384
stack_top:
.section .note.GNU-stack,"",@progbits
