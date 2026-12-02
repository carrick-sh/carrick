/* Deterministic x86_64 CPL0 signal_irq_return preemption witness (#3390):
 * 1. Leader installs a non-SA_RESTART SIGUSR1 handler, opens a pipe, and
 *    clones a CLONE_CHILD_CLEARTID worker thread.
 * 2. Leader sets a callee-saved register sentinel in %r13 and blocks in
 *    read(rfd, buf, 1), parking with an installed ring object operation.
 * 3. Worker sends tgkill(pid, leader_tid, SIGUSR1) to wake the leader with
 *    Handback::Signal, then spins in CPL3 so it remains a runnable peer on
 *    slot 0.
 * 4. The test observer injects TIMER_VECTOR right at the iretq that resumes
 *    the woken leader before its replayed read syscall executes, driving
 *    production signal_irq_return -> requeue_preempted -> peer rotation.
 * 5. When the leader resumes after the worker's slice, it restores its saved
 *    frame, runs the SIGUSR1 handler + rt_sigreturn, replays read(), and must
 *    observe -EINTR (-4) with %r13 and handler_ran intact.
 */
.global _start
.text
_start:
    /* mmap(NULL, 0x2000, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0) */
    xor %edi, %edi
    mov $0x2000, %esi
    mov $3, %edx
    mov $0x22, %r10d
    mov $-1, %r8
    xor %r9d, %r9d
    mov $9, %eax
    syscall
    test %rax, %rax
    js fail1
    mov %rax, %r12
    movq $0, (%r12)         /* child_tid (CLONE_CHILD_CLEARTID) */
    movq $0, 8(%r12)        /* done */
    movq $0, 16(%r12)       /* leader_tid + pipe_fds[0] */
    movq $0, 24(%r12)       /* pipe_fds[1] + leader_ready */
    movq $0, 0x1ff0(%r12)

    /* leader_tid = gettid() */
    mov $186, %eax
    syscall
    mov %eax, 16(%r12)

    /* rt_sigaction(SIGUSR1=10, &act, NULL, 8) without SA_RESTART */
    lea usr1_handler(%rip), %rax
    mov %rax, 64(%r12)                  /* sa_handler */
    movq $0x04000000, 72(%r12)          /* sa_flags = SA_RESTORER */
    lea usr1_restorer(%rip), %rax
    mov %rax, 80(%r12)                  /* sa_restorer */
    movq $0, 88(%r12)                   /* sa_mask */
    mov $10, %edi
    lea 64(%r12), %rsi
    xor %edx, %edx
    mov $8, %r10d
    mov $13, %eax
    syscall
    test %rax, %rax
    js fail2

    /* pipe2(&20(%r12), 0) */
    lea 20(%r12), %rdi
    xor %esi, %esi
    mov $293, %eax
    syscall
    test %rax, %rax
    js fail3

    /* Keep leader and cloned worker on slot 0 so the worker is a queued peer
     * when the interrupted leader is selected there. */
    movq $1, 32(%r12)           /* CPU 0 affinity mask */
    xor %edi, %edi              /* self */
    mov $8, %esi                /* cpusetsize */
    lea 32(%r12), %rdx
    mov $203, %eax              /* SYS_sched_setaffinity */
    syscall
    test %rax, %rax
    js fail9

    /* clone worker with CLONE_VM|FS|FILES|SIGHAND|THREAD|PARENT_SETTID|CHILD_CLEARTID|CHILD_SETTID */
    mov $0x00350f00, %edi
    lea 0x1ff0(%r12), %rsi
    mov %r12, %rdx
    mov %r12, %r10
    xor %r8d, %r8d
    mov $56, %eax
    syscall
    test %rax, %rax
    jz worker
    js fail4

    /* Signal worker that we are entering blocking read(rfd, buf, 1). */
    movl $1, 28(%r12)
    movabs $0x1122334455667788, %r13
    mov 20(%r12), %edi
    lea 40(%r12), %rsi
    mov $1, %edx
    xor %eax, %eax          /* SYS_read = 0 */
    syscall

    /* Expect -EINTR (-4), handler_ran == 1, and preserved callee-saved %r13. */
    cmp $-4, %rax
    jne fail5
    cmpl $1, handler_ran(%rip)
    jne fail6
    movabs $0x1122334455667788, %rcx
    cmp %rcx, %r13
    jne fail7

    /* Tell worker to exit and join it via CLONE_CHILD_CLEARTID futex. */
    movl $1, 8(%r12)
join:
    mov (%r12), %edx
    test %edx, %edx
    jz joined
    mov %r12, %rdi
    xor %esi, %esi
    xor %r10d, %r10d
    mov $202, %eax
    syscall
    jmp join

joined:
    xor %edi, %edi
    mov $231, %eax
    syscall
    ud2

worker:
wait_leader:
    cmpl $1, 28(%r12)
    je leader_entering
    mov $24, %eax           /* SYS_sched_yield */
    syscall
    jmp wait_leader

leader_entering:
    /* Yield once so leader enters read() and parks in the ring. */
    mov $24, %eax
    syscall

    /* tgkill(leader_tid, leader_tid, SIGUSR1=10) */
    mov 16(%r12), %edi
    mov %edi, %esi
    mov $10, %edx
    mov $234, %eax
    syscall
    test %rax, %rax
    js fail8

spin:
    /* Stay runnable in CPL3 so slot 0 has a runnable peer when leader resumes. */
    cmpl $1, 8(%r12)
    jne spin
    xor %edi, %edi
    mov $60, %eax           /* SYS_exit */
    syscall
    ud2

usr1_handler:
    movl $1, handler_ran(%rip)
    ret

usr1_restorer:
    mov $15, %eax           /* SYS_rt_sigreturn */
    syscall
    ud2

fail1: mov $1, %edi; jmp fail_exit
fail2: mov $2, %edi; jmp fail_exit
fail3: mov $3, %edi; jmp fail_exit
fail4: mov $4, %edi; jmp fail_exit
fail5: mov $5, %edi; jmp fail_exit
fail6: mov $6, %edi; jmp fail_exit
fail7: mov $7, %edi; jmp fail_exit
fail8: mov $8, %edi
    jmp fail_exit
fail9: mov $9, %edi
fail_exit:
    mov $231, %eax
    syscall
    ud2

.bss
.align 4
handler_ran:
    .long 0

.section .note.GNU-stack,"",@progbits
