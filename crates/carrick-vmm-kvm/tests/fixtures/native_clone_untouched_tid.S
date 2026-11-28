/* #2997: a thread clone whose PARENT_SETTID / CHILD_CLEARTID word sits on a
 * never-touched private anonymous page. Linux serves it; the ring used to
 * leave it unrouted (ENOSYS) because the word's preimage read was "not now".
 *
 * The root clones by default; -DFORKED_CHILD clones from a forked child
 * (the parent reaps it and exits with its status).
 *
 * The page at r12 is mapped and never written before the clone. The worker
 * spins on a go word (r12 + 0x800, the same page) so that the clone's
 * caller reads the tid word while the worker is still alive: it must hold
 * the worker's tid (PARENT_SETTID wrote the untouched page). Then the caller
 * releases the worker and joins on CHILD_CLEARTID.
 *
 * Exit 7: born, the tid word published, joined. 80: fork or reap failed.
 * 81: mmap failed. 82: the join's futex failed. 83: the tid word did not
 * hold the worker's tid. 150 + n: clone failed with errno n.
 */
.global _start
.text
_start:
#ifdef FORKED_CHILD
    mov $57, %eax
    syscall
    test %eax, %eax
    js fail_fork
    jz witness
    mov %eax, %edi
    sub $16, %rsp
    mov %rsp, %rsi
    xor %edx, %edx
    xor %r10d, %r10d
    mov $61, %eax
    syscall
    test %rax, %rax
    js fail_fork
    mov (%rsp), %edi
    test $0x7f, %edi
    jnz fail_fork
    shr $8, %edi
    and $0xff, %edi
    jmp die
#endif

witness:
    /* mmap(NULL, 0x3000, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS) */
    xor %edi, %edi
    mov $0x3000, %esi
    mov $3, %edx
    mov $0x22, %r10d
    mov $-1, %r8
    xor %r9d, %r9d
    mov $9, %eax
    syscall
    test %rax, %rax
    js fail_mmap
    mov %rax, %r12
    /* clone(CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD |
     * CLONE_SYSVSEM | CLONE_SETTLS | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID,
     * stack = r12 + 0x2ff0, ptid = ctid = r12, tls = r12 + 0x100) */
    mov $0x003d0f00, %edi
    lea 0x2ff0(%r12), %rsi
    mov %r12, %rdx
    mov %r12, %r10
    lea 0x100(%r12), %r8
    mov $56, %eax
    syscall
    test %rax, %rax
    js fail_clone
    jz worker
    /* The worker is held, so the tid word still holds its tid. */
    cmp (%r12), %eax
    jne fail_tid
    movl $1, 0x800(%r12)
join:
    mov (%r12), %edx
    test %edx, %edx
    jz joined
    mov %r12, %rdi
    xor %esi, %esi
    xor %r10d, %r10d
    mov $202, %eax
    syscall
    cmp $-11, %rax
    je join
    test %rax, %rax
    js fail_futex
    jmp join
joined:
    mov $7, %edi
    jmp die
worker:
    cmpl $0, 0x800(%r12)
    jne worker_exit
    pause
    jmp worker
worker_exit:
    xor %edi, %edi
    mov $60, %eax
    syscall
    ud2
fail_fork:
    mov $80, %edi
    jmp die
fail_mmap:
    mov $81, %edi
    jmp die
fail_futex:
    mov $82, %edi
    jmp die
fail_tid:
    mov $83, %edi
    jmp die
fail_clone:
    neg %eax
    lea 150(%rax), %edi
die:
    mov $231, %eax
    syscall
    ud2
