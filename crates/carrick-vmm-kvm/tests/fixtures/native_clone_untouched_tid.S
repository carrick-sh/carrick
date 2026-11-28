/* #2997: a thread clone whose tid word sits on a never-touched private
 * anonymous page. Linux serves it; the ring used to leave it unrouted
 * (ENOSYS) because the word's preimage read was "not now".
 *
 * The root clones by default; -DFORKED_CHILD clones from a forked child
 * (the parent reaps it and exits with its status).
 *
 * One case per operand, so each preimage read is witnessed on its own. The
 * mapping is three pages at r12 that nothing writes before the clone,
 * unless the case says so.
 *
 *   default      CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID, ptid = ctid =
 *                r12. The parent's preimage read. The worker spins on a go
 *                word (r12 + 0x800) so that the caller reads the tid word
 *                while the worker is alive: it must hold the worker's tid
 *                (PARENT_SETTID is written before clone returns).
 *   -DCHILD_TID  CLONE_CHILD_SETTID | CLONE_CHILD_CLEARTID, no ptid, ctid =
 *                r12 + 0x1000, a second untouched page. The child's preimage
 *                read. CHILD_SETTID is written before the child returns to
 *                user space, so the worker checks the word against its own
 *                gettid and reports at r12 + 0x804 (1 = it held the tid).
 *   -DTOUCHED    the default operands with the tid page written first: the
 *                control, whose preimage is readable at once.
 *   -DBAD_PTID   CLONE_PARENT_SETTID with ptid = 8, never mapped: a real
 *                fault, never "not now".
 *   -DBAD_CTID   CLONE_CHILD_SETTID with ctid = 8: the child's real fault.
 *
 * Linux (6.12, native x86_64) serves the bad-pointer cases: the thread is
 * born and the unwritable tid word is skipped. Those cases exit 9 once the
 * worker has run.
 *
 * Exit 7: born, the tid word published, joined. 9: born despite a bad tid
 * pointer. 80: fork or reap failed. 81: mmap failed. 82: the join's futex
 * failed. 83: the tid word did not hold the worker's tid. 150 + n: clone
 * failed with errno n.
 */
#if defined(CHILD_TID)
#define CLONE_FLAGS $0x012d0f00
#define TID_WORD 0x1000(%r12)
#elif defined(BAD_PTID)
#define CLONE_FLAGS $0x001d0f00
#elif defined(BAD_CTID)
#define CLONE_FLAGS $0x010d0f00
#else
#define CLONE_FLAGS $0x003d0f00
#define TID_WORD (%r12)
#endif
#if defined(BAD_PTID) || defined(BAD_CTID)
#define BAD_TID 1
#endif
#if defined(CHILD_TID) || defined(BAD_TID)
#define WORKER_REPORTS 1
#endif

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
#ifdef TOUCHED
    movl $0, (%r12)
#endif
    /* clone(CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD |
     * CLONE_SYSVSEM | CLONE_SETTLS | the case's tid flags,
     * stack = r12 + 0x2ff0, tls = r12 + 0x100) */
    mov CLONE_FLAGS, %edi
    lea 0x2ff0(%r12), %rsi
#if defined(CHILD_TID)
    xor %edx, %edx
    lea 0x1000(%r12), %r10
#elif defined(BAD_PTID)
    mov $8, %edx
    xor %r10d, %r10d
#elif defined(BAD_CTID)
    xor %edx, %edx
    mov $8, %r10d
#else
    mov %r12, %rdx
    mov %r12, %r10
#endif
    lea 0x100(%r12), %r8
    mov $56, %eax
    syscall
    test %rax, %rax
    js fail_clone
    jz worker
#ifdef WORKER_REPORTS
    /* Wait for the worker's report: its check ran in the child. */
report:
    mov 0x804(%r12), %eax
    test %eax, %eax
    jnz reported
    pause
    jmp report
reported:
    cmp $1, %eax
    jne fail_tid
#ifdef BAD_TID
    mov $9, %edi
    jmp die
#endif
#else
    /* The worker is held, so the tid word still holds its tid. */
    cmp TID_WORD, %eax
    jne fail_tid
    movl $1, 0x800(%r12)
#endif
#ifndef BAD_TID
join:
    mov TID_WORD, %edx
    test %edx, %edx
    jz joined
    lea TID_WORD, %rdi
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
#endif
worker:
#ifdef WORKER_REPORTS
#ifdef CHILD_TID
    /* CHILD_SETTID wrote this thread's tid before it reached user space.
     * (syscall clobbers rcx, so the report is chosen after it.) */
    mov $186, %eax
    syscall
    cmp TID_WORD, %eax
    mov $1, %ecx
    je worker_report
    mov $2, %ecx
#else
    mov $1, %ecx
#endif
worker_report:
    movl %ecx, 0x804(%r12)
    jmp worker_exit
#else
    cmpl $0, 0x800(%r12)
    jne worker_exit
    pause
    jmp worker
#endif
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
