/* #4142 review P0-2: real KVM x86 witness that a ring-owned thread queued on
 * CPU 0's slot in the CPL0 retained carrier zone reaches the host scheduler's
 * fairness preemption through the shared neutral read (`zone_demand_on_cpu`)
 * and `el1_delegation::deliver_boundary_wakes` (`WORK_PORT` doorbell).
 *
 * 1. Before `clone`, the root opens `/dev/null` (so any forwarded `openat`
 *    runs while the carrier zone has 0 queued threads and leaves no fairness
 *    deadline armed on CPU 0).
 * 2. The root clones one `CLONE_THREAD` sibling onto the same pinned CPU
 *    (`ROOT_AFFINITY_LOADED`, CPU 0 only), queuing it on slot 0 of the CPL0
 *    carrier zone.
 * 3. Immediately after `clone`, the root closes the `/dev/null` fd. Closing a
 *    non-stdio delegated host binding is served in ring (`Complete(0)`) and
 *    marks `pending_host_work`, ringing `WORK_PORT` (`ExecutorExit::ResumeEl1`,
 *    not a forwarded `ExecutorExit::Syscall`). `deliver_boundary_wakes` must
 *    notice the carrier zone's demand and recompute fairness on this kernel's
 *    scheduler, arming CPU 0's 4 ms fairness deadline.
 * 4. Both threads then spin in ring (`clock_gettime(CLOCK_MONOTONIC)`) for
 *    40 ms (10x the host 4 ms quantum) with no forwarded syscalls, so one is
 *    always queued behind the other on CPU 0 while `PreemptionDriver` fires
 *    host fairness preemption on the real KVM vCPU.
 * 5. The sibling leaves via raw `exit(0)`; the root joins via `clear_child_tid`
 *    futex, confirms the sibling ran, and calls `exit_group(42)`.
 */

.global _start
.text

/* CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD
 * | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID | CLONE_SETTLS */
.equ CLONE_THREAD_FLAGS, 0x003d0f00
.equ SPIN_NS, 40000000

_start:
    /* Pin root (and its inherited clone sibling) strictly to CPU 0 so both
     * threads share slot 0 of the CPL0 carrier zone (no stealing to CPU 1). */
    xor %edi, %edi                 /* pid = 0 (self) */
    mov $8, %esi                   /* cpusetsize = 8 */
    lea cpu0_mask(%rip), %rdx
    mov $203, %eax                 /* SYS_sched_setaffinity */
    syscall
    test %rax, %rax
    jnz fail_17

    /* openat(AT_FDCWD, "/dev/null", O_RDONLY, 0) while zone demand == 0 */
    mov $-100, %rdi                /* AT_FDCWD */
    lea dev_null(%rip), %rsi
    xor %edx, %edx                 /* O_RDONLY */
    xor %r10d, %r10d
    mov $257, %eax                 /* SYS_openat */
    syscall
    test %rax, %rax
    js fail_10
    mov %eax, null_fd(%rip)

    /* Record common start timestamp before clone. */
    mov $1, %edi                   /* CLOCK_MONOTONIC */
    lea start_ts(%rip), %rsi
    mov $228, %eax                 /* SYS_clock_gettime */
    syscall
    test %rax, %rax
    jnz fail_11

    /* clone sibling thread pinned to CPU 0 */
    mov $CLONE_THREAD_FLAGS, %edi
    lea stack_top(%rip), %rsi
    lea child_tid(%rip), %rdx
    lea child_tid(%rip), %r10
    lea tls(%rip), %r8
    mov $56, %eax                  /* SYS_clone */
    syscall
    test %rax, %rax
    jz child
    js fail_12

    /* Close the delegated non-stdio fd in ring -> rings WORK_PORT while the
     * sibling is queued on slot 0 (no forwarded ExecutorExit::Syscall). */
    mov null_fd(%rip), %edi
    mov $3, %eax                   /* SYS_close */
    syscall
    test %rax, %rax
    jnz fail_13

    /* Spin in ring for SPIN_NS alongside the sibling on CPU 0. */
root_spin:
    mov $1, %edi                   /* CLOCK_MONOTONIC */
    lea root_ts(%rip), %rsi
    mov $228, %eax                 /* SYS_clock_gettime */
    syscall
    test %rax, %rax
    jnz fail_14
    mov root_ts(%rip), %rax
    sub start_ts(%rip), %rax
    imul $1000000000, %rax, %rax
    add root_ts+8(%rip), %rax
    sub start_ts+8(%rip), %rax
    cmp $SPIN_NS, %rax
    jb root_spin

    /* Join sibling via clear_child_tid futex. */
join_again:
    lea child_tid(%rip), %rdi
    mov (%rdi), %edx
    test %edx, %edx
    jz joined
    xor %esi, %esi                 /* FUTEX_WAIT */
    xor %r10d, %r10d
    mov $202, %eax                 /* SYS_futex */
    syscall
    cmp $0, %rax
    je join_again
    cmp $-11, %rax                 /* -EAGAIN */
    je join_again
    cmp $-4, %rax                  /* -EINTR */
    je join_again
    jmp fail_15

joined:
    cmpl $1, child_ran(%rip)
    jne fail_16
    mov $42, %edi
    jmp exit_group

child:
    movl $1, child_ran(%rip)
child_spin:
    mov $1, %edi                   /* CLOCK_MONOTONIC */
    lea child_ts(%rip), %rsi
    mov $228, %eax                 /* SYS_clock_gettime */
    syscall
    test %rax, %rax
    jnz child_exit
    mov child_ts(%rip), %rax
    sub start_ts(%rip), %rax
    imul $1000000000, %rax, %rax
    add child_ts+8(%rip), %rax
    sub start_ts+8(%rip), %rax
    cmp $SPIN_NS, %rax
    jb child_spin
child_exit:
    xor %edi, %edi
    mov $60, %eax                  /* SYS_exit (raw non-last thread exit) */
    syscall
    ud2

fail_10: mov $10, %edi; jmp exit_group
fail_11: mov $11, %edi; jmp exit_group
fail_12: mov $12, %edi; jmp exit_group
fail_13: mov $13, %edi; jmp exit_group
fail_14: mov $14, %edi; jmp exit_group
fail_15: mov $15, %edi; jmp exit_group
fail_16: mov $16, %edi; jmp exit_group
fail_17: mov $17, %edi; jmp exit_group

exit_group:
    mov $231, %eax                 /* SYS_exit_group */
    syscall
    ud2

.section .rodata
.balign 8
cpu0_mask:
    .quad 1
dev_null:
    .asciz "/dev/null"

.bss
.balign 4096
stack: .space 16384
stack_top:
tls: .space 64
null_fd: .space 4
child_tid: .space 4
child_ran: .space 4
.balign 8
start_ts: .space 16
root_ts: .space 16
child_ts: .space 16
