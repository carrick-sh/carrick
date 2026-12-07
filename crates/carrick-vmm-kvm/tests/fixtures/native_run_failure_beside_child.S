/* #3249 P0-2: a run failure ends the run while a guest CPU stands on a
 * live fork child's root. The child has two members; each asks which guest
 * CPU it runs on. The member on FAIL_CPU waits until its sibling stands on
 * the other CPU, looping on the child's root, and then ends
 * the run with the test-support run failure (the production
 * complete_native_run_failure crossing, from the child's root). The host
 * must still detach every CPU at teardown: the child's root binding is
 * retired only on its absence proof, never by the exit crossing.
 *   FAIL_CPU=0: CPU 0 (the loaded lease) crosses the failure on the child's
 *               root, and its own detach reads that root.
 *   FAIL_CPU=1: CPU 1 (the idle peer) crosses the failure while CPU 0 still
 *               runs the child's other member, which keeps crossing to
 *               the host (a one-byte stdout write) from the child's root.
 * The run's result is the run failure (exit 125, "carrick: run failed").
 * Exit 91: a syscall failed. 160 + errno: the root's wait failed. The
 * root reaped the child instead: 100 + its exit status (191: a syscall
 * failed, 194: its members never stood on both CPUs), or 200 + its signal.
 */
#ifndef FAIL_CPU
#error FAIL_CPU must be 0 or 1
#endif
#define INJECT_CURRENT_CPU 0xfffffffffffffe26
#define INJECT_RUN_FAILURE 0xfffffffffffffe78
.global _start
.text
_start:
    mov $57, %eax                 /* fork */
    syscall
    test %eax, %eax
    jz child
    js failure
    mov %eax, %r12d
    mov %eax, %edi                /* wait4(child, &status, 0, NULL) */
    lea status(%rip), %rsi
    xor %edx, %edx
    xor %r10d, %r10d
    mov $61, %eax
    syscall
    /* The run must have failed first: a reap or a failed wait names
       what happened instead. */
    cmp %r12d, %eax
    je reaped
    neg %eax
    lea 160(%rax), %edi
    jmp exit
reaped:
    /* 100 + the child's exit status, or 200 + its terminating signal. */
    mov status(%rip), %edi
    mov %edi, %eax
    and $0x7f, %eax
    jz 1f
    lea 200(%rax), %edi
    jmp exit
1:  shr $8, %edi
    and $0xff, %edi
    add $100, %edi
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
    js failure
    /* Both members contend from here, each with its own r13. Until both
       roles are taken every member yields, so the two spread over the two
       CPUs; only the spinner never yields once it commits. */
    xor %r13d, %r13d
contend:
    movabs $INJECT_CURRENT_CPU, %rax
    syscall
    cmp $FAIL_CPU, %rax
    je on_fail_cpu
    /* On the other CPU: once a member holds FAIL_CPU, claim the
       spinner's role, publish it and loop there without yielding. */
    cmpl $1, failer(%rip)
    jne retry
    xor %eax, %eax
    mov $1, %ecx
    lock cmpxchg %ecx, spinner(%rip)
    jne retry
    movl $1, spinning(%rip)
spin:
    /* Each write crosses to the host from the child's root, so a binding
       dropped by the other CPU's exit service is read by this CPU's next
       crossing as well as by its detach. */
    mov $1, %edi
    lea byte(%rip), %rsi
    mov $1, %edx
    mov $1, %eax
    syscall
    jmp spin
on_fail_cpu:
    xor %eax, %eax
    mov $1, %ecx
    lock cmpxchg %ecx, failer(%rip)
    jne retry
hold_fail_cpu:
    /* Yield until the spinner commits, then end the run from FAIL_CPU.
       A yield that moved this member gives the role back. */
    cmpl $1, spinning(%rip)
    je check_fail_cpu
    inc %r13
    cmp $1000000, %r13
    je unplaced
    mov $24, %eax                 /* sched_yield */
    syscall
check_fail_cpu:
    movabs $INJECT_CURRENT_CPU, %rax
    syscall
    cmp $FAIL_CPU, %rax
    jne give_back
    cmpl $1, spinning(%rip)
    jne hold_fail_cpu
    movabs $INJECT_RUN_FAILURE, %rax
    syscall
    ud2
give_back:
    movl $0, failer(%rip)
retry:
    inc %r13
    cmp $1000000, %r13
    je unplaced
    mov $24, %eax                 /* sched_yield */
    syscall
    jmp contend
unplaced:
    mov $94, %edi
    jmp exit
failure:
    mov $91, %edi
exit:
    mov $231, %eax                /* exit_group */
    syscall
    ud2
.data
byte: .byte 0x2e
.bss
.balign 4096
status: .space 8
spinner: .space 4
failer: .space 4
spinning: .space 4
.balign 16
stack: .space 16384
stack_top:
