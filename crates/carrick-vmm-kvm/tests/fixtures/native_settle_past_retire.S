/* #3249: a fork child's parked member stays on the child's root, between
 * the dispatch that suspended it and the carrier's settle doorbell, while a
 * sibling's exit_group retires it in absentia and crosses the child MM's
 * NATIVE_CHILD_RETIRE on the other guest CPU. The held doorbell then rings
 * from the retired root, which the host must still authenticate.
 * The child's two members contend for a CPL0 test-support hold that arms
 * only on one guest CPU (HOLD_ON_CPU0 or HOLD_ON_CPU1): whichever member
 * runs there arms it and parks in a futex wait, where the hold keeps it;
 * the other exits the group once the park is held. The retirement thus
 * crosses on the other CPU: CPU 1's idle-peer service, or CPU 0's loaded
 * lease. The root reaps the child and checks its status (5) and that the
 * retirement released the hold (state 3).
 * Exit 0: served. 91: a syscall failed. 94: no member armed the hold.
 * 100 + the child's exit status, or 200 + its terminating signal.
 * 70 + the hold's state when the retirement did not release it.
 */
#define INJECT_SETTLE_PAST_RETIRE_STATE 0xfffffffffffffe76
#if defined(HOLD_ON_CPU0)
#define INJECT_HOLD 0xfffffffffffffe77
#elif defined(HOLD_ON_CPU1)
#define INJECT_HOLD 0xfffffffffffffe78
#else
#error "HOLD_ON_CPU0 or HOLD_ON_CPU1"
#endif
#define HOLD_ARMED_HERE 0
#define HOLD_HELD 2
#define HOLD_RELEASED 3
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
    cmp %r12d, %eax
    jne failure
    cmpl $(5 << 8), status(%rip)
    jne status_failure
    movabs $INJECT_SETTLE_PAST_RETIRE_STATE, %rax
    syscall
    cmp $HOLD_RELEASED, %rax
    jne state_failure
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
    js failure
    /* Leader and worker both contend from here, each with its own r13. */
    xor %r13d, %r13d
contend:
    movabs $INJECT_HOLD, %rax
    syscall
    cmp $HOLD_ARMED_HERE, %rax
    je park
    /* Not armed by this member (another CPU, or the sibling armed it):
       exit the group once the sibling's park is held. */
    movabs $INJECT_SETTLE_PAST_RETIRE_STATE, %rax
    syscall
    cmp $HOLD_HELD, %rax
    je close
    inc %r13
    cmp $1000000, %r13
    je unarmed
    mov $24, %eax                 /* sched_yield */
    syscall
    jmp contend
close:
    mov $5, %edi
    jmp exit
park:
    lea hold(%rip), %rdi          /* futex(hold, FUTEX_WAIT_PRIVATE, 0) */
    mov $128, %esi
    xor %edx, %edx
    xor %r10d, %r10d
    mov $202, %eax
    syscall
    jmp park
unarmed:
    mov $94, %edi
    jmp exit
status_failure:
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
state_failure:
    lea 70(%rax), %edi
    jmp exit
failure:
    mov $91, %edi
exit:
    mov $231, %eax                /* exit_group */
    syscall
    ud2
.bss
.balign 4096
status: .space 8
hold: .space 8
.balign 16
stack: .space 16384
stack_top:
