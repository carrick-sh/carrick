/* #3229: a caught SIGUSR1 that becomes pending after a syscall's dispatch,
 * before its return to user, runs its handler at that return: the handler's
 * marker is already set at the first instruction after the syscall. Linux
 * delivers a signal pending at the return-to-user boundary before the next
 * user instruction (signal(7)).
 *   WINDOW_INGRESS  (injection image) the window call owes host work, so
 *                   the carrier rings its post-dispatch WORK_PORT doorbell;
 *                   after the host has serviced it, a guest-injected
 *                   SIGUSR1 for this member enters the shared signal
 *                   ingress queue (the transport the host publishes into),
 *                   with the owner's pending set empty
 *   WINDOW_OWNER    (injection image) the window call's return admits a
 *                   SIGUSR1 to the member's owner after dispatch, through
 *                   the production admission, with ingress empty
 *   NATIVE_ORACLE   the window call is tgkill(getpid(), gettid(), SIGUSR1)
 *                   on the native host kernel
 * The injection image then reads back what the window call's own return did
 * (INJECT_QUERY_WINDOW_RETURN: 1 skipped the process entry, 2 entered it,
 * 3 the fixture's precondition failed and nothing was injected).
 * Exit 0: the handler ran exactly at the window's return (and, injected,
 * that return entered the process). 61: it ran one syscall late. 62: it
 * never ran. 63: it ran before the window. 64: it ran in time, but the
 * window's return took no syscall-return process entry. 65: fixture
 * precondition failed (WORK doorbell not serviced, or ingress not empty).
 * 91: a syscall failed.
 */
#define INJECT_INGRESS_AFTER_DOORBELL -408       /* 0x...fe68 */
#define INJECT_OWNER_SIGNAL_AFTER_DISPATCH -407  /* 0x...fe69 */
#define INJECT_QUERY_WINDOW_RETURN -406          /* 0x...fe6a */
#define WINDOW_ENTERED 2
#define WINDOW_PRECONDITION_FAILED 3
#if defined(WINDOW_INGRESS) || defined(WINDOW_OWNER)
#define INJECTED 1
#endif
.global _start
.text
_start:
    mov $10, %edi
    lea action(%rip), %rsi
    xor %edx, %edx
    mov $8, %r10d
    mov $13, %eax
    syscall
    test %rax, %rax
    jnz failure
    cmpq $0, handled(%rip)
    jne early
#if defined(WINDOW_INGRESS)
    mov $INJECT_INGRESS_AFTER_DOORBELL, %rax
    syscall
#elif defined(WINDOW_OWNER)
    mov $INJECT_OWNER_SIGNAL_AFTER_DISPATCH, %rax
    syscall
#elif defined(NATIVE_ORACLE)
    mov $39, %eax
    syscall
    mov %rax, %r12
    mov $186, %eax
    syscall
    mov %r12, %rdi
    mov %rax, %rsi
    mov $10, %edx
    mov $234, %eax
    syscall
#else
#error "select a return-window source"
#endif
    /* The first resumed instruction: the handler has already run. */
    mov handled(%rip), %rcx
    test %rax, %rax
    jnz failure
    cmp $1, %rcx
    je at_return
    /* Not at this return: one syscall later, or never. Injected, that
     * later syscall is the window query, so a failed precondition is told
     * apart from a late delivery. */
#if defined(INJECTED)
    mov $INJECT_QUERY_WINDOW_RETURN, %rax
    syscall
    cmp $WINDOW_PRECONDITION_FAILED, %rax
    je precondition
#else
    mov $110, %eax
    syscall
#endif
    cmpq $0, handled(%rip)
    jne late
    mov $62, %edi
    jmp exit
late:
    mov $61, %edi
    jmp exit
early:
    mov $63, %edi
    jmp exit
at_return:
#if defined(INJECTED)
    /* In time: was it the window's own syscall-return entry? */
    mov $INJECT_QUERY_WINDOW_RETURN, %rax
    syscall
    cmp $WINDOW_ENTERED, %rax
    je success
    cmp $WINDOW_PRECONDITION_FAILED, %rax
    je precondition
    mov $64, %edi
    jmp exit
#else
    jmp success
#endif
precondition:
    mov $65, %edi
    jmp exit
handler:
    incq handled(%rip)
    ret
restorer:
    mov $15, %eax
    syscall
    ud2
success:
    xor %edi, %edi
    jmp exit
failure:
    mov $91, %edi
exit:
    mov $231, %eax
    syscall
    ud2
.data
.balign 8
handled:
    .quad 0
action:
    .quad handler
    .quad 0x04000000 /* SA_RESTORER */
    .quad restorer
    .quad 0
.section .note.GNU-stack,"",@progbits
