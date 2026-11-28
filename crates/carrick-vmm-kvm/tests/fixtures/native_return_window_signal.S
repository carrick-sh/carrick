/* #3229: a caught SIGUSR1 that becomes pending after a syscall's dispatch,
 * before its return to user, runs its handler at that return: the handler's
 * marker is already set at the first instruction after the syscall. Linux
 * delivers a signal pending at the return-to-user boundary before the next
 * user instruction (signal(7)).
 *   WINDOW_INGRESS  (injection image) the window call owes host work, so
 *                   the carrier rings its post-dispatch WORK_PORT doorbell;
 *                   after it, a SIGUSR1 for this member enters the shared
 *                   signal ingress queue (the host's transport), with the
 *                   owner's pending set empty
 *   WINDOW_OWNER    (injection image) the window call's return admits a
 *                   SIGUSR1 to the member's owner after dispatch, through
 *                   the production admission, with ingress empty
 *   NATIVE_ORACLE   the window call is tgkill(getpid(), gettid(), SIGUSR1)
 *                   on the native host kernel
 * Exit 0: the handler ran exactly at the window's return. 61: it ran one
 * syscall late. 62: it never ran. 63: it ran before the window. 91: a
 * syscall failed.
 */
#define INJECT_INGRESS_AFTER_DOORBELL -408       /* 0x...fe68 */
#define INJECT_OWNER_SIGNAL_AFTER_DISPATCH -407  /* 0x...fe69 */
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
    je success
    /* Not at this return: one syscall later, or never. */
    mov $110, %eax
    syscall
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
