/* #2679: the production x86 root makes LOOP_COUNT rounds of two ring-served
 * syscalls, then exits 0. getppid has no user operand; rt_sigprocmask
 * copies the eight-byte old mask out through the guarded CPL0 user copy. Exit 91 on any other
 * answer (218 would be an ENOSYS refusal).
 *   PENDING_IGNORE        first send this thread a default-ignore SIGWINCH
 *                         with tgkill; it owes no return entry (#3229, #4261)
 *   PENDING_BLOCKED_STOP  first block SIGTSTP and send it with tgkill; it stays
 *                         masked and owes no return entry (#3229, #4261)
 */
#ifndef LOOP_COUNT
#define LOOP_COUNT 1
#endif
.global _start
.text
_start:
#ifdef PENDING_BLOCKED_STOP
    xor %edi, %edi
    lea sigtstp_mask(%rip), %rsi
    xor %edx, %edx
    mov $8, %r10d
    mov $14, %eax
    syscall
    test %rax, %rax
    jnz failure
    mov $39, %eax
    syscall
    mov %rax, %r13
    mov $186, %eax
    syscall
    mov %r13, %rdi
    mov %rax, %rsi
    mov $20, %edx
    mov $234, %eax
    syscall
    test %rax, %rax
    jnz failure
#endif
#ifdef PENDING_IGNORE
    mov $39, %eax
    syscall
    mov %rax, %r13
    mov $186, %eax
    syscall
    mov %r13, %rdi
    mov %rax, %rsi
    mov $28, %edx
    mov $234, %eax
    syscall
    test %rax, %rax
    jnz failure
#endif
    mov $LOOP_COUNT, %r12d
round:
    mov $110, %eax
    syscall
    test %rax, %rax
    js failure
    xor %edi, %edi
    xor %esi, %esi
    lea buffer(%rip), %rdx
    mov $8, %r10d
    mov $14, %eax
    syscall
    test %rax, %rax
    jnz failure
    dec %r12d
    jnz round
    xor %edi, %edi
    jmp exit
failure:
    mov $91, %edi
exit:
    mov $231, %eax
    syscall
    ud2
.data
.align 8
sigtstp_mask:
    .quad 0x80000
.bss
.align 8
buffer:
    .skip 8
