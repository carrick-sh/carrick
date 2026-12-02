/* Production host-object write restart witness:
 * 1. Install an SA_RESTART SIGTERM handler.
 * 2. dup2(1, 10) so write(10, ...) emits HostObjectWriteCrossing::NUMBER
 *    instead of the native x86 write ordinal (1).
 * 3. Call write(10, &payload, 1). The host interrupts the first crossing with
 *    SIGTERM and -EINTR through ProductionCpuLease::complete_forward.
 * 4. SA_RESTART must translate HostObjectWriteCrossing::NUMBER back to native
 *    write (1), rewind to syscall, run the handler, and re-execute write(10),
 *    producing a second HostObjectWriteCrossing that the host completes with 1.
 * 5. Verify write returned 1 and handler ran once; exit_group(0). */
.global _start
.text
_start:
    /* Pre-fault user stack page so signal frame push does not fault. */
    sub $4096, %rsp
    movq $0, (%rsp)
    add $4096, %rsp

    /* rt_sigaction(SIGTERM=15, &sa_act, NULL, 8), SA_RESTART | SA_RESTORER */
    lea handler(%rip), %rax
    mov %rax, sa_act(%rip)
    movq $0x14000000, sa_act+8(%rip)
    lea restorer(%rip), %rax
    mov %rax, sa_act+16(%rip)
    movq $0, sa_act+24(%rip)

    mov $13, %rax
    mov $15, %rdi
    lea sa_act(%rip), %rsi
    xor %rdx, %rdx
    mov $8, %r10
    syscall
    test %rax, %rax
    jnz fail

    /* dup2(1, 10) -> fd 10 aliases STDOUT with fd != host_fd */
    mov $33, %rax
    mov $1, %rdi
    mov $10, %rsi
    syscall
    cmp $10, %rax
    jne fail

    /* write(10, &payload, 1) -> HostObjectWriteCrossing */
    mov $1, %rax
    mov $10, %rdi
    lea payload(%rip), %rsi
    mov $1, %rdx
    syscall
    cmp $1, %rax
    jne fail
    cmpq $1, handler_ran(%rip)
    jne fail

    xor %edi, %edi
    mov $231, %eax
    syscall
    ud2

handler:
    incq handler_ran(%rip)
    ret

restorer:
    mov $15, %rax
    syscall
    ud2

fail:
    mov $99, %edi
    mov $231, %eax
    syscall
    ud2

.section .rodata
payload: .byte 0x57
.bss
.align 8
sa_act: .skip 32
handler_ran: .skip 8
