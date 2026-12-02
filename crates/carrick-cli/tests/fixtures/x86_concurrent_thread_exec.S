/* Two members of a fork child's thread group race to exec the same image.
 * The launcher accepts the ELF path on native Linux. The mounted guest
 * uses /successor. The successor writes once, then exits the thread group.
 */
.global _start
.text
_start:
#ifdef SUCCESSOR
    mov $1, %eax                  /* write */
    mov $1, %edi
    lea message(%rip), %rsi
    mov $(message_end - message), %edx
    syscall
    mov $7, %edi
    jmp exit_group
#else
    lea guest_path(%rip), %r12
    cmpq $2, (%rsp)
    jb 1f
    mov 16(%rsp), %r12
1:
    mov $57, %eax                 /* fork */
    syscall
    test %rax, %rax
    js failed
    jz child
    mov %eax, %edi
    sub $8, %rsp
    mov %rsp, %rsi
    xor %edx, %edx
    xor %r10d, %r10d
    mov $61, %eax                 /* wait4 */
    syscall
    test %rax, %rax
    js failed
    mov (%rsp), %edi
    mov %edi, %ecx
    and $0x7f, %ecx
    jnz signaled
    shr $8, %edi
    jmp exit_group
signaled:
    lea 150(%rcx), %edi
    jmp exit_group

child:
    mov $9, %eax                  /* mmap a thread stack */
    xor %edi, %edi
    mov $65536, %esi
    mov $3, %edx                  /* PROT_READ | PROT_WRITE */
    mov $0x22, %r10d              /* MAP_PRIVATE | MAP_ANONYMOUS */
    mov $-1, %r8
    xor %r9d, %r9d
    syscall
    test %rax, %rax
    js failed
    lea 65536(%rax), %rsi
    mov $0x50f00, %edi            /* VM | FS | FILES | SIGHAND | THREAD | SYSVSEM */
    xor %edx, %edx
    xor %r10d, %r10d
    xor %r8d, %r8d
    mov $56, %eax                 /* clone */
    syscall
    test %rax, %rax
    js failed

    lock incl ready(%rip)
2:
    pause
    cmpl $2, ready(%rip)
    jne 2b
#ifdef NON_LEADER_ONLY
    /* Keep the thread-group leader spinning so the cloned non-leader always
     * owns execve and must drain the leader (#3435). */
    test %rax, %rax
    jz 3f
4:
    pause
    jmp 4b
3:
#endif

    pushq $0
    mov %rsp, %rdx                /* envp */
    pushq $0
    pushq %r12
    mov %rsp, %rsi                /* argv */
    mov %r12, %rdi
    mov $59, %eax                 /* execve */
    syscall
    mov $100, %edi
    sub %eax, %edi                /* exec unexpectedly returned: 100 + errno */
    jmp exit_group
#endif

failed:
    mov $95, %edi
exit_group:
    mov $231, %eax
    syscall
    ud2

.section .rodata
#ifdef SUCCESSOR
message:
    .ascii "exec successor\n"
message_end:
#else
guest_path:
    .asciz "/successor"
.bss
.align 4
ready:
    .zero 4
#endif
.section .note.GNU-stack,"",@progbits
