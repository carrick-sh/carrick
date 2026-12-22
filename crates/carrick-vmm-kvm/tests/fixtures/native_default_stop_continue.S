/* #4261 L7b.3b: default-action SIGTSTP now parks a JobReach::Ring child on
 * JobStop and SIGCONT resumes it. Exit 0 on match; 92..99 name the step. */
.global _start
.text
_start:
    mov $17, %edi          /* SIGCHLD */
    xor %esi, %esi
    xor %edx, %edx
    xor %r10d, %r10d
    xor %r8d, %r8d
    mov $56, %eax          /* clone */
    syscall
    test %rax, %rax
    js fail_fork
    jnz parent

    /* Child: send itself default-action SIGTSTP; resume after SIGCONT. */
    mov $39, %eax          /* getpid */
    syscall
    mov %rax, %r13
    mov $186, %eax         /* gettid */
    syscall
    mov %r13, %rdi
    mov %rax, %rsi
    mov $20, %edx          /* SIGTSTP */
    mov $234, %eax         /* tgkill */
    syscall
    test %rax, %rax
    jnz fail_child_tgkill
    xor %edi, %edi
    mov $231, %eax         /* exit_group(0) */
    syscall
    ud2

parent:
    mov %rax, %r12         /* child pid */
    mov %r12, %rdi
    lea status(%rip), %rsi
    mov $2, %edx           /* WUNTRACED */
    xor %r10d, %r10d
    mov $61, %eax          /* wait4 */
    syscall
    cmp %r12, %rax
    jne fail_wait_stop
    movl status(%rip), %ecx
    cmp $0x147f, %ecx      /* WIFSTOPPED && WSTOPSIG == SIGTSTP (20) */
    jne fail_stop_status

    mov %r12, %rdi
    mov $18, %esi          /* SIGCONT */
    mov $62, %eax          /* kill */
    syscall
    test %rax, %rax
    jnz fail_kill_cont

    mov %r12, %rdi
    lea status(%rip), %rsi
    mov $8, %edx           /* WCONTINUED */
    xor %r10d, %r10d
    mov $61, %eax          /* wait4 */
    syscall
    cmp %r12, %rax
    jne fail_wait_cont

    mov %r12, %rdi
    lea status(%rip), %rsi
    xor %edx, %edx
    xor %r10d, %r10d
    mov $61, %eax          /* wait4 */
    syscall
    cmp %r12, %rax
    jne fail_wait_exit
    movl status(%rip), %ecx
    test %ecx, %ecx
    jnz fail_exit_status

    xor %edi, %edi
    jmp exit

fail_fork:
    mov $92, %edi
    jmp exit
fail_child_tgkill:
    mov $93, %edi
    jmp exit
fail_wait_stop:
    mov $94, %edi
    jmp exit
fail_stop_status:
    mov $95, %edi
    jmp exit
fail_kill_cont:
    mov $96, %edi
    jmp exit
fail_wait_cont:
    mov $97, %edi
    jmp exit
fail_wait_exit:
    mov $98, %edi
    jmp exit
fail_exit_status:
    mov $99, %edi
exit:
    mov $231, %eax
    syscall
    ud2

.bss
.align 4
status:
    .skip 4
