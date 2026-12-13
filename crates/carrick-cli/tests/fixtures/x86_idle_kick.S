// The only runnable guest is a fork child after the root's host stdin
// read parks. The harness writes one byte after the child announces it is
// alive. The child stays runnable across that wake, until the resumed root
// sends SIGKILL and reaps it. The CLI workload control checks the live switched
// peer before release. #4008 owns the occupied-idle kick proof.
.global _start
.text
_start:
    sub $16, %rsp
    movq $0, (%rsp)
    mov $57, %eax             // fork
    syscall
    test %rax, %rax
    je child
    js fork_failed
    mov %eax, %r12d

    xor %eax, %eax            // read on the host stdin pipe
    xor %edi, %edi
    lea 8(%rsp), %rsi
    mov $1, %edx
    syscall
    mov %rax, %r13

    mov $62, %eax             // kill(child, SIGKILL)
    mov %r12d, %edi
    mov $9, %esi
    syscall
    test %eax, %eax
    jne reap_failed
    mov $61, %eax             // wait4(child, &status, 0, NULL)
    mov %r12d, %edi
    mov %rsp, %rsi
    xor %edx, %edx
    xor %r10d, %r10d
    syscall
    cmp %r12, %rax
    jne reap_failed
    cmpl $9, (%rsp)
    jne reap_failed
    cmp $1, %r13
    jne read_failed
    cmpb $'x', 8(%rsp)
    jne read_failed

    lea settled(%rip), %rsi
    call print_marker
    mov $42, %edi
    jmp exit_group

child:
    lea ready(%rip), %rsi
    call print_marker
1:
    pause
    jmp 1b

print_marker:
    mov $1, %eax              // write
    mov $1, %edi
    mov $2, %edx
    syscall
    cmp $2, %rax
    jne write_failed
    ret

fork_failed: mov $91, %edi; jmp exit_group
read_failed: mov $92, %edi; jmp exit_group
reap_failed: mov $93, %edi; jmp exit_group
write_failed: mov $94, %edi
exit_group:
    mov $231, %eax
    syscall
    ud2

.section .rodata
ready: .ascii "C\n"
settled: .ascii "R\n"
.section .note.GNU-stack,"",@progbits
