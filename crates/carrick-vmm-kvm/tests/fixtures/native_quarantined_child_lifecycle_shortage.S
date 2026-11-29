/* #3205: a fork whose only lifecycle record is held by a retired fork child
 * that is still installed on its slot. The harness leaves the carrier one
 * lifecycle record and no reserve. The parent forks once (the child exits at
 * once), and the harness holds the child's CPU stopped at its retire
 * crossing, so the child is quarantined with the record. The parent then
 * forks again: that fork must wait for the child's slot vacate to return the
 * record and then succeed, never answer EAGAIN.
 * The harness reads each fork's result in %r12 at markers 1 and 2.
 * Exit: 94 when the second fork fails, 93 when the wait fails, else 0.
 */
.global _start
.text
_start:
    mov $57, %eax
    syscall
    test %rax, %rax
    js fork_errno
    jz child
    mov %rax, %r14

    /* Marker 1: forked (the harness checks the child pid in %r12). */
    mov %r14, %r12
    movb $1, marker_byte(%rip)
    call marker

    /* The second fork finds the stock's one record quarantined. */
    mov $57, %eax
    syscall
    test %rax, %rax
    jz child
    mov %rax, %r15

    /* Marker 2: the second fork's result, whatever it is. */
    mov %r15, %r12
    movb $2, marker_byte(%rip)
    call marker
    test %r15, %r15
    js fork_errno

    mov %r14, %rdi
    lea status(%rip), %rsi
    xor %edx, %edx
    xor %r10d, %r10d
    mov $61, %eax
    syscall
    cmp %r14, %rax
    jne parent_failure
    xor %edi, %edi
    jmp exit

child:
    xor %edi, %edi
    jmp exit

marker:
    mov $1, %edi
    lea marker_byte(%rip), %rsi
    mov $1, %edx
    mov $1, %eax
    syscall
    ret

exit:
    mov $231, %eax
    syscall
    ud2
parent_failure:
    mov $93, %edi
    jmp exit
fork_errno:
    mov $94, %edi
    jmp exit
.bss
.balign 8
status: .quad 0
marker_byte: .byte 0
.section .note.GNU-stack,"",@progbits
