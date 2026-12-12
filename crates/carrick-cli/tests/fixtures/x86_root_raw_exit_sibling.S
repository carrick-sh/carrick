# #3951 (#3948 L1) witness 1: the root's raw exit(5) beside a live sibling.
# The root clones a thread, publishes `word = 1`, wakes it, then calls raw
# exit(5): only the root thread retires. The sibling joins on the word
# through a futex (no sleep), writes "S\n", then exit_group(7). Linux
# oracle: stdout "S\n", status 7. Exit 91: clone or the futex wait failed.
.global _start
.text
_start:
    mov $56, %rax
    mov $0x50f00, %rdi
    lea sibling_stack_end(%rip), %rsi
    xor %rdx, %rdx
    xor %r10, %r10
    xor %r8, %r8
    syscall
    test %rax, %rax
    js fail
    jz sibling
    movl $1, word(%rip)
    lea word(%rip), %rdi
    mov $1, %rsi
    mov $1, %rdx
    mov $202, %rax
    syscall
    mov $5, %rdi
    mov $60, %rax
    syscall
    ud2
sibling:
    cmpl $0, word(%rip)
    jne joined
    lea word(%rip), %rdi
    xor %rsi, %rsi
    xor %rdx, %rdx
    xor %r10, %r10
    mov $202, %rax
    syscall
    cmp $-11, %rax
    je sibling
    test %rax, %rax
    jz sibling
    cmp $-4, %rax
    je sibling
    jmp fail
joined:
    mov $1, %rax
    mov $1, %rdi
    lea ok(%rip), %rsi
    mov $2, %rdx
    syscall
    mov $7, %rdi
    mov $231, %rax
    syscall
    ud2
fail:
    mov $91, %rdi
    mov $231, %rax
    syscall
    ud2
.data
.balign 8
word: .long 0
.section .bss
.balign 16
sibling_stack: .skip 16384
sibling_stack_end:
.section .rodata
ok: .ascii "S\n"
.section .note.GNU-stack,"",@progbits
