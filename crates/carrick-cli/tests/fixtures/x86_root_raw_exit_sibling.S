# #3951 (#3948 L1) witness 1: the root's raw exit(5) beside a live sibling.
# The root registers a clear-tid word, clones a sibling, then calls exit(5).
# The sibling can write "S\n" and call exit_group(7) only after the kernel
# clears the root's word on retirement. No user-space store clears it.
# Linux oracle: stdout "S\n", status 7. Exit 91: setup or futex failure.
.global _start
.text
_start:
    lea word(%rip), %rdi
    mov $218, %rax             # set_tid_address
    syscall
    test %rax, %rax
    jle fail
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
    mov $5, %rdi
    mov $60, %rax
    syscall
    ud2
sibling:
    cmpl $0, word(%rip)
    je joined
    lea word(%rip), %rdi
    xor %rsi, %rsi
    mov $1, %rdx               # FUTEX_WAIT while word is 1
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
word: .long 1
.section .bss
.balign 16
sibling_stack: .skip 16384
sibling_stack_end:
.section .rodata
ok: .ascii "S\n"
.section .note.GNU-stack,"",@progbits
