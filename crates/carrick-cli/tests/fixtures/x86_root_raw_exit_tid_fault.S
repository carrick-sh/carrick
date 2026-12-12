# #3958: the root's raw exit(5) with an unmapped clear-tid word beside a
# live sibling. The root registers 0x1000 (below mmap_min_addr, never
# mapped) with set_tid_address, clones a sibling without CHILD_CLEARTID,
# then calls raw exit(5) at once. The sibling does not rely on any clear-tid
# word: it nanosleeps 300 ms (a margin for the leader to have left, not a
# proof), writes "S\n" and calls exit_group(7). On retirement the kernel
# skips the faulting clear-tid store and still retires the leader; the
# group lives on. Linux oracle: stdout "S\n", status 7.
# Exit 91: setup or sleep failure.
.global _start
.text
_start:
    mov $0x1000, %rdi
    mov $218, %rax             # set_tid_address(unmapped)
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
    mov $60, %rax              # raw exit of the root thread
    syscall
    ud2
sibling:
    lea margin(%rip), %rdi
    xor %rsi, %rsi
    mov $35, %rax              # nanosleep 300 ms
    syscall
    test %rax, %rax
    jnz fail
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
.section .bss
.balign 16
sibling_stack: .skip 16384
sibling_stack_end:
.section .rodata
.balign 8
margin: .quad 0, 300000000
ok: .ascii "S\n"
.section .note.GNU-stack,"",@progbits
