# #3958: a forked child's leader raw-exits beside its own thread. The root
# forks C. C registers a clear-tid word and clones thread T. T stores 1 to
# `ready` immediately before each FUTEX_WAIT on the word; C's leader
# sched_yields until it sees 1, nanosleeps 200 ms (a margin for T to enrol,
# not a proof) and calls raw exit(3). T waits for the kernel to clear the
# word, then calls raw exit(5) as C's last thread, so C's status is 5. The
# root reaps C with wait4(C, &status, 0, 0); on a normal exit with status 5
# it writes "F\n" and calls exit_group(7). Linux oracle: stdout "F\n",
# status 7. Otherwise the root exits 90 + (exit status & 7), or 99 if C
# did not exit normally; inside C, 91 is a setup, sleep or futex failure.
.global _start
.text
_start:
    mov $57, %rax              # fork
    syscall
    test %rax, %rax
    js root_fail
    jz child
    mov %rax, %rdi
    lea status(%rip), %rsi
    xor %rdx, %rdx
    xor %r10, %r10
    mov $61, %rax              # wait4(C, &status, 0, 0)
    syscall
    test %rax, %rax
    jle root_fail
    mov status(%rip), %eax
    test $0x7f, %eax           # WIFEXITED
    jnz root_fail
    shr $8, %eax
    and $0xff, %eax
    cmp $5, %eax
    jne root_bad_code
    mov $1, %rax
    mov $1, %rdi
    lea ok(%rip), %rsi
    mov $2, %rdx
    syscall
    mov $7, %rdi
    mov $231, %rax
    syscall
    ud2
root_bad_code:
    and $7, %eax
    lea 90(%rax), %rdi
    mov $231, %rax
    syscall
    ud2
root_fail:
    mov $99, %rdi
    mov $231, %rax
    syscall
    ud2
child:
    lea word(%rip), %rdi
    mov $218, %rax             # set_tid_address
    syscall
    test %rax, %rax
    jle fail
    mov $56, %rax
    mov $0x50f00, %rdi
    lea thread_stack_end(%rip), %rsi
    xor %rdx, %rdx
    xor %r10, %r10
    xor %r8, %r8
    syscall
    test %rax, %rax
    js fail
    jz thread
leader_wait:
    cmpl $1, ready(%rip)
    je leader_sleep
    mov $24, %rax              # sched_yield
    syscall
    jmp leader_wait
leader_sleep:
    lea margin(%rip), %rdi
    xor %rsi, %rsi
    mov $35, %rax              # nanosleep 200 ms
    syscall
    test %rax, %rax
    jnz fail
    mov $3, %rdi
    mov $60, %rax              # raw exit of C's leader
    syscall
    ud2
thread:
    cmpl $0, word(%rip)
    je joined
    movl $1, ready(%rip)
    lea word(%rip), %rdi
    xor %rsi, %rsi
    mov $1, %rdx               # FUTEX_WAIT while word is 1
    xor %r10, %r10
    mov $202, %rax
    syscall
    cmp $-11, %rax
    je thread
    test %rax, %rax
    jz thread
    cmp $-4, %rax
    je thread
    jmp fail
joined:
    mov $5, %rdi
    mov $60, %rax              # raw exit as C's last thread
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
ready: .long 0
status: .long 0
.section .bss
.balign 16
thread_stack: .skip 16384
thread_stack_end:
.section .rodata
.balign 8
margin: .quad 0, 200000000
ok: .ascii "F\n"
.section .note.GNU-stack,"",@progbits
