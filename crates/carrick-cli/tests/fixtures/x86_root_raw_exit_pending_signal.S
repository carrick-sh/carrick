# #3958: the root's raw exit(5) with a private, blocked, pending SIGUSR1.
# The root blocks SIGUSR1, sends itself a thread-directed SIGUSR1 with
# tgkill(getpid(), gettid(), SIGUSR1) so it stays pending on the root
# thread, registers a clear-tid word, clones a sibling (which inherits the
# blocked mask), waits for the sibling's `ready` store (made immediately
# before each FUTEX_WAIT), nanosleeps 200 ms (a margin for the sibling to
# enrol, not a proof) and calls raw exit(5). The sibling waits for the
# kernel to clear the word, writes "S\n" and calls exit_group(7). Linux
# discards the exiting thread's private pending signal: it neither moves to
# the sibling nor kills the group. Linux oracle: stdout "S\n", status 7.
# Exit 91: setup, signal, sleep or futex failure.
.global _start
.text
_start:
    xor %rdi, %rdi             # SIG_BLOCK
    lea usr1_set(%rip), %rsi
    xor %rdx, %rdx
    mov $8, %r10
    mov $14, %rax              # rt_sigprocmask
    syscall
    test %rax, %rax
    jnz fail
    mov $39, %rax              # getpid
    syscall
    mov %rax, %r12
    mov $186, %rax             # gettid
    syscall
    mov %rax, %rsi
    mov %r12, %rdi
    mov $10, %rdx              # SIGUSR1
    mov $234, %rax             # tgkill
    syscall
    test %rax, %rax
    jnz fail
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
    mov $5, %rdi
    mov $60, %rax              # raw exit with SIGUSR1 pending
    syscall
    ud2
sibling:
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
ready: .long 0
.section .bss
.balign 16
sibling_stack: .skip 16384
sibling_stack_end:
.section .rodata
.balign 8
usr1_set: .quad 0x200
margin: .quad 0, 200000000
ok: .ascii "S\n"
.section .note.GNU-stack,"",@progbits
