# #3958 witnesses 3 and 4: the root saves getpid(), registers a clear-tid
# word, clones a sibling, then calls raw exit(3) as a zombie leader. The
# sibling waits for the kernel to clear the root's word, checks that
# getpid() still names the thread group the zombie leader holds, writes
# "W\n", then calls raw exit(5) as the last thread. Linux oracle: stdout
# "W\n", status 5 (the last thread's raw code, never the leader's 3).
# Handshake: the sibling stores 1 to `ready` immediately before each
# FUTEX_WAIT on the word; the leader sched_yields until it sees 1, then
# nanosleeps 200 ms before its raw exit. The store proves only that the
# sibling reached the syscall; the 200 ms is a margin for it to enrol in
# the kernel wait, not a proof. If the sibling has not yet enrolled, the
# word is already 0 (or FUTEX_WAIT returns EAGAIN) and it still proceeds.
# Exit 91: setup, sleep or futex failure; 92: getpid changed after the
# leader left.
.global _start
.text
_start:
    mov $39, %rax              # getpid
    syscall
    mov %eax, pid(%rip)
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
    cmpl $1, ready(%rip)       # the sibling stores 1 just before FUTEX_WAIT
    je leader_sleep
    mov $24, %rax              # sched_yield
    syscall
    jmp leader_wait
leader_sleep:
    lea margin(%rip), %rdi
    xor %rsi, %rsi
    mov $35, %rax              # nanosleep 200 ms: margin to enter the wait
    syscall
    test %rax, %rax
    jnz fail
    mov $3, %rdi
    mov $60, %rax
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
    mov $39, %rax              # getpid
    syscall
    cmp pid(%rip), %eax
    jne changed
    mov $1, %rax
    mov $1, %rdi
    lea ok(%rip), %rsi
    mov $2, %rdx
    syscall
    mov $5, %rdi
    mov $60, %rax              # raw exit as the last thread
    syscall
    ud2
changed:
    mov $92, %rdi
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
pid: .long 0
.section .bss
.balign 16
sibling_stack: .skip 16384
sibling_stack_end:
.section .rodata
.balign 8
margin: .quad 0, 200000000
ok: .ascii "W\n"
.section .note.GNU-stack,"",@progbits
