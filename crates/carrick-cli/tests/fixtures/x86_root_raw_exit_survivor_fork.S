# #3958: a surviving worker forks after the root's raw exit. The root saves
# getpid(), getpgid(0) and getsid(0), registers a clear-tid word, clones
# worker W, waits for W's `ready` store (made immediately before each
# FUTEX_WAIT), nanosleeps 200 ms (a margin for W to enrol, not a proof) and
# calls raw exit(3). W waits for the kernel to clear the root's word. W then
# clones and joins a short-lived thread R (flags 0x3d0f00: VM, FS, FILES,
# SIGHAND, THREAD, SYSVSEM, SETTLS, PARENT_SETTID, CHILD_CLEARTID) that only
# raw-exits(0), so a freed task record can be reused, and forks. The child
# checks getppid() == the saved pid, getpgid(0) == the saved pgid and
# getsid(0) == the saved sid, writes "C\n" and calls exit_group(0). W reaps
# it with wait4(-1), requires a normal exit with status 0, writes "W\n" and
# calls exit_group(7). Linux oracle: stdout "C\nW\n", status 7.
# Exit 91: setup, sleep or futex failure; 93: getppid mismatch; 94: getpgid
# mismatch; 95: getsid mismatch; 96: wait4 failed or child status not 0.
.global _start
.text
_start:
    mov $39, %rax              # getpid
    syscall
    mov %eax, pid(%rip)
    xor %rdi, %rdi
    mov $121, %rax             # getpgid(0)
    syscall
    test %rax, %rax
    js fail
    mov %eax, pgid(%rip)
    xor %rdi, %rdi
    mov $124, %rax             # getsid(0)
    syscall
    test %rax, %rax
    js fail
    mov %eax, sid(%rip)
    lea word(%rip), %rdi
    mov $218, %rax             # set_tid_address
    syscall
    test %rax, %rax
    jle fail
    mov $56, %rax
    mov $0x50f00, %rdi
    lea worker_stack_end(%rip), %rsi
    xor %rdx, %rdx
    xor %r10, %r10
    xor %r8, %r8
    syscall
    test %rax, %rax
    js fail
    jz worker
leader_wait:
    cmpl $1, ready(%rip)       # W stores 1 just before FUTEX_WAIT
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
    mov $60, %rax              # raw exit of the root thread
    syscall
    ud2
worker:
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
    je worker
    test %rax, %rax
    jz worker
    cmp $-4, %rax
    je worker
    jmp fail
joined:
    mov $56, %rax              # clone R
    mov $0x3d0f00, %rdi
    lea extra_stack_end(%rip), %rsi
    lea rword(%rip), %rdx      # PARENT_SETTID target
    lea rword(%rip), %r10      # CHILD_CLEARTID target
    lea extra_tls(%rip), %r8
    syscall
    test %rax, %rax
    js fail
    jz extra
join_extra:
    mov rword(%rip), %edx
    test %edx, %edx
    jz forked_ready
    lea rword(%rip), %rdi
    xor %rsi, %rsi             # FUTEX_WAIT while rword holds R's tid
    xor %r10, %r10
    mov $202, %rax
    syscall
    cmp $-11, %rax
    je join_extra
    test %rax, %rax
    jz join_extra
    cmp $-4, %rax
    je join_extra
    jmp fail
forked_ready:
    mov $57, %rax              # fork
    syscall
    test %rax, %rax
    js fail
    jz child
    lea status(%rip), %rsi
    mov $-1, %rdi
    xor %rdx, %rdx
    xor %r10, %r10
    mov $61, %rax              # wait4(-1, &status, 0, 0)
    syscall
    test %rax, %rax
    jle bad_wait
    mov status(%rip), %eax
    test $0x7f, %eax           # WIFEXITED
    jnz bad_wait
    shr $8, %eax
    and $0xff, %eax
    jnz bad_wait
    mov $1, %rax
    mov $1, %rdi
    lea wmsg(%rip), %rsi
    mov $2, %rdx
    syscall
    mov $7, %rdi
    mov $231, %rax
    syscall
    ud2
child:
    mov $110, %rax             # getppid
    syscall
    cmp pid(%rip), %eax
    jne bad_ppid
    xor %rdi, %rdi
    mov $121, %rax             # getpgid(0)
    syscall
    cmp pgid(%rip), %eax
    jne bad_pgid
    xor %rdi, %rdi
    mov $124, %rax             # getsid(0)
    syscall
    cmp sid(%rip), %eax
    jne bad_sid
    mov $1, %rax
    mov $1, %rdi
    lea cmsg(%rip), %rsi
    mov $2, %rdx
    syscall
    xor %rdi, %rdi
    mov $231, %rax
    syscall
    ud2
extra:
    xor %rdi, %rdi
    mov $60, %rax              # R: raw exit(0)
    syscall
    ud2
bad_ppid:
    mov $93, %rdi
    jmp die
bad_pgid:
    mov $94, %rdi
    jmp die
bad_sid:
    mov $95, %rdi
    jmp die
bad_wait:
    mov $96, %rdi
    jmp die
fail:
    mov $91, %rdi
die:
    mov $231, %rax
    syscall
    ud2
.data
.balign 8
word: .long 1
ready: .long 0
rword: .long 0
pid: .long 0
pgid: .long 0
sid: .long 0
status: .long 0
.section .bss
.balign 16
worker_stack: .skip 16384
worker_stack_end:
extra_stack: .skip 16384
extra_stack_end:
.balign 64
extra_tls: .skip 256
.section .rodata
.balign 8
margin: .quad 0, 200000000
cmsg: .ascii "C\n"
wmsg: .ascii "W\n"
.section .note.GNU-stack,"",@progbits
