# #3981 / #4258 L7b.3a x86 counterpart to a64_member_raw_exit_pending.S:
# a non-last ring thread's raw exit(0) with both a thread-directed blocked
# SIGUSR1 (tgkill) and a process-directed blocked SIGUSR2 (kill), beside a
# running sibling. The private SIGUSR1 must be discarded on exit; the
# process-directed SIGUSR2 must remain pending for the group and terminate it
# by signal 12 (status 140) when the root unblocks SIGUSR2.
#
# Expected Linux oracle: stdout "P\n", terminated by SIGUSR2 (signal 12).
# Failure exits:
#   91 rt_sigprocmask(SIG_BLOCK) failed
#   92 runner clone failed
#   93 leaver clone failed
#   94 join futex wait failed
#   95 leaver did not store 0x5a
#   96 runner stopped ticking after the leaver's exit
#   97 rt_sigpending failed
#   98 wrong pending mask (must contain SIGUSR2 and not SIGUSR1)
#   99 unblocking SIGUSR2 did not terminate the group
#  100 leaver getpid/gettid/tgkill/kill failed
.global _start
.text
_start:
    xor %edi, %edi              # SIG_BLOCK
    lea usr12_mask(%rip), %rsi
    xor %edx, %edx
    mov $8, %r10d
    mov $14, %eax               # rt_sigprocmask
    syscall
    mov $91, %r15d
    test %rax, %rax
    jnz fail

    # Clone the runner sibling.
    mov $56, %eax               # clone
    mov $0x50f00, %edi          # CLONE_VM|FS|FILES|SIGHAND|THREAD|SYSVSEM
    lea runner_stack_end(%rip), %rsi
    xor %edx, %edx
    xor %r10d, %r10d
    xor %r8d, %r8d
    syscall
    mov $92, %r15d
    test %rax, %rax
    js fail
    jz runner

    # Clone the leaver sibling with CLONE_CHILD_CLEARTID.
    mov $56, %eax               # clone
    mov $0x250f00, %edi         # thread flags | CLONE_CHILD_CLEARTID
    lea leaver_stack_end(%rip), %rsi
    xor %edx, %edx
    lea tidword(%rip), %r10
    xor %r8d, %r8d
    syscall
    mov $93, %r15d
    test %rax, %rax
    js fail
    jz leaver

join:
    mov tidword(%rip), %edx
    test %edx, %edx
    jz joined
    lea tidword(%rip), %rdi
    xor %esi, %esi              # FUTEX_WAIT
    lea deadline(%rip), %r10
    mov $202, %eax              # futex
    syscall
    mov $94, %r15d
    test %rax, %rax
    jz join
    cmp $-11, %rax              # EAGAIN
    je join
    cmp $-4, %rax               # EINTR
    je join
    jmp fail

joined:
    mov $95, %r15d
    cmpl $0x5a, left(%rip)
    jne fail

    # Verify the runner still ticks after the leaver's exit.
    mov ticks(%rip), %r12d
    lea ticks(%rip), %rdi
    xor %esi, %esi              # FUTEX_WAIT
    mov %r12d, %edx
    lea deadline(%rip), %r10
    mov $202, %eax              # futex
    syscall
    mov $96, %r15d
    cmp %r12d, ticks(%rip)
    je fail

    # SIGUSR2 must remain pending for the group; leaver's private SIGUSR1 must
    # have been discarded.
    lea pending(%rip), %rdi
    mov $8, %esi
    mov $127, %eax              # rt_sigpending
    syscall
    mov $97, %r15d
    test %rax, %rax
    jnz fail
    mov $98, %r15d
    mov pending(%rip), %rax
    and $0xa00, %rax            # SIGUSR1 | SIGUSR2
    cmp $0x800, %rax            # SIGUSR2 only
    jne fail

    mov $1, %eax                # write("P\n")
    mov $1, %edi
    lea ok(%rip), %rsi
    mov $2, %edx
    syscall

    # Unblock SIGUSR2; its default action must terminate the group (sig 12).
    mov $1, %edi                # SIG_UNBLOCK
    lea usr2_mask(%rip), %rsi
    xor %edx, %edx
    mov $8, %r10d
    mov $14, %eax               # rt_sigprocmask
    syscall

    mov $99, %r15d
fail:
    mov %r15d, %edi
    mov $231, %eax              # exit_group
    syscall
    ud2

runner:
    incl ticks(%rip)
    lea ticks(%rip), %rdi
    mov $1, %esi                # FUTEX_WAKE
    mov $1, %edx
    mov $202, %eax              # futex
    syscall
    lea tick(%rip), %rdi
    xor %esi, %esi
    mov $35, %eax               # nanosleep
    syscall
    jmp runner

leaver:
    mov $39, %eax               # getpid
    syscall
    mov $100, %r15d
    test %rax, %rax
    jle fail
    mov %rax, %r12

    mov $186, %eax              # gettid
    syscall
    mov $100, %r15d
    test %rax, %rax
    jle fail
    mov %rax, %r13

    # Thread-directed SIGUSR1 (blocked on leaver; must be discarded on exit).
    mov %r12, %rdi
    mov %r13, %rsi
    mov $10, %edx               # SIGUSR1
    mov $234, %eax              # tgkill
    syscall
    mov $100, %r15d
    test %rax, %rax
    jnz fail

    # Process-directed SIGUSR2 (blocked on every thread; must stay pending).
    mov %r12, %rdi
    mov $12, %esi               # SIGUSR2
    mov $62, %eax               # kill
    syscall
    mov $100, %r15d
    test %rax, %rax
    jnz fail

    movl $0x5a, left(%rip)

    xor %edi, %edi
    mov $60, %eax               # exit: this thread only
    syscall
    ud2

.data
.balign 8
deadline: .quad 20, 0
tick: .quad 0, 1000000
pending: .quad 0
ticks: .long 0
tidword: .long 1
left: .long 0
.section .bss
.balign 16
runner_stack: .skip 16384
runner_stack_end:
leaver_stack: .skip 16384
leaver_stack_end:
.section .rodata
.balign 8
usr12_mask: .quad 0xa00
usr2_mask: .quad 0x800
ok: .ascii "P\n"
.section .note.GNU-stack,"",@progbits
