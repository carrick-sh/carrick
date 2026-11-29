# The guest root is its PID namespace's init (pid_namespaces(7)): a signal
# sent from an ancestor namespace (the host) reaches it only if it has a
# handler, SIGKILL and SIGSTOP aside (#3321, the director's ruling on #3297).
# Build with -DSIGNO=<n> (the signal the test sends first, left at SIG_DFL),
# -DRELEASE=<n> (a pumped signal this program catches) and one mode:
#   -DMODE_ROOT   catch RELEASE, write R, spin on getppid until RELEASE ran,
#                 make 1000 more ring-served calls (boundaries at which a
#                 delivered SIGNO would act), write H, exit 0   -> R H, exit 0
#   -DMODE_CHILD  fork a SIG_DFL child that spins on getppid; catch RELEASE,
#                 write R, spin until RELEASE ran, kill(child, SIGTERM),
#                 wait4 it: killed by 15 writes K and exits 0, any other
#                 status exits 4                              -> R K, exit 0
#   -DMODE_MEMBER a forked child sends kill(1, SIGNO) to the SIG_DFL init
#                 and exits 0 if the call succeeded (5 if not); the root
#                 waits for it (an exit status other than 0 exits 4), makes
#                 1000 ring-served calls, writes R, spins until RELEASE ran,
#                 writes M, exit 0                            -> R M, exit 0
# The test sends SIGNO and then RELEASE to the init once it reads "R\n". A
# SIGNO that took its default action ends the run with that signal instead.
.global _start
.text
_start:
    lea handler(%rip), %rax
    mov %rax, sa_act(%rip)
    movq $0x04000000, sa_act+8(%rip)      # SA_RESTORER
    lea restorer(%rip), %rax
    mov %rax, sa_act+16(%rip)
    movq $0, sa_act+24(%rip)
    mov $13, %rax                         # rt_sigaction(RELEASE, &sa_act, NULL, 8)
    mov $RELEASE, %rdi
    lea sa_act(%rip), %rsi
    xor %rdx, %rdx
    mov $8, %r10
    syscall
    test %rax, %rax
    jnz fail
#if defined(MODE_CHILD)
    mov $57, %rax                         # fork
    syscall
    test %rax, %rax
    js fail
    jz child_spin
    mov %rax, child_pid(%rip)
#elif defined(MODE_MEMBER)
    mov $57, %rax                         # fork
    syscall
    test %rax, %rax
    js fail
    jz member_kill
    mov %rax, child_pid(%rip)
    mov $61, %rax                         # wait4(child, &status, 0, NULL)
    mov child_pid(%rip), %rdi
    lea status(%rip), %rsi
    xor %rdx, %rdx
    xor %r10, %r10
    syscall
    cmp child_pid(%rip), %rax
    jne fail
    mov status(%rip), %eax
    test %eax, %eax                       # exited 0
    jnz bad_status
    mov $1000, %r12
member_settle:
    mov $110, %rax                        # boundaries at which a queued SIGNO would act
    syscall
    dec %r12
    jnz member_settle
#endif
    lea msg_r(%rip), %rsi
    call say
wait_release:
    mov $110, %rax                        # getppid, served in ring
    syscall
    cmpq $0, flag(%rip)
    je wait_release
#if defined(MODE_ROOT)
    mov $1000, %r12
settle:
    mov $110, %rax
    syscall
    dec %r12
    jnz settle
    lea msg_h(%rip), %rsi
    call say
    xor %rdi, %rdi
    jmp exit
#elif defined(MODE_MEMBER)
    lea msg_m(%rip), %rsi
    call say
    xor %rdi, %rdi
    jmp exit
member_kill:
    mov $62, %rax                         # kill(1, SIGNO): the init, by number
    mov $1, %rdi
    mov $SIGNO, %rsi
    syscall
    mov $5, %rdi
    test %rax, %rax
    jnz exit
    xor %rdi, %rdi
    jmp exit
#elif defined(MODE_CHILD)
    mov $62, %rax                         # kill(child, SIGTERM)
    mov child_pid(%rip), %rdi
    mov $15, %rsi
    syscall
    test %rax, %rax
    jnz fail
    mov $61, %rax                         # wait4(child, &status, 0, NULL)
    mov child_pid(%rip), %rdi
    lea status(%rip), %rsi
    xor %rdx, %rdx
    xor %r10, %r10
    syscall
    cmp child_pid(%rip), %rax
    jne fail
    mov status(%rip), %eax
    and $0x7f, %eax                       # WTERMSIG
    cmp $15, %eax
    jne bad_status
    lea msg_k(%rip), %rsi
    call say
    xor %rdi, %rdi
    jmp exit
child_spin:
    mov $110, %rax
    syscall
    jmp child_spin
#else
#error "pick a MODE_*"
#endif

bad_status:
    mov $4, %rdi
    jmp exit

say:
    mov $1, %rax
    mov $1, %rdi
    mov $2, %rdx
    syscall
    cmp $2, %rax
    jne fail
    ret

handler:
    movq $1, flag(%rip)
    ret

restorer:
    mov $15, %rax                         # rt_sigreturn
    syscall
    ud2

fail:
    mov $99, %rdi
exit:
    mov $231, %rax
    syscall

.data
msg_r: .ascii "R\n"
msg_h: .ascii "H\n"
msg_k: .ascii "K\n"
msg_m: .ascii "M\n"
.bss
.align 8
sa_act: .skip 32
flag: .skip 8
child_pid: .skip 8
status: .skip 8
