# Native x86 Linux oracle for a host-sent signal reaching a thread that stays
# in ring-served system calls (#3258). It catches SIGTERM, writes "R\n" once
# the handler is installed, then calls getppid forever. The test sends
# SIGTERM from outside (the oracle's own process; under carrick, the carrier)
# once it has read "R\n". The handler writes "T\n" and exits 0.
# -DBLOCK_PAUSE waits in pause() instead, and -DBLOCK_READ in read(0, ..., 1)
# on a pipe the test keeps open, so the root is blocked, not spinning, when
# the signal arrives.
# -DBLOCK_MASK_READ blocks SIGTERM before read, then unblocks it after the
# parent supplies a byte: read must not return EINTR for the masked signal.
# -DBLOCK_RESTART_READ installs SA_RESTART. Its handler returns, so a signal
# after enrollment must run the handler and then resume the same read.
# -DBLOCK_NESTED_FAULT_READ enters a non-restarting handler from read. The
# handler raises SIGSEGV with RAX=-EINTR before making another syscall; its
# SA_RESTART SIGSEGV handler checks the nested frame kept that RAX value.
# -DBLOCK_HANDLER_READ enters a handler that reads stdin while SIGTERM is
# automatically masked; a second SIGTERM must stay pending until it returns.
# Expected stdout: R\nT\n; expected exit: 0.
.global _start
.text
_start:
    # Pre-fault the user stack page before the ready marker so signal frame
    # delivery inside the handler does not exit through a demand-zero fault
    # before the handler's read(0, ...) enrolls its host wait.
    sub $4096, %rsp
    movq $0, (%rsp)
    add $4096, %rsp

    # struct sigaction: handler, SA_RESTORER (0x04000000), restorer, mask 0.
    lea handler(%rip), %rax
    mov %rax, sa_act(%rip)
#if defined(BLOCK_RESTART_READ)
    movq $0x14000000, sa_act+8(%rip)
#else
    movq $0x04000000, sa_act+8(%rip)
#endif
    lea restorer(%rip), %rax
    mov %rax, sa_act+16(%rip)
    movq $0, sa_act+24(%rip)

    # rt_sigaction(SIGTERM=15, &sa_act, NULL, 8)
    mov $13, %rax
    mov $15, %rdi
    lea sa_act(%rip), %rsi
    xor %rdx, %rdx
    mov $8, %r10
    syscall
    test %rax, %rax
    jnz fail

#if defined(BLOCK_NESTED_FAULT_READ)
    lea fault_handler(%rip), %rax
    mov %rax, sa_act(%rip)
    movq $0x14000000, sa_act+8(%rip)
    mov $13, %rax                     # rt_sigaction(SIGSEGV)
    mov $11, %rdi
    lea sa_act(%rip), %rsi
    xor %rdx, %rdx
    mov $8, %r10
    syscall
    test %rax, %rax
    jnz fail
#endif

#if !defined(NO_READY_WRITE)
    # write(1, "R\n", 2): the handler is installed.
    mov $1, %rax
    mov $1, %rdi
    lea msg_r(%rip), %rsi
    mov $2, %rdx
    syscall
    cmp $2, %rax
    jne fail
#endif

#if defined(BLOCK_MASK_READ)
    # Change the mask after the ready-marker crossing. The host's entry
    # snapshot was unmasked; the next read's stopped boundary must refresh it.
    mov $14, %rax
    xor %rdi, %rdi
    lea sigterm_mask(%rip), %rsi
    xor %rdx, %rdx
    mov $8, %r10
    syscall
    test %rax, %rax
    jnz fail
#endif

spin:
#if defined(BLOCK_PAUSE)
    mov $34, %rax                         # pause()
    syscall
#elif defined(BLOCK_RESTART_READ)
    xor %rax, %rax                        # read(0, byte, 1)
    xor %rdi, %rdi
    lea byte(%rip), %rsi
    mov $1, %rdx
    syscall
    cmp $1, %rax                          # EINTR is a failed restart
    jne fail
    mov $1, %rax                          # write(1, "D\n", 2)
    mov $1, %rdi
    lea msg_d(%rip), %rsi
    mov $2, %rdx
    syscall
    cmp $2, %rax
    jne fail
    xor %rdi, %rdi
    jmp exit
#elif defined(BLOCK_READ) || defined(BLOCK_NESTED_FAULT_READ)
    xor %rax, %rax                        # read(0, byte, 1)
    xor %rdi, %rdi
    lea byte(%rip), %rsi
    mov $1, %rdx
    syscall
    test %rax, %rax
    jz fail                               # EOF: the pipe closed early
#elif defined(BLOCK_MASK_READ)
    xor %rax, %rax                        # read(0, byte, 1)
    xor %rdi, %rdi
    lea byte(%rip), %rsi
    mov $1, %rdx
    syscall
    cmp $1, %rax                          # a masked SIGTERM cannot interrupt
    jne fail
    mov $14, %rax                         # rt_sigprocmask(SIG_UNBLOCK)
    mov $1, %rdi
    lea sigterm_mask(%rip), %rsi
    xor %rdx, %rdx
    mov $8, %r10
    syscall
    jmp fail                              # pending SIGTERM must run handler
#else
    # getppid(): a call carrick serves in ring.
    mov $110, %rax
    syscall
#endif
    jmp spin

handler:
#if defined(BLOCK_NESTED_FAULT_READ)
    mov $-4, %rax                     # no syscall before the nested fault
    xor %r14, %r14
    mov (%r14), %r14                  # synchronously deliver SIGSEGV
    jmp fail
#else
#if defined(BLOCK_HANDLER_READ)
    incq handler_count(%rip)
    cmpq $2, handler_count(%rip)
    je handler_second
#endif
    # The handler-read variant must enter its read without an intervening
    # stdout crossing: that would refresh the host mask at the next entry.
#if !defined(BLOCK_HANDLER_READ)
    # write(1, "T\n", 2), then exit_group(0) from the handler.
    mov $1, %rax
    mov $1, %rdi
    lea msg_t(%rip), %rsi
    mov $2, %rdx
    syscall
#endif
#if defined(BLOCK_RESTART_READ)
    ret
#elif defined(BLOCK_HANDLER_READ)
    xor %rax, %rax                   # read(0, byte, 1) while SIGTERM masked
    xor %rdi, %rdi
    lea byte(%rip), %rsi
    mov $1, %rdx
    syscall
    cmp $1, %rax
    jne fail
    mov $1, %rax
    mov $1, %rdi
    lea msg_d(%rip), %rsi
    mov $2, %rdx
    syscall
    cmp $2, %rax
    jne fail
    ret
#else
    xor %rdi, %rdi
    jmp exit
#endif
#endif

#if defined(BLOCK_HANDLER_READ)
handler_second:
    mov $1, %rax
    mov $1, %rdi
    lea msg_u(%rip), %rsi
    mov $2, %rdx
    syscall
    cmp $2, %rax
    jne fail
    xor %rdi, %rdi
    jmp exit
#endif

fault_handler:
    # ucontext.uc_mcontext.rax = 40 + 13*8 = 144 (x86 Linux ABI).
    cmpq $-4, 144(%rdx)
    jne fail
    mov $1, %rax
    mov $1, %rdi
    lea msg_n(%rip), %rsi
    mov $2, %rdx
    syscall
    cmp $2, %rax
    jne fail
    xor %rdi, %rdi
    jmp exit

restorer:
    mov $15, %rax
    syscall
    ud2

fail:
    mov $99, %rdi
exit:
    mov $231, %rax
    syscall

.data
msg_r: .ascii "R\n"
msg_t: .ascii "T\n"
msg_d: .ascii "D\n"
msg_n: .ascii "N\n"
msg_u: .ascii "U\n"
sigterm_mask: .quad 0x4000
.bss
.align 8
sa_act: .skip 32
byte: .skip 8
handler_count: .skip 8
