# The run root's PID-namespace view (#3339). Docker's entrypoint, and the
# init of `unshare --pid --fork` run through `setsid`, is PID 1 of its
# namespace and leads its own session and process group. This program writes
# the low byte of each value, in this order (a failed call's -errno shows as
# its low byte, so it still differs):
#   root:  getpid, getppid, gettid, getpgid(0), getsid(0), kill(1, 0),
#          tgkill(1, 1, 0), set_tid_address(&word), rt_sigprocmask(block
#          SIGCHLD)
#   child: getpid, getppid, gettid, the CLONE_CHILD_SETTID word, getpgid(0),
#          getsid(0)                     (written before it exits)
#   root:  rt_sigtimedwait's signal and the SIGCHLD si_pid, waitid(WNOWAIT)'s
#          return and si_pid, the pid wait4 returned
# then exits 0 (99 on a failed write, 4 on a child that did not exit 0).
# Known answer for an init: 01 00 01 01 01 00 00 01 00 | 02 01 02 02 01 01 |
# 11 02 00 02 02.
.global _start
.text
_start:
    mov $39, %rax                         # getpid
    syscall
    call put
    mov $110, %rax                        # getppid
    syscall
    call put
    mov $186, %rax                        # gettid
    syscall
    call put
    mov $121, %rax                        # getpgid(0)
    xor %rdi, %rdi
    syscall
    call put
    mov $124, %rax                        # getsid(0)
    xor %rdi, %rdi
    syscall
    call put
    mov $62, %rax                         # kill(1, 0)
    mov $1, %rdi
    xor %rsi, %rsi
    syscall
    call put
    mov $234, %rax                        # tgkill(1, 1, 0)
    mov $1, %rdi
    mov $1, %rsi
    xor %rdx, %rdx
    syscall
    call put
    mov $218, %rax                        # set_tid_address(&clear_tid)
    lea clear_tid(%rip), %rdi
    syscall
    call put
    mov $14, %rax                         # rt_sigprocmask(SIG_BLOCK, {SIGCHLD}, NULL, 8)
    xor %rdi, %rdi
    lea chld_mask(%rip), %rsi
    xor %rdx, %rdx
    mov $8, %r10
    syscall
    call put
    mov $56, %rax                         # clone(SIGCHLD | CLONE_CHILD_SETTID, 0, NULL, &child_tid, 0)
    mov $0x01000011, %rdi
    xor %rsi, %rsi
    xor %rdx, %rdx
    lea child_tid(%rip), %r10
    xor %r8, %r8
    syscall
    test %rax, %rax
    js fail
    jz child
    mov %rax, child_pid(%rip)
    mov $128, %rax                        # rt_sigtimedwait({SIGCHLD}, &info, NULL, 8)
    lea chld_mask(%rip), %rdi
    lea info(%rip), %rsi
    xor %rdx, %rdx
    mov $8, %r10
    syscall
    call put
    movslq info+16(%rip), %rax            # si_pid
    call put
    mov $247, %rax                        # waitid(P_PID, child, &info2, WEXITED | WNOWAIT, NULL)
    mov $1, %rdi
    mov child_pid(%rip), %rsi
    lea info2(%rip), %rdx
    mov $0x01000004, %r10
    xor %r8, %r8
    syscall
    call put
    movslq info2+16(%rip), %rax           # si_pid
    call put
    mov $61, %rax                         # wait4(child, &status, 0, NULL)
    mov child_pid(%rip), %rdi
    lea status(%rip), %rsi
    xor %rdx, %rdx
    xor %r10, %r10
    syscall
    call put
    mov status(%rip), %eax
    test %eax, %eax
    jnz bad_status
    xor %rdi, %rdi
    jmp exit
child:
    mov $39, %rax                         # getpid
    syscall
    call put
    mov $110, %rax                        # getppid
    syscall
    call put
    mov $186, %rax                        # gettid
    syscall
    call put
    mov child_tid(%rip), %eax             # what CLONE_CHILD_SETTID stored
    call put
    mov $121, %rax                        # getpgid(0)
    xor %rdi, %rdi
    syscall
    call put
    mov $124, %rax                        # getsid(0)
    xor %rdi, %rdi
    syscall
    call put
    xor %rdi, %rdi
    jmp exit

# Write the low byte of %rax to stdout.
put:
    mov %al, byte(%rip)
    lea byte(%rip), %rsi
    mov $1, %rdx
    jmp write_out

# Write %rdx bytes at %rsi to stdout, all of them or fail.
write_out:
    mov $1, %rax
    mov $1, %rdi
    syscall
    cmp %rdx, %rax
    jne fail
    ret

bad_status:
    mov $4, %rdi
    jmp exit
fail:
    mov $99, %rdi
exit:
    mov $231, %rax
    syscall
    ud2

.data
.align 8
chld_mask: .quad 0x10000                  # SIGCHLD (17) is bit 16

.bss
.align 8
child_pid: .skip 8
status: .skip 8
byte: .skip 8
clear_tid: .skip 8
child_tid: .skip 8
info: .skip 128
info2: .skip 128
