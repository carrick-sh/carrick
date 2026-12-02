# Native Linux and KVM witness for an interrupted host-object write.
# Duplicate stdout so the CPL0 resolver must use HostObjectWriteCrossing.
# Fill its host pipe in nonblocking mode, restore blocking mode, then write
# one byte. SIGTERM's SA_RESTART handler reports T on stderr and returns;
# the parent drains stdout, allowing the original write to finish.
.global _start
.text
_start:
    lea handler(%rip), %rax
    mov %rax, sa_act(%rip)
    movq $0x14000000, sa_act+8(%rip)
    lea restorer(%rip), %rax
    mov %rax, sa_act+16(%rip)
    mov $13, %rax
    mov $15, %rdi
    lea sa_act(%rip), %rsi
    xor %rdx, %rdx
    mov $8, %r10
    syscall
    test %rax, %rax
    jnz fail

    mov $32, %rax                     # dup(stdout) -> host-object alias
    mov $1, %rdi
    syscall
    test %rax, %rax
    js fail
    mov %rax, %r12

    mov $72, %rax                     # fcntl(alias, F_SETFL, O_NONBLOCK)
    mov %r12, %rdi
    mov $4, %rsi
    mov $2048, %rdx
    syscall
    test %rax, %rax
    js fail

    mov $1024, %r13                   # bounded even if output is captured
fill:
    mov $1, %rax
    mov %r12, %rdi
    lea fill_bytes(%rip), %rsi
    mov $4096, %rdx
    syscall
    cmp $4096, %rax
    jne 1f
    dec %r13
    jz fail
    jmp fill
1:
    cmp $-11, %rax                    # EAGAIN: host pipe is full
    jne fail

    mov $72, %rax                     # restore blocking mode
    mov %r12, %rdi
    mov $4, %rsi
    xor %rdx, %rdx
    syscall
    test %rax, %rax
    js fail

    mov $1, %rax                      # B: next syscall blocks
    mov $2, %rdi
    lea msg_b(%rip), %rsi
    mov $2, %rdx
    syscall
    cmp $2, %rax
    jne fail

    mov $1, %rax                      # private host-object write crossing
    mov %r12, %rdi
    lea byte(%rip), %rsi
    mov $1, %rdx
    syscall
    cmp $1, %rax
    jne fail
    mov $1, %rax
    mov $2, %rdi
    lea msg_d(%rip), %rsi
    mov $2, %rdx
    syscall
    cmp $2, %rax
    jne fail
    xor %rdi, %rdi
    jmp exit

handler:
    mov $1, %rax
    mov $2, %rdi
    lea msg_t(%rip), %rsi
    mov $2, %rdx
    syscall
    ret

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
msg_b: .ascii "B\n"
msg_t: .ascii "T\n"
msg_d: .ascii "D\n"
byte: .ascii "X"
sa_act: .quad 0, 0, 0, 0
.bss
.align 8
fill_bytes: .skip 4096
