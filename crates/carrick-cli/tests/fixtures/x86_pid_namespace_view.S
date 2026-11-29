# The run root's PID-namespace view (#3339). Docker's entrypoint, and the
# init of `unshare --pid --fork`, is PID 1 of its namespace. This program
# writes one byte per value, in this order (each fits a byte at these
# numbers; a value above 255 is truncated, which still differs):
#   root:  getpid, getppid, gettid
#   child: getpid, getppid, gettid       (a fork child, written before it exits)
#   root:  the pid wait4 returned for that child
# then exits 0 (99 on a failed call, 4 on a child that did not exit 0).
# Known answer for an init: 01 00 01 02 01 02 02.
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
    mov $57, %rax                         # fork
    syscall
    test %rax, %rax
    js fail
    jz child
    mov %rax, child_pid(%rip)
    mov $61, %rax                         # wait4(child, &status, 0, NULL)
    mov child_pid(%rip), %rdi
    lea status(%rip), %rsi
    xor %rdx, %rdx
    xor %r10, %r10
    syscall
    cmp child_pid(%rip), %rax
    jne fail
    call put
    mov status(%rip), %eax
    test %eax, %eax
    jnz bad_status
    xor %rdi, %rdi
    jmp exit
child:
    mov $39, %rax
    syscall
    call put
    mov $110, %rax
    syscall
    call put
    mov $186, %rax
    syscall
    call put
    xor %rdi, %rdi
    jmp exit

# Write the low byte of %rax to stdout.
put:
    test %rax, %rax
    js fail
    mov %al, byte(%rip)
    mov $1, %rax
    mov $1, %rdi
    lea byte(%rip), %rsi
    mov $1, %rdx
    syscall
    cmp $1, %rax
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

.bss
.align 8
child_pid: .skip 8
status: .skip 8
byte: .skip 8
