# Native x86 Linux oracle for #3543: a process that leaves its group forks.
# Child A calls setsid(2), child B setpgid(0, 0); each then forks a
# grandchild that exits 5 and reaps it. The root reaps both children,
# writes S\n and exits 7. A child exits 21 for a refused setsid/setpgid,
# 22 for a refused fork and 23 for a wrong grandchild status; the root
# exits with the first child's nonzero status.
.global _start
.text
_start:
    mov $112, %r13          # child A: setsid
    call spawn
    mov $109, %r13          # child B: setpgid(0, 0)
    call spawn
    mov $1, %rax
    mov $1, %rdi
    lea ok(%rip), %rsi
    mov $2, %rdx
    syscall
    mov $7, %rdi
    jmp exit

# Fork a child that runs the identity call in %r13, forks and reaps a
# grandchild, and exits 0. The parent reaps it and returns on status 0.
spawn:
    mov $57, %rax
    syscall
    test %rax, %rax
    js fork_failed
    jz child
    mov %rax, %rdi
    lea -16(%rsp), %rsi
    xor %edx, %edx
    xor %r10d, %r10d
    mov $61, %rax
    syscall
    mov -16(%rsp), %eax
    shr $8, %eax
    and $0xff, %eax
    test %eax, %eax
    jnz child_failed
    ret
child_failed:
    mov %eax, %edi
    jmp exit
child:
    mov %r13, %rax
    xor %edi, %edi
    xor %esi, %esi
    syscall
    test %rax, %rax
    js identity_failed
    mov $57, %rax
    syscall
    test %rax, %rax
    js fork_failed
    jz grandchild
    mov %rax, %rdi
    lea -32(%rsp), %rsi
    xor %edx, %edx
    xor %r10d, %r10d
    mov $61, %rax
    syscall
    mov -32(%rsp), %eax
    shr $8, %eax
    and $0xff, %eax
    cmp $5, %eax
    jne status_failed
    xor %edi, %edi
    jmp exit
grandchild:
    mov $5, %rdi
    jmp exit
identity_failed:
    mov $21, %rdi
    jmp exit
fork_failed:
    mov $22, %rdi
    jmp exit
status_failed:
    mov $23, %rdi
exit:
    mov $231, %rax
    syscall
    ud2
.section .rodata
ok: .ascii "S\n"
