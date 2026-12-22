# x86_64 witness for #4412 / #4413 finding 1(a):
# Root forks a child on a single CPU (`ROOT_AFFINITY_LOADED`) and waits for it
# with wait4(child, &status, 0, NULL). The child writes to stdout (a host file)
# twice and exits 0. While the child runs, the carrier publishes a process-
# directed SIGTERM when `loaded_ring_owner_control` returns None (the root is
# parked, the child is on CPU 0).
#
# Without finding 1(a)'s fix (using `mark_pending_host_kick` instead of
# `mark_pending_host_work`), the child's write(1, ...) or exit_group(0) reruns
# forever because each exit settles the doorbell and each next entry marks it
# again while the root stays parked. With the fix, the child completes and
# exits 0, the root reaps it, writes "P\n", and either takes SIGTERM or exits.
# Expected stdout: "CC\nP\n" (or "CCT\n" if SIGTERM handler runs before "P\n");
# in fact we catch SIGTERM in a returning handler that writes "T\n", so the
# root completes wait4, writes "P\n", and exits 0.
.global _start
.text
_start:
    # Pre-fault stack page.
    sub $4096, %rsp
    movq $0, (%rsp)
    add $4096, %rsp

    # Install catching SIGTERM handler with SA_RESTORER | SA_RESTART (0x14000000)
    # so wait4 restarts cleanly if SIGTERM arrives during wait4.
    lea handler(%rip), %rax
    mov %rax, sa_act(%rip)
    movq $0x14000000, sa_act+8(%rip)
    lea restorer(%rip), %rax
    mov %rax, sa_act+16(%rip)
    movq $0, sa_act+24(%rip)

    mov $13, %rax           # rt_sigaction(SIGTERM=15, &sa_act, NULL, 8)
    mov $15, %rdi
    lea sa_act(%rip), %rsi
    xor %rdx, %rdx
    mov $8, %r10
    syscall
    test %rax, %rax
    jnz fail

    # fork()
    mov $57, %rax
    syscall
    test %rax, %rax
    js fail
    jz child

    # Parent: wait4(child, &status, 0, NULL)
    mov %rax, %rdi
    lea status(%rip), %rsi
    xor %rdx, %rdx
    xor %r10, %r10
    mov $61, %rax
    syscall
    test %rax, %rax
    js fail
    mov status(%rip), %eax
    test %eax, %eax         # WIFEXITED(status) && WEXITSTATUS(status) == 0
    jnz fail

    # write(1, "P\n", 2)
    mov $1, %rax
    mov $1, %rdi
    lea msg_p(%rip), %rsi
    mov $2, %rdx
    syscall
    cmp $2, %rax
    jne fail

    xor %rdi, %rdi
    jmp exit

child:
    # Write "C" twice to stdout (host file). First write lets the host hook
    # know the child is on CPU 0 before publishing SIGTERM; subsequent writes
    # and exit_group(0) must still make progress.
    mov $1, %rax
    mov $1, %rdi
    lea msg_c(%rip), %rsi
    mov $1, %rdx
    syscall
    cmp $1, %rax
    jne child_fail

    mov $1, %rax
    mov $1, %rdi
    lea msg_c(%rip), %rsi
    mov $1, %rdx
    syscall
    cmp $1, %rax
    jne child_fail

    xor %rdi, %rdi
    jmp exit

child_fail:
    mov $42, %rdi
exit:
    mov $231, %rax
    syscall

handler:
    mov $1, %rax
    mov $1, %rdi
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
    jmp exit

.data
msg_c: .ascii "C"
msg_p: .ascii "P\n"
msg_t: .ascii "T\n"
.bss
.align 8
sa_act: .skip 32
status: .skip 8
