/* #4010: the host-kick twin of `native_idle_peer_spin.S`, shared by KVM and
 * the soft x86 CPU (`common/idle_peer_host_kick.rs`). The
 * root ignores SIGHUP, so a host SIGHUP reaches the guest only as the signal
 * pump's kick of every executor. The parent then parks in wait4 while its
 * child, inherited onto the idle peer (root affinity: CPU 1 only), spins in
 * userspace with no host crossing: the kick lands on a stopped idle peer
 * whose slot still holds the child's switched native record. */
#ifndef SPIN_COUNT
#define SPIN_COUNT 400000000
#endif
.global _start
.text
_start:
    mov $1, %edi
    lea ignore_sighup(%rip), %rsi
    xor %edx, %edx
    mov $8, %r10d
    mov $13, %eax
    syscall
    test %eax, %eax
    jnz failure
    mov $57, %eax
    syscall
    test %eax, %eax
    js failure
    jz child
    mov %eax, %edi
    lea status(%rip), %rsi
    xor %edx, %edx
    xor %r10d, %r10d
    mov $61, %eax
    syscall
    test %eax, %eax
    js failure
    mov status(%rip), %edi
    test $127, %edi
    jnz failure
    shr $8, %edi
    jmp exit
child:
    mov $SPIN_COUNT, %rcx
1:
    dec %rcx
    jnz 1b
    mov $7, %edi
    mov $60, %eax
    syscall
    ud2
failure:
    mov $91, %edi
exit:
    mov $231, %eax
    syscall
    ud2
.section .data
.balign 8
/* struct kernel_sigaction: SIG_IGN, no flags, no restorer, empty mask. */
ignore_sighup: .quad 1, 0, 0, 0
.section .bss
.balign 4
status: .space 4
.section .note.GNU-stack,"",@progbits
