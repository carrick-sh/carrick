/* #3623: a live sibling's first touch links a new page table in the parent
 * while the leader's fork is between its census and its copy. The leader maps
 * 8 MiB and touches only its first page, so the page 4 MiB in has no table
 * yet. It clones a sibling, writes marker 1, then forks. The host holds the
 * fork at its stock crossing, runs the sibling, which touches the page 4 MiB
 * in and then stops at a native service, and only then serves the crossing.
 * The leader writes marker 2 with the fork's result in r12, and the host
 * observer requires it to be a child pid, never -ENOMEM.
 */
.global _start
.text
_start:
    xor %edi, %edi
    mov $8388608, %esi
    mov $3, %edx
    mov $0x22, %r10d
    mov $-1, %r8
    xor %r9d, %r9d
    mov $9, %eax
    syscall
    test %rax, %rax
    js failure
    mov %rax, region(%rip)
    movq $0x51, (%rax)

    mov $0x013d0f00, %edi
    lea thread_stack_top(%rip), %rsi
    lea sibling_tid(%rip), %rdx
    lea sibling_tid(%rip), %r10
    lea tls(%rip), %r8
    mov $56, %eax
    syscall
    test %rax, %rax
    jz sibling
    js failure
    mov %rax, %r12

    movb $1, marker(%rip)
    call write_marker

    mov $57, %eax
    syscall
    test %rax, %rax
    jz child
    mov %rax, %r12
    movb $2, marker(%rip)
    call write_marker
    mov $7, %edi
    mov $231, %eax
    syscall
    ud2

child:
    mov region(%rip), %rax
    mov (%rax), %rbx
    cmp $0x51, %rbx
    jne failure
    xor %edi, %edi
    mov $231, %eax
    syscall
    ud2

sibling:
    mov region(%rip), %rax
    add $4194304, %rax
    movq $0x62, (%rax)
#ifdef SIBLING_SYSCALL_TRAP
    /* Forwarded syscall (SyscallTrap) that never calls MmPortal::begin. */
    mov $1, %edi
    lea marker(%rip), %rsi
    mov $1, %edx
    mov $1, %eax
    syscall
#else
    lea entropy(%rip), %rdi
    mov $8, %esi
    xor %edx, %edx
    mov $318, %eax
    syscall
#endif
    mov $60, %eax
    xor %edi, %edi
    syscall
    ud2

failure:
    mov $91, %edi
    mov $231, %eax
    syscall
    ud2

write_marker:
    mov $1, %edi
    lea marker(%rip), %rsi
    mov $1, %edx
    mov $1, %eax
    syscall
    ret

.bss
.balign 4096
region: .space 8
marker: .space 8
sibling_tid: .space 8
entropy: .space 8
tls: .space 256
.balign 16
thread_stack: .space 16384
thread_stack_top:
