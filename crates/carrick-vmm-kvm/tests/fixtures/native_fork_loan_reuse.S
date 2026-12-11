/* #3105: a live fork loan (`ForkLoanPending`) blocks owed-return settlement
 * while a sibling faults on a fresh anonymous window of the same size as an
 * unmapped window. The leader maps `old_map` (1 MiB), touches it, clones a
 * sibling, writes marker 1, unmaps `old_map` (creating an owed return on this
 * MM), maps `new_map` (1 MiB) without touching it, and calls `fork()`. The
 * host serves `lend` and holds `reserve` (where the parent root is published
 * fork-pending). While `reserve` is held, the sibling touches `new_map`:
 * `prepare_native_backing_grant` sees `ForkLoanPending` + live owed returns on
 * this MM and must park the sibling on `PendingEdit` with zero fresh memslots.
 * Once the host serves `reserve` and the fork commits, the sibling wakes,
 * settles the owed return, and reclaims `old_map`'s vacated 1 MiB slot.
 */
.global _start
.text
_start:
    xor %edi, %edi
    mov $1048576, %esi
    mov $3, %edx
    mov $0x22, %r10d
    mov $-1, %r8
    xor %r9d, %r9d
    mov $9, %eax
    syscall
    test %rax, %rax
    js failure
    mov %rax, old_map(%rip)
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

    mov old_map(%rip), %rdi
    mov $1048576, %esi
    mov $11, %eax
    syscall
    test %rax, %rax
    jne failure

    mov old_map(%rip), %rdi
    add $67108864, %rdi
    mov $1048576, %esi
    mov $3, %edx
    mov $0x22, %r10d
    mov $-1, %r8
    xor %r9d, %r9d
    mov $9, %eax
    syscall
    test %rax, %rax
    js failure
    mov %rax, new_map(%rip)

    movb $1, marker(%rip)
    call write_marker

    mov $57, %eax
    syscall
    test %rax, %rax
    jz child
    js failure
    mov %rax, %r12
    movb $2, marker(%rip)
    call write_marker
    mov $7, %edi
    mov $231, %eax
    syscall
    ud2

child:
    xor %edi, %edi
    mov $231, %eax
    syscall
    ud2

sibling:
    mov new_map(%rip), %rax
    movq $0x62, (%rax)
    mov $1, %edi
    lea sib_marker(%rip), %rsi
    mov $1, %edx
    mov $1, %eax
    syscall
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

.data
sib_marker: .byte 0x77
.bss
.balign 4096
old_map: .space 8
new_map: .space 8
marker: .space 8
sibling_tid: .space 8
tls: .space 256
.balign 16
thread_stack: .space 16384
thread_stack_top:
.section .note.GNU-stack,"",@progbits
