/* A real CPL0 sibling warms the old anonymous mapping and stops at a native
 * service. The leader unmaps it and maps a fresh window while that CPU cannot
 * serve its shootdown. After the sibling reenters, a second remap can reuse a
 * vacated slot. Markers are physical write boundaries for the host observer.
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

    movb $1, marker(%rip)
    call write_marker

    mov old_map(%rip), %rdi
    mov $1048576, %esi
    mov $11, %eax
    syscall
    test %rax, %rax
    jne failure
    mov old_map(%rip), %rdi
    add $67108864, %rdi
    call map_window
    mov %rax, next_map(%rip)
    movq $0x62, (%rax)
    movb $2, marker(%rip)
    call write_marker

    /* The host resumes the stopped sibling before letting this lane advance. */
    mov next_map(%rip), %rdi
    mov $1048576, %esi
    mov $11, %eax
    syscall
    test %rax, %rax
    jne failure
    mov next_map(%rip), %rdi
    add $67108864, %rdi
    call map_window
    movq $0x73, (%rax)
    movb $3, marker(%rip)
    call write_marker
    mov $7, %edi
    mov $231, %eax
    syscall
    ud2

sibling:
    mov old_map(%rip), %rax
    mov (%rax), %rbx
    cmp $0x51, %rbx
    jne failure
    lea entropy(%rip), %rdi
    mov $8, %esi
    xor %edx, %edx
    mov $318, %eax
    syscall
    mov $60, %eax
    xor %edi, %edi
    syscall
    ud2

map_window:
    mov $1048576, %esi
    mov $3, %edx
    mov $0x22, %r10d
    mov $-1, %r8
    xor %r9d, %r9d
    mov $9, %eax
    syscall
    test %rax, %rax
    js failure
    ret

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
old_map: .space 8
next_map: .space 8
marker: .space 8
sibling_tid: .space 8
entropy: .space 8
tls: .space 256
.balign 16
thread_stack: .space 16384
thread_stack_top:
