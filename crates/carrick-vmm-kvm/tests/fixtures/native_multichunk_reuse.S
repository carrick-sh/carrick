/* #3105: a multi-chunk owed return (> SETTLEMENT_CHUNK_PAGES = 512 pages)
 * vacates its trailing 1 MiB slot only on chunk 2. The guest maps 3 MiB
 * (768 pages), touches page 0 (allocating a 2 MiB window) and page 512
 * (allocating a 1 MiB window), writes marker 1 so the host records
 * `live_memslots`, unmaps all 3 MiB into one 768-page owed return, then maps
 * and touches a fresh 1 MiB window. `prepare_native_backing_grant` must drain
 * remaining bounded 512-page chunks until the 1 MiB slot is vacated rather
 * than allocating a fresh memslot after chunk 1.
 */
.global _start
.text
_start:
    xor %edi, %edi
    mov $3145728, %esi          /* 3 MiB = 768 pages */
    mov $3, %edx                /* PROT_READ | PROT_WRITE */
    mov $0x22, %r10d            /* MAP_PRIVATE | MAP_ANONYMOUS */
    mov $-1, %r8
    xor %r9d, %r9d
    mov $9, %eax                /* mmap */
    syscall
    test %rax, %rax
    js failure
    mov %rax, old_map(%rip)
    movq $0x51, (%rax)          /* 2 MiB window [0, 2 MiB) */
    movq $0x52, 2097152(%rax)   /* 1 MiB window [2 MiB, 3 MiB) */
    mov $1, %r12

    movb $1, marker(%rip)
    call write_marker

    mov old_map(%rip), %rdi
    mov $3145728, %esi          /* munmap all 3 MiB -> 768-page owed return */
    mov $11, %eax
    syscall
    test %rax, %rax
    jne failure

    mov old_map(%rip), %rdi
    add $67108864, %rdi         /* fresh VA +64 MiB */
    mov $1048576, %esi          /* 1 MiB: only vacated by chunk 2 */
    mov $3, %edx
    mov $0x22, %r10d
    mov $-1, %r8
    xor %r9d, %r9d
    mov $9, %eax
    syscall
    test %rax, %rax
    js failure
    movq $0x63, (%rax)

    movb $2, marker(%rip)
    call write_marker
    xor %edi, %edi
    mov $231, %eax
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
old_map: .space 8
marker: .space 8
.section .note.GNU-stack,"",@progbits
