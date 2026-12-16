/* #2991: write "A\n", map an untouched anonymous page, write it (triggering a
 * user #PF -> carrick_x86_user_page_fault -> OWNER_GRANT_PORT while on the TSS
 * RSP0 fault stack with fault_active=1), then spin in user space with no host
 * crossing, write "B\n", and exit 7. */
.intel_syntax noprefix
.global _start
.section .text
_start:
    /* write(1, "A\n", 2) */
    mov eax, 1
    mov edi, 1
    lea rsi, [rip + first]
    mov edx, 2
    syscall

    /* mmap(NULL, 4096, PROT_READ|PROT_WRITE(3), MAP_PRIVATE|MAP_ANONYMOUS(0x22), -1, 0) */
    mov eax, 9
    xor edi, edi
    mov esi, 4096
    mov edx, 3
    mov r10d, 0x22
    mov r8, -1
    xor r9d, r9d
    syscall
    cmp rax, -4096
    jae 9f

    /* First touch: user #PF -> OWNER_GRANT_PORT on TSS RSP0 fault stack. */
    mov qword ptr [rax], 0x55

    /* Crossing-free user spin: only a deferred reschedule kick reaches host. */
    mov rcx, 3000000000
1:
    dec rcx
    jnz 1b

    /* write(1, "B\n", 2) */
    mov eax, 1
    mov edi, 1
    lea rsi, [rip + second]
    mov edx, 2
    syscall

    /* exit_group(7) */
    mov eax, 231
    mov edi, 7
    syscall
9:
    mov eax, 231
    mov edi, 99
    syscall
.section .rodata
first:
    .ascii "A\n"
second:
    .ascii "B\n"
.section .note.GNU-stack,"",@progbits
