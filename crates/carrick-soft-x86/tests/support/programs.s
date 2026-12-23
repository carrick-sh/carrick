# Five little programs for `retired_fixtures_run_over_soft_memory`, in Intel's syntax. Each ends with
# `exit_group`, and 37 means that all was well.

# Writes a line, and ends with 21.
.globl hello_begins, hello_ends
hello_begins:
    lea rsi, [rip + 1f]
    mov eax, 1
    mov edi, 1
    mov edx, 14
    syscall
    mov eax, 231
    mov edi, 21
    xor esi, esi
    xor edx, edx
    syscall
1:  .ascii "native-elf ok\n"
hello_ends:

# WRPKRU without protection keys is an undefined instruction.
.globl pkru_begins, pkru_ends
pkru_begins:
    xor ecx, ecx
    xor edx, edx
    mov eax, 3
    wrpkru
    rdpkru
    mov edi, 1
    mov eax, 231
    syscall
pkru_ends:

# RDSSP without shadow stacks does nothing: neither to its register nor to the flags.
.globl rdssp_begins, rdssp_ends
rdssp_begins:
    movabs rax, 0x1122334455667788
    mov r10d, 0x8d5
    push r10
    popfq
    pushfq
    pop r11
    rdsspq rax
    pushfq
    pop r12
    movabs r13, 0x1122334455667788
    mov edi, 1
    cmp rax, r13
    jne 1f
    mov edi, 2
    cmp r12, r11
    jne 1f
    movabs rcx, 0x8877665544332211
    pushfq
    pop r11
    rdsspd ecx
    pushfq
    pop r12
    movabs r13, 0x8877665544332211
    mov edi, 3
    cmp rcx, r13
    jne 1f
    mov edi, 4
    cmp r12, r11
    jne 1f
    mov edi, 37
1:  mov eax, 231
    syscall
rdssp_ends:

# 10,000 calls.
.globl calls_begins, calls_ends
calls_begins:
    mov r12d, 10000
1:  call 2f
    dec r12d
    jne 1b
    mov eax, 231
    mov edi, 37
    syscall
2:  ret
calls_ends:

# A block that uses XMM0, reached by a jump from one that doesn't.
.globl xstate_begins, xstate_ends
xstate_begins:
    mov eax, 37
    movq xmm0, rax
    xor ebx, ebx
    mov eax, 39
    syscall
1:  movq rcx, xmm0
    test ebx, ebx
    jne 2f
    mov ebx, 1
    mov eax, 39
    syscall
    xor eax, eax
    jmp 1b
2:  mov edi, ecx
    mov eax, 231
    syscall
xstate_ends:
