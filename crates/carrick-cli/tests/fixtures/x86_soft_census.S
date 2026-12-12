/* Soft-census witness (#3935): the DIV at census_div runs three times in the
 * complex-step helper; a dropped soft x86 vCPU writes it to the census file.
 * Native Linux runs the same static ELF: exit status 2 (100 mod 7). */
.intel_syntax noprefix
.global _start
.global census_div
.section .text
_start:
    mov ecx, 3
again:
    xor edx, edx
    mov eax, 100
    mov ebx, 7
census_div:
    div ebx
    dec ecx
    jnz again
    mov edi, edx
    mov eax, 60
    syscall
.section .note.GNU-stack,"",@progbits
