/* #925: parent parks in wait4 while its child, inherited onto the idle peer,
 * runs a long userspace interval without a host crossing. The host can kick
 * CPU 1 while the child remains the slot's switched native record. */
.global _start
.text
_start:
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
    mov $3000000000, %rcx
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
.section .bss
.balign 4
status: .space 4
.section .note.GNU-stack,"",@progbits
