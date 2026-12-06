/* Eight rounds of fork: the child exits 0 at once and the parent reaps it
 * with wait4. Each fork's prepare loads, verifies and stores every word of
 * the parent's page tables, so the run's cost is the fork's table work
 * (#3644). Exit 7; 91 a refused fork or wait, 92 a child status that is
 * not a clean exit. */
.global _start
.text
_start:
    mov $8, %r12d
round:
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
    cmpl $0, status(%rip)
    jne bad_status
    dec %r12d
    jnz round
    mov $7, %edi
    jmp exit

child:
    xor %edi, %edi
    jmp exit

bad_status:
    mov $92, %edi
    jmp exit

failure:
    mov $91, %edi
exit:
    mov $231, %eax
    syscall
    ud2

.section .bss
.balign 4
status: .space 4
