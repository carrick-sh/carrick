/* Real Linux nanosleep through the production CPL0 scheduler and timer.
 * One millisecond per round keeps the timer path active without a spin.
 */
#ifndef LOOP_COUNT
#define LOOP_COUNT 16
#endif
.global _start
.text
_start:
    mov $LOOP_COUNT, %r12d
round:
    mov $35, %eax               /* nanosleep */
    lea request(%rip), %rdi
    xor %esi, %esi
    syscall
    test %rax, %rax
    jnz failure
    dec %r12d
    jnz round
    xor %edi, %edi
    jmp exit
failure:
    mov $91, %edi
exit:
    mov $231, %eax              /* exit_group */
    syscall
    ud2
.section .rodata
.align 8
request:
    .quad 0, 1000000
