/* The policy kills the forwarded getcwd. Reaching exit_group is failure. */
.global _start
.text
_start:
    lea cwd_buffer(%rip), %rdi
    mov $64, %esi
    mov $79, %eax                 /* x86 getcwd, canonical 17 */
    syscall
    mov $91, %edi                /* the signal death must prevent return */
    mov $231, %eax
    syscall
    ud2
.bss
.balign 8
cwd_buffer: .zero 64
