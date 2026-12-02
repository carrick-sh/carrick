/* Production retained-owner authentication: publish a live root marker, then
 * retire that exact task through exit_group. The host samples its stopped
 * control before and after the real retirement boundary. */
.global _start
.text
_start:
    mov $1, %r12d                 /* run_to_marker's positive root witness */
    mov $1, %eax
    mov $1, %edi
    lea marker(%rip), %rsi
    mov $1, %edx
    syscall
    mov $231, %eax
    xor %edi, %edi
    syscall
    ud2
.section .rodata
marker: .byte 1
