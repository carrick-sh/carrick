/* Crossing-receipt witness (#3948 L4b): two one-byte rendezvous writes with
 * distinct bytes, then exit_group(0). The host probes the receipt of the
 * first write's stop; the second marker proves the seat still serves. */
.global _start
.text
_start:
    mov $1, %r12d                 /* run_to_marker's positive root witness */
    mov $1, %eax
    mov $1, %edi
    lea first(%rip), %rsi
    mov $1, %edx
    syscall
    mov $1, %eax
    mov $1, %edi
    lea second(%rip), %rsi
    mov $1, %edx
    syscall
    mov $231, %eax
    xor %edi, %edi
    syscall
    ud2
.section .rodata
first: .byte 1
second: .byte 2
