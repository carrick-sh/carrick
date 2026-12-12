/* Map the run's implicit stdin. The native harness supplies /dev/null,
 * which returns ENODEV. Carrick's published implicit stream stages a
 * MapPrivate record but has no retained mapping source; the host refuses.
 * Report the exact guest errno as the exit status. */
.text
.globl _start
_start:
    mov $9, %eax             /* mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, 0, 0) */
    xor %edi, %edi
    mov $4096, %esi
    mov $1, %edx
    mov $2, %r10d
    xor %r8d, %r8d
    xor %r9d, %r9d
    syscall
    mov $255, %edi           /* Success or an errno that cannot fit. */
    cmp $-254, %rax
    jb 1f
    neg %eax
    mov %eax, %edi
1:
    mov $231, %eax           /* exit_group */
    syscall
    ud2
