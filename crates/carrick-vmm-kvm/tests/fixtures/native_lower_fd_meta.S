/* #3963: fd metadata calls on an O_RDONLY descriptor of an immutable-lower
 * image file copy the file up and apply to the upper, never to the shared
 * lower. Rows (Docker overlay2 oracle): fchmod, fchown, futimens
 * (utimensat(fd, NULL, ..)) and fsetxattr through a read-only fd each answer
 * 0; fstat(fd) and stat(path) then report the new mode, owner and mtime with
 * st_ino unchanged; fgetxattr(fd) reads the value back. The fd's file
 * position (3, set before the first metadata call) survives the copy-up:
 * lseek(fd, 0, SEEK_CUR) is still 3 and the next read returns the bytes
 * pread saw at offset 3 on the lower. Each failed step
 * exits with its number and writes the failing value (8 bytes) to stderr. */
.global _start
.text
_start:
    mov $-100, %edi                 /* openat(AT_FDCWD, "/etc/passwd", O_RDONLY) */
    lea p_passwd(%rip), %rsi
    xor %edx, %edx
    xor %r10d, %r10d
    mov $257, %eax
    syscall
    mov $10, %edi
    test %rax, %rax
    js report
    mov %rax, %r14

    mov %r14, %rdi                  /* fstat(fd, &st) -> st_ino in %r12 */
    lea st(%rip), %rsi
    mov $5, %eax
    syscall
    mov $11, %edi
    test %rax, %rax
    jnz report
    mov st+8(%rip), %r12

    mov %r14, %rdi                  /* pread64(fd, pre, 8, 3) == 8 (lower bytes) */
    lea pre(%rip), %rsi
    mov $8, %edx
    mov $3, %r10d
    mov $17, %eax
    syscall
    mov $16, %edi
    cmp $8, %rax
    jne report

    mov %r14, %rdi                  /* lseek(fd, 3, SEEK_SET) == 3 */
    mov $3, %esi
    xor %edx, %edx
    mov $8, %eax
    syscall
    mov $17, %edi
    cmp $3, %rax
    jne report

    mov %r14, %rdi                  /* fchmod(fd, 0600) */
    mov $0600, %esi
    mov $91, %eax
    syscall
    mov $12, %edi
    test %rax, %rax
    jnz report

    mov %r14, %rdi                  /* fchown(fd, 1, 2) */
    mov $1, %esi
    mov $2, %edx
    mov $93, %eax
    syscall
    mov $13, %edi
    test %rax, %rax
    jnz report

    mov %r14, %rdi                  /* utimensat(fd, NULL, times, 0) == futimens */
    xor %esi, %esi
    lea times(%rip), %rdx
    xor %r10d, %r10d
    mov $280, %eax
    syscall
    mov $14, %edi
    test %rax, %rax
    jnz report

    mov %r14, %rdi                  /* fsetxattr(fd, "user.fdmeta", "v1", 2, 0) */
    lea x_name(%rip), %rsi
    lea x_value(%rip), %rdx
    mov $2, %r10d
    xor %r8d, %r8d
    mov $190, %eax
    syscall
    mov $15, %edi
    test %rax, %rax
    jnz report

    mov %r14, %rdi                  /* fstat(fd, &st) */
    lea st(%rip), %rsi
    mov $5, %eax
    syscall
    mov $20, %edi
    test %rax, %rax
    jnz report
    xor %r15d, %r15d
    call check_stat                 /* steps 21..26 */

    mov $-100, %edi                 /* newfstatat(AT_FDCWD, "/etc/passwd", &st, 0) */
    lea p_passwd(%rip), %rsi
    lea st(%rip), %rdx
    xor %r10d, %r10d
    mov $262, %eax
    syscall
    mov $30, %edi
    test %rax, %rax
    jnz report
    add $10, %r15d                  /* path stat steps 31..36 */
    call check_stat

    mov %r14, %rdi                  /* fgetxattr(fd, "user.fdmeta", buf, 16) == 2, "v1" */
    lea x_name(%rip), %rsi
    lea buf(%rip), %rdx
    mov $16, %r10d
    mov $193, %eax
    syscall
    mov $40, %edi
    cmp $2, %rax
    jne report
    movzwl buf(%rip), %eax
    mov $41, %edi
    cmp $0x3176, %eax               /* "v1" little-endian */
    jne report

    mov %r14, %rdi                  /* lseek(fd, 0, SEEK_CUR) == 3 */
    xor %esi, %esi
    mov $1, %edx
    mov $8, %eax
    syscall
    mov $42, %edi
    cmp $3, %rax
    jne report

    mov %r14, %rdi                  /* read(fd, buf, 8) == 8, the bytes at 3 */
    lea buf(%rip), %rsi
    mov $8, %edx
    xor %eax, %eax
    syscall
    mov $43, %edi
    cmp $8, %rax
    jne report
    mov buf(%rip), %rax
    mov $44, %edi
    cmp pre(%rip), %rax
    jne report

    xor %edi, %edi
    jmp exit

/* Check st against the rows; %r15d is the step offset (0 for fstat, 10 for
 * the path stat). */
check_stat:
    mov st+8(%rip), %rax            /* st_ino unchanged */
    lea 21(%r15), %edi
    cmp %r12, %rax
    jne report
    mov st+24(%rip), %eax           /* st_mode == S_IFREG | 0600 */
    lea 22(%r15), %edi
    cmp $0100600, %eax
    jne report
    mov st+28(%rip), %eax           /* st_uid == 1 */
    lea 23(%r15), %edi
    cmp $1, %eax
    jne report
    mov st+32(%rip), %eax           /* st_gid == 2 */
    lea 24(%r15), %edi
    cmp $2, %eax
    jne report
    mov st+88(%rip), %rax           /* st_mtime == 1100000000 */
    lea 25(%r15), %edi
    cmp $1100000000, %rax
    jne report
    mov st+96(%rip), %rax           /* st_mtime_nsec == 700000000 */
    lea 26(%r15), %edi
    cmp $700000000, %rax
    jne report
    ret

report:
    mov %edi, %ebx
    mov %rax, result(%rip)
    mov $2, %edi
    lea result(%rip), %rsi
    mov $8, %edx
    mov $1, %eax
    syscall
    mov %ebx, %edi
exit:
    mov $231, %eax
    syscall
    ud2
.section .rodata
p_passwd: .asciz "/etc/passwd"
x_name:   .asciz "user.fdmeta"
x_value:  .ascii "v1"
.balign 8
times:
    .quad 1000000000, 500000000
    .quad 1100000000, 700000000
.section .bss
.balign 64
result: .skip 8
st:     .skip 160
buf:    .skip 16
pre:    .skip 8
.section .note.GNU-stack,"",@progbits
