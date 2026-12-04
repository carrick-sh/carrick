/* #3590: production CPL0 root renames lower-backed files in all three cases
 * (same directory, across directories, and over an existing lower file).
 * Each case checks rename == 0, old name gives ENOENT (-2), new name keeps
 * st_ino and st_size (via newfstatat and fstat), and stdout receives the
 * renamed file contents. Each failed step exits with its number and writes
 * the failing syscall return value (8 bytes) to stderr. */
.global _start
.text
_start:
    /* 1. Same directory: /etc/debian_version -> /etc/dv2 */
    mov $-100, %edi                 /* newfstatat(AT_FDCWD, p_same_src, &st_before, 0) */
    lea p_same_src(%rip), %rsi
    lea st_before(%rip), %rdx
    xor %r10d, %r10d
    mov $262, %eax
    syscall
    mov $10, %edi
    test %rax, %rax
    jnz report

    lea p_same_src(%rip), %rdi      /* rename("/etc/debian_version", "/etc/dv2") */
    lea p_same_dst(%rip), %rsi
    mov $82, %eax
    syscall
    mov $11, %edi
    test %rax, %rax
    jnz report

    mov $-100, %edi                 /* old name -> -ENOENT (-2) */
    lea p_same_src(%rip), %rsi
    lea st_after(%rip), %rdx
    xor %r10d, %r10d
    mov $262, %eax
    syscall
    mov $12, %edi
    cmp $-2, %rax
    jne report

    mov $-100, %edi                 /* new name -> same st_ino and st_size */
    lea p_same_dst(%rip), %rsi
    lea st_after(%rip), %rdx
    xor %r10d, %r10d
    mov $262, %eax
    syscall
    mov $13, %edi
    test %rax, %rax
    jnz report

    mov st_before+8(%rip), %r12     /* x86_64 struct stat: st_ino @ +8, st_size @ +48 */
    mov st_after+8(%rip), %rax
    mov $14, %edi
    cmp %r12, %rax
    jne report

    mov st_before+48(%rip), %r13
    mov st_after+48(%rip), %rax
    mov $15, %edi
    cmp %r13, %rax
    jne report

    mov $-100, %edi                 /* openat + fstat + read + write to stdout */
    lea p_same_dst(%rip), %rsi
    xor %edx, %edx
    xor %r10d, %r10d
    mov $257, %eax
    syscall
    mov $16, %edi
    test %rax, %rax
    js report
    mov %rax, %r14

    mov %r14, %rdi                  /* fstat(fd, &st_after) -> same st_ino */
    lea st_after(%rip), %rsi
    mov $5, %eax
    syscall
    mov $17, %edi
    test %rax, %rax
    jnz report
    mov st_after+8(%rip), %rax
    mov $18, %edi
    cmp %r12, %rax
    jne report

    mov %r14, %rdi                  /* read(fd, buf, 64) */
    lea buf(%rip), %rsi
    mov $64, %edx
    xor %eax, %eax
    syscall
    mov $19, %edi
    test %rax, %rax
    jle report
    mov %rax, %r15

    mov $1, %edi                    /* write(1, buf, n) */
    lea buf(%rip), %rsi
    mov %r15, %rdx
    mov $1, %eax
    syscall
    mov $20, %edi
    cmp %r15, %rax
    jne report

    /* Held fd across unlink of copied-up file must keep lower st_ino (%r12). */
    lea p_same_dst(%rip), %rdi      /* unlink("/etc/dv2") while %r14 is open */
    mov $87, %eax
    syscall
    mov $40, %edi
    test %rax, %rax
    jnz report

    mov %r14, %rdi                  /* fstat(fd, &st_after) -> STILL %r12 */
    lea st_after(%rip), %rsi
    mov $5, %eax
    syscall
    mov $41, %edi
    test %rax, %rax
    jnz report
    mov st_after+8(%rip), %rax
    mov $42, %edi
    cmp %r12, %rax
    jne report

    mov %r14, %rdi                  /* close(fd) */
    mov $3, %eax
    syscall

    /* Recreate whited-out lower path: must get a fresh st_ino != %r12. */
    mov $-100, %edi                 /* openat(AT_FDCWD, p_same_src, O_CREAT|O_WRONLY|O_TRUNC, 0644) */
    lea p_same_src(%rip), %rsi
    mov $0x241, %edx
    mov $0644, %r10d
    mov $257, %eax
    syscall
    mov $43, %edi
    test %rax, %rax
    js report
    mov %rax, %r14

    mov %r14, %rdi                  /* fstat(new_fd) -> st_ino != %r12 */
    lea st_after(%rip), %rsi
    mov $5, %eax
    syscall
    mov $44, %edi
    test %rax, %rax
    jnz report
    mov st_after+8(%rip), %rax
    mov $45, %edi
    cmp %r12, %rax
    je report

    mov %r14, %rdi                  /* close(new_fd) */
    mov $3, %eax
    syscall

    /* 2. Across directories: /usr/share/base-files/profile -> /tmp/profile.moved */
    mov $-100, %edi
    lea p_cross_src(%rip), %rsi
    lea st_before(%rip), %rdx
    xor %r10d, %r10d
    mov $262, %eax
    syscall
    mov $21, %edi
    test %rax, %rax
    jnz report

    mov $-100, %edi                 /* renameat2(AT_FDCWD, src, AT_FDCWD, dst, 0) */
    lea p_cross_src(%rip), %rsi
    mov $-100, %edx
    lea p_cross_dst(%rip), %r10
    xor %r8d, %r8d
    mov $316, %eax
    syscall
    mov $22, %edi
    test %rax, %rax
    jnz report

    mov $-100, %edi                 /* old name -> -ENOENT */
    lea p_cross_src(%rip), %rsi
    lea st_after(%rip), %rdx
    xor %r10d, %r10d
    mov $262, %eax
    syscall
    mov $23, %edi
    cmp $-2, %rax
    jne report

    mov $-100, %edi                 /* new name -> same st_ino */
    lea p_cross_dst(%rip), %rsi
    lea st_after(%rip), %rdx
    xor %r10d, %r10d
    mov $262, %eax
    syscall
    mov $24, %edi
    test %rax, %rax
    jnz report
    mov st_before+8(%rip), %r12
    mov st_after+8(%rip), %rax
    mov $25, %edi
    cmp %r12, %rax
    jne report

    /* Held fd across rename-over of copied-up file must keep lower st_ino (%r12). */
    mov $-100, %edi                 /* openat(AT_FDCWD, "/tmp/profile.moved", O_RDONLY, 0) */
    lea p_cross_dst(%rip), %rsi
    xor %edx, %edx
    xor %r10d, %r10d
    mov $257, %eax
    syscall
    mov $46, %edi
    test %rax, %rax
    js report
    mov %rax, %r14

    mov %r14, %rdi                  /* fstat(fd) before rename-over -> %r12 */
    lea st_after(%rip), %rsi
    mov $5, %eax
    syscall
    mov $47, %edi
    test %rax, %rax
    jnz report
    mov st_after+8(%rip), %rax
    mov $48, %edi
    cmp %r12, %rax
    jne report

    mov $-100, %edi                 /* create /tmp/winner */
    lea p_winner(%rip), %rsi
    mov $0x241, %edx
    mov $0644, %r10d
    mov $257, %eax
    syscall
    mov $49, %edi
    test %rax, %rax
    js report
    mov %rax, %rdi                  /* close(winner_fd) */
    mov $3, %eax
    syscall

    lea p_winner(%rip), %rdi        /* rename("/tmp/winner", "/tmp/profile.moved") */
    lea p_cross_dst(%rip), %rsi
    mov $82, %eax
    syscall
    mov $50, %edi
    test %rax, %rax
    jnz report

    mov %r14, %rdi                  /* fstat(held_fd) after rename-over -> STILL %r12 */
    lea st_after(%rip), %rsi
    mov $5, %eax
    syscall
    mov $51, %edi
    test %rax, %rax
    jnz report
    mov st_after+8(%rip), %rax
    mov $52, %edi
    cmp %r12, %rax
    jne report

    mov %r14, %rdi                  /* close(held_fd) */
    mov $3, %eax
    syscall

    /* 3. Over an existing lower file: src_over -> dst_over */
    mov $-100, %edi
    lea p_over_src(%rip), %rsi
    lea st_before(%rip), %rdx
    xor %r10d, %r10d
    mov $262, %eax
    syscall
    mov $30, %edi
    test %rax, %rax
    jnz report

    lea p_over_src(%rip), %rdi
    lea p_over_dst(%rip), %rsi
    mov $82, %eax
    syscall
    mov $31, %edi
    test %rax, %rax
    jnz report

    mov $-100, %edi                 /* old name -> -ENOENT */
    lea p_over_src(%rip), %rsi
    lea st_after(%rip), %rdx
    xor %r10d, %r10d
    mov $262, %eax
    syscall
    mov $32, %edi
    cmp $-2, %rax
    jne report

    mov $-100, %edi                 /* overwritten lower file -> source st_ino */
    lea p_over_dst(%rip), %rsi
    lea st_after(%rip), %rdx
    xor %r10d, %r10d
    mov $262, %eax
    syscall
    mov $33, %edi
    test %rax, %rax
    jnz report
    mov st_before+8(%rip), %r12
    mov st_after+8(%rip), %rax
    mov $34, %edi
    cmp %r12, %rax
    jne report

    mov $-100, %edi                 /* open overwritten target + write content to stdout */
    lea p_over_dst(%rip), %rsi
    xor %edx, %edx
    xor %r10d, %r10d
    mov $257, %eax
    syscall
    mov $35, %edi
    test %rax, %rax
    js report
    mov %rax, %r14

    mov %r14, %rdi
    lea buf(%rip), %rsi
    mov $64, %edx
    xor %eax, %eax
    syscall
    mov $36, %edi
    test %rax, %rax
    jle report
    mov %rax, %r15

    mov $1, %edi
    lea buf(%rip), %rsi
    mov %r15, %rdx
    mov $1, %eax
    syscall
    mov $37, %edi
    cmp %r15, %rax
    jne report

    xor %edi, %edi
    jmp exit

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
p_same_src:  .asciz "/etc/debian_version"
p_same_dst:  .asciz "/etc/dv2"
p_cross_src: .asciz "/usr/share/base-files/profile"
p_cross_dst: .asciz "/tmp/profile.moved"
p_over_src:  .asciz "/usr/share/base-files/src_over"
p_over_dst:  .asciz "/usr/share/base-files/dst_over"
p_winner:    .asciz "/tmp/winner"

.section .bss
.balign 64
result:    .skip 8
st_before: .skip 160
st_after:  .skip 160
buf:       .skip 64
.section .note.GNU-stack,"",@progbits
