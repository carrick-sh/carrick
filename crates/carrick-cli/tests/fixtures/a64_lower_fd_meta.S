// #3963: fd metadata calls on an O_RDONLY descriptor of an immutable-lower
// image file copy the file up and apply to the upper, never to the shared
// lower (soft A64 twin of carrick-vmm-kvm's native_lower_fd_meta.S). Rows
// (Docker overlay2 oracle): the fd's position is set to 3; fchmod, fchown,
// futimens (utimensat(fd, NULL, ..)) and fsetxattr through the read-only fd
// each answer 0; fstat(fd) and stat(path) then report the new mode, owner
// and mtime with st_ino unchanged; fgetxattr(fd) reads the value back; the
// position is still 3 and the next read returns the bytes pread saw at 3 on
// the lower. A failed step exits with its number and writes the failing
// value (8 bytes) to stderr; success exits 0.
.global _start
.text
_start:
    mov x0, #-100               // openat(AT_FDCWD, "/etc/passwd", O_RDONLY)
    adr x1, p_passwd
    mov x2, #0
    mov x3, #0
    mov x8, #56
    svc #0
    mov x19, #10
    tbnz x0, #63, report
    mov x20, x0                 // x20 = fd

    mov x0, x20                 // fstat(fd, &st) -> st_ino in x21
    adr x1, st
    mov x8, #80
    svc #0
    mov x19, #11
    cbnz x0, report
    adr x9, st
    ldr x21, [x9, #8]

    mov x0, x20                 // pread64(fd, pre, 8, 3) == 8
    adr x1, pre
    mov x2, #8
    mov x3, #3
    mov x8, #67
    svc #0
    mov x19, #16
    cmp x0, #8
    b.ne report

    mov x0, x20                 // lseek(fd, 3, SEEK_SET) == 3
    mov x1, #3
    mov x2, #0
    mov x8, #62
    svc #0
    mov x19, #17
    cmp x0, #3
    b.ne report

    mov x0, x20                 // fchmod(fd, 0600)
    mov x1, #0600
    mov x8, #52
    svc #0
    mov x19, #12
    cbnz x0, report

    mov x0, x20                 // fchown(fd, 1, 2)
    mov x1, #1
    mov x2, #2
    mov x8, #55
    svc #0
    mov x19, #13
    cbnz x0, report

    mov x0, x20                 // utimensat(fd, NULL, times, 0) == futimens
    mov x1, #0
    adr x2, times
    mov x3, #0
    mov x8, #88
    svc #0
    mov x19, #14
    cbnz x0, report

    mov x0, x20                 // fsetxattr(fd, "user.fdmeta", "v1", 2, 0)
    adr x1, x_name
    adr x2, x_value
    mov x3, #2
    mov x4, #0
    mov x8, #7
    svc #0
    mov x19, #15
    cbnz x0, report

    mov x0, x20                 // fstat(fd, &st)
    adr x1, st
    mov x8, #80
    svc #0
    mov x19, #20
    cbnz x0, report
    mov x22, #0
    bl check_stat               // steps 21..26

    mov x0, #-100               // newfstatat(AT_FDCWD, "/etc/passwd", &st, 0)
    adr x1, p_passwd
    adr x2, st
    mov x3, #0
    mov x8, #79
    svc #0
    mov x19, #30
    cbnz x0, report
    mov x22, #10                // path stat steps 31..36
    bl check_stat

    mov x0, x20                 // fgetxattr(fd, "user.fdmeta", buf, 16) == 2, "v1"
    adr x1, x_name
    adr x2, buf
    mov x3, #16
    mov x8, #10
    svc #0
    mov x19, #40
    cmp x0, #2
    b.ne report
    adr x9, buf
    ldrh w0, [x9]
    mov x19, #41
    mov w10, #0x3176            // "v1" little-endian
    cmp w0, w10
    b.ne report

    mov x0, x20                 // lseek(fd, 0, SEEK_CUR) == 3
    mov x1, #0
    mov x2, #1
    mov x8, #62
    svc #0
    mov x19, #42
    cmp x0, #3
    b.ne report

    mov x0, x20                 // read(fd, buf, 8) == 8, the bytes at 3
    adr x1, buf
    mov x2, #8
    mov x8, #63
    svc #0
    mov x19, #43
    cmp x0, #8
    b.ne report
    adr x9, buf
    ldr x0, [x9]
    adr x9, pre
    ldr x10, [x9]
    mov x19, #44
    cmp x0, x10
    b.ne report

    mov x0, #0
    b exit

// Check st against the rows; x22 is the step offset (0 for fstat, 10 for
// the path stat).
check_stat:
    adr x9, st
    ldr x0, [x9, #8]            // st_ino unchanged
    add x19, x22, #21
    cmp x0, x21
    b.ne report
    ldr w0, [x9, #16]           // st_mode == S_IFREG | 0600
    add x19, x22, #22
    mov w10, #0100600
    cmp w0, w10
    b.ne report
    ldr w0, [x9, #24]           // st_uid == 1
    add x19, x22, #23
    cmp w0, #1
    b.ne report
    ldr w0, [x9, #28]           // st_gid == 2
    add x19, x22, #24
    cmp w0, #2
    b.ne report
    ldr x0, [x9, #88]           // st_mtime == 1100000000
    add x19, x22, #25
    ldr x10, =1100000000
    cmp x0, x10
    b.ne report
    ldr x0, [x9, #96]           // st_mtime_nsec == 700000000
    add x19, x22, #26
    ldr x10, =700000000
    cmp x0, x10
    b.ne report
    ret

report:
    adr x9, result
    str x0, [x9]
    mov x0, #2                  // write(2, &result, 8)
    adr x1, result
    mov x2, #8
    mov x8, #64
    svc #0
    mov x0, x19
exit:
    mov x8, #94                 // exit_group
    svc #0
    brk #0
.ltorg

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
st:     .skip 128
buf:    .skip 16
pre:    .skip 8
.section .note.GNU-stack,"",@progbits
