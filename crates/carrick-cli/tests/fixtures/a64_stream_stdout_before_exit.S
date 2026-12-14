// Static AArch64 Linux live-stdio streaming fixture (#4078 C3).
// Writes "LIVE\n" to stdout and "ERR!\n" to stderr, waits until "/release"
// appears in the mounted upper directory (using openat + nanosleep), then
// writes "DONE\n" to stdout and exits 42.
.global _start
.text
_start:
    mov x8, #64             // write(1, "LIVE\n", 5)
    mov x0, #1
    adr x1, msg_live
    mov x2, #5
    svc #0
    cmp x0, #5
    b.ne fail_live

    mov x8, #64             // write(2, "ERR!\n", 5)
    mov x0, #2
    adr x1, msg_err
    mov x2, #5
    svc #0
    cmp x0, #5
    b.ne fail_err

wait_release:
    mov x8, #56             // openat(AT_FDCWD, "/release", O_RDONLY, 0)
    mov x0, #-100
    adr x1, release_path
    mov x2, #0
    mov x3, #0
    svc #0
    cmp x0, #0
    b.ge released

    mov x8, #101            // nanosleep(&ts_10ms, NULL)
    adr x0, ts_10ms
    mov x1, #0
    svc #0
    b wait_release

released:
    mov x8, #64             // write(1, "DONE\n", 5)
    mov x0, #1
    adr x1, msg_done
    mov x2, #5
    svc #0
    cmp x0, #5
    b.ne fail_done

    mov x0, #42
    b exit

fail_live:
    mov x0, #98
    b exit
fail_err:
    mov x0, #97
    b exit
fail_done:
    mov x0, #96
exit:
    mov x8, #94             // exit_group
    svc #0
    brk #0

.balign 8
ts_10ms:
    .quad 0
    .quad 10000000
msg_live:
    .ascii "LIVE\n"
msg_err:
    .ascii "ERR!\n"
msg_done:
    .ascii "DONE\n"
release_path:
    .asciz "/release"
