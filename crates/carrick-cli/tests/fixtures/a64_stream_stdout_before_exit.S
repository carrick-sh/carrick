// Static AArch64 Linux live-stdio streaming fixture (#4078 C3).
// Writes "LIVE\n" to stdout and "ERR!\n" to stderr, blocks reading one
// release byte ('K') from stdin (fd 0) so the host observes both streamed
// markers while the guest is alive (without polling the private --upper
// directory, whose negative dentry cache is not invalidated by external host
// writes, #4294), then writes "DONE\n" to stdout and exits 42.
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

    sub sp, sp, #16
    mov x8, #63             // read(0, sp, 1)
    mov x0, #0
    mov x1, sp
    mov x2, #1
    svc #0
    ldrb w9, [sp]
    add sp, sp, #16
    cmp x0, #1
    b.ne fail_read
    cmp w9, #'K'
    b.ne fail_byte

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
    b exit
fail_read:
    mov x0, #95
    b exit
fail_byte:
    mov x0, #94
exit:
    mov x8, #94             // exit_group
    svc #0
    brk #0

.balign 8
msg_live:
    .ascii "LIVE\n"
msg_err:
    .ascii "ERR!\n"
msg_done:
    .ascii "DONE\n"
