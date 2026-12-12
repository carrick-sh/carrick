// Static AArch64 Linux host-SIGTERM witness for `carrick run` (#3953 L8a).
// Writes "R\n" once running, then loops calling ring-served getppid(173)
// until a host-sent SIGTERM terminates the process with its default action
// (exit 128 + 15 = 143 under --pid host). Exits 99 if the ready write fails.
.global _start
.text
_start:
    mov x8, #64             // write
    mov x0, #1
    adr x1, msg
    mov x2, #2
    svc #0
    cmp x0, #2
    b.ne fail
spin:
    mov x8, #173            // getppid (served in ring)
    svc #0
    b spin
fail:
    mov x0, #99
    mov x8, #94             // exit_group
    svc #0
    brk #0
msg: .ascii "R\n"
