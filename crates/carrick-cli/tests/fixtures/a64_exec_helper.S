// Static AArch64 helper binary exec'd by a forked native child (#4102 L6a-2 PR 3).
// Prints "EXEC_HELPER\n" and exits 55.
.global _start
.text
_start:
    mov x8, #64             // write
    mov x0, #1
    adr x1, msg
    mov x2, #12
    svc #0
    cmp x0, #12
    b.ne fail
    mov x0, #55
    b exit
fail:
    mov x0, #98
exit:
    mov x8, #94             // exit_group
    svc #0
    brk #0
msg: .ascii "EXEC_HELPER\n"
