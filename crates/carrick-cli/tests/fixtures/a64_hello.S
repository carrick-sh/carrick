// Static AArch64 Linux hello for the soft A64 CLI venue (#3711).
// Expected stdout: "soft a64 hello\n"; expected exit: 42 (99 if the write
// returned anything but the full length).
.global _start
.text
_start:
    mov x8, #64             // write
    mov x0, #1
    adr x1, msg
    mov x2, #15
    svc #0
    cmp x0, #15
    b.ne fail
    mov x0, #42
    b exit
fail:
    mov x0, #99
exit:
    mov x8, #94             // exit_group
    svc #0
    brk #0
msg: .ascii "soft a64 hello\n"
