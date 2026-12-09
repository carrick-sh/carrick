// Static AArch64 Linux pipe wait for the soft A64 CLI venue (#3631 L2b-2).
// One task: pipe2, then ppoll on the empty read end with a 20 ms timeout
// (it waits, then returns 0), then a write of "p" and a blocking-mode read
// of it, echoed to stdout. Expected stdout "p", exit 42; 91..95 name the
// step that went wrong (pipe2, ppoll, write, read, byte).
.global _start
.text
_start:
    sub sp, sp, #64
    mov x0, sp              // int fds[2] at sp
    mov x1, #0
    mov x8, #59             // pipe2
    svc #0
    mov x20, #91
    cbnz x0, fail
    ldr w9, [sp]            // read end
    ldr w10, [sp, #4]       // write end
    str w9, [sp, #16]       // struct pollfd at sp+16: fd
    mov w11, #1             // POLLIN
    strh w11, [sp, #20]
    strh wzr, [sp, #22]
    str xzr, [sp, #48]      // struct timespec at sp+48: 0 s
    ldr x12, =20000000
    str x12, [sp, #56]      // 20 ms
    add x0, sp, #16
    mov x1, #1
    add x2, sp, #48
    mov x3, #0              // no sigmask
    mov x4, #8
    mov x8, #73             // ppoll
    svc #0
    mov x20, #92
    cbnz x0, fail           // the empty pipe times out: 0 ready
    mov x0, x10
    adr x1, msg
    mov x2, #1
    mov x8, #64             // write
    svc #0
    mov x20, #93
    cmp x0, #1
    b.ne fail
    mov x0, x9
    add x1, sp, #32
    mov x2, #1
    mov x8, #63             // read
    svc #0
    mov x20, #94
    cmp x0, #1
    b.ne fail
    ldrb w13, [sp, #32]
    mov x20, #95
    cmp w13, #'p'
    b.ne fail
    mov x0, #1
    add x1, sp, #32
    mov x2, #1
    mov x8, #64             // write the byte to stdout
    svc #0
    mov x20, #42
fail:
    mov x0, x20
    mov x8, #94             // exit_group
    svc #0
    brk #0
msg: .ascii "p"
