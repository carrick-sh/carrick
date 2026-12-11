// Static AArch64 Linux sleep loop for the soft A64 CLI venue (#3897): the
// shape of Go's retryOnEAGAIN. With an argument, first block every signal
// (rt_sigprocmask SIG_SETMASK, all ones), as Go's newosproc does; then 20
// nanosleep calls of 1 ms each and exit_group(0). Linux takes about 20 ms
// plus the sleeps' slack.
.global _start
.text
_start:
    ldr x9, [sp]            // argc
    sub sp, sp, #32
    cmp x9, #1
    b.le 1f
    mov x10, #-1
    str x10, [sp, #16]      // the full signal set
    mov x0, #2              // SIG_SETMASK
    add x1, sp, #16
    mov x2, #0
    mov x3, #8
    mov x8, #135            // rt_sigprocmask
    svc #0
1:
    mov x19, #20
2:
    str xzr, [sp]           // tv_sec = 0
    ldr x9, =1000000
    str x9, [sp, #8]        // tv_nsec = 1 ms
    mov x0, sp
    mov x1, #0
    mov x8, #101            // nanosleep
    svc #0
    subs x19, x19, #1
    b.ne 2b
    mov x0, #0
    mov x8, #94             // exit_group
    svc #0
    brk #0
