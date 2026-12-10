// Static AArch64 Linux sleep for the soft A64 CLI venue (#3631 L2b-2).
// clock_nanosleep(CLOCK_MONOTONIC, 0, {0 s, 20 ms}, NULL) twice, then
// exit_group(42 + the sleep's return): expected exit 42 after at least
// 40 ms (two 20 ms sleeps). A sleep that never parks is a carrier error; a refused one is
// 42 plus its negative errno.
.global _start
.text
_start:
    sub sp, sp, #16
    str xzr, [sp]           // tv_sec = 0
    ldr x9, =20000000
    str x9, [sp, #8]        // tv_nsec = 20 ms
    mov x0, #1              // CLOCK_MONOTONIC
    mov x1, #0              // relative
    mov x2, sp
    mov x3, #0
    mov x8, #115            // clock_nanosleep
    svc #0
    mov x0, #1              // park, idle and resume slot 0 again
    mov x8, #115
    svc #0
    add x0, x0, #42
    mov x8, #94             // exit_group
    svc #0
    brk #0
