// exit_group beside a running worker, for the soft A64 CLI venue (#3901).
// The root clones a worker that publishes `running` = 0x5a, wakes the root
// and then spins in user code forever: it makes no call and never parks.
// The root waits for the publication, sleeps 5 ms while the worker spins,
// writes "G\n" and calls exit_group(42): the process must end with the
// worker still running.
// Expected stdout "G\n", exit 42. 91 clone refused, 92 the wait for the
// worker failed, 93 the worker never ran.
.global _start
.text
_start:
    adrp x19, running
    add x19, x19, :lo12:running
    ldr x0, =0x50f00        // thread flags
    adrp x1, worker_stack_end
    add x1, x1, :lo12:worker_stack_end
    mov x2, #0
    mov x3, #0
    mov x4, #0
    mov x8, #220            // clone
    svc #0
    cbz x0, worker
    mov x20, #91
    cmp x0, #0
    b.lt fail
1:  ldr w9, [x19]
    cbnz w9, 2f
    mov x0, x19
    mov x1, #0              // FUTEX_WAIT
    mov x2, #0
    adrp x3, deadline
    add x3, x3, :lo12:deadline
    mov x8, #98             // futex
    svc #0
    mov x20, #92
    cbz x0, 1b
    cmn x0, #11             // EAGAIN: already published
    b.eq 1b
    b fail
2:  mov x20, #93
    cmp w9, #0x5a
    b.ne fail
    mov x0, #1              // CLOCK_MONOTONIC
    mov x1, #0
    adrp x2, nap
    add x2, x2, :lo12:nap
    mov x3, #0
    mov x8, #115            // clock_nanosleep: the worker spins meanwhile
    svc #0
    mov x0, #1
    adrp x1, ok
    add x1, x1, :lo12:ok
    mov x2, #2
    mov x8, #64             // write
    svc #0
    mov x20, #42
fail:
    mov x0, x20
    mov x8, #94             // exit_group
    svc #0
    brk #0

worker:
    mov w9, #0x5a
    str w9, [x19]
    mov x0, x19
    mov x1, #1              // FUTEX_WAKE
    mov x2, #1
    mov x8, #98
    svc #0
spin:
    add x10, x10, #1
    b spin

.data
.balign 8
deadline: .quad 20, 0
nap: .quad 0, 5000000
running: .long 0
.section .bss
.balign 16
worker_stack: .skip 16384
worker_stack_end:
.section .rodata
ok: .ascii "G\n"
.section .note.GNU-stack,"",%progbits
