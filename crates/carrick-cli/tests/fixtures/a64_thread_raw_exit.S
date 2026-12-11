// A non-last thread's raw exit beside a running worker, for the soft A64
// CLI venue (#3901). The root clones a runner, which counts in `ticks`
// (wake, then a 1 ms sleep, forever), then a leaver, which stores 0x5a in
// `left` and leaves by a raw exit(0) with CLONE_CHILD_CLEARTID. The root
// joins the leaver on its cleared tid word, then waits for the runner to
// tick again: the leaver's exit must end one thread, not the process, and
// must not stop the runner.
// Expected stdout "X\n", exit 42. 91 first clone refused, 92 second clone
// refused, 93 join wait failed, 94 the leaver did not run, 95 the tid word
// was not cleared, 96 the runner stopped ticking after the exit.
.global _start
.text
_start:
    adrp x19, ticks
    add x19, x19, :lo12:ticks
    adrp x21, tidword
    add x21, x21, :lo12:tidword
    ldr x0, =0x50f00        // thread flags
    adrp x1, runner_stack_end
    add x1, x1, :lo12:runner_stack_end
    mov x2, #0
    mov x3, #0
    mov x4, #0
    mov x8, #220            // clone
    svc #0
    cbz x0, runner
    mov x20, #91
    cmp x0, #0
    b.lt fail
    ldr x0, =0x250f00       // thread flags | CLONE_CHILD_CLEARTID
    adrp x1, leaver_stack_end
    add x1, x1, :lo12:leaver_stack_end
    mov x2, #0
    mov x3, #0
    mov x4, x21
    mov x8, #220
    svc #0
    cbz x0, leaver
    mov x20, #92
    cmp x0, #0
    b.lt fail
join:
    ldr w9, [x21]
    cbz w9, joined
    mov x0, x21
    mov x1, #0              // FUTEX_WAIT
    mov w2, w9
    adrp x3, deadline
    add x3, x3, :lo12:deadline
    mov x8, #98             // futex
    svc #0
    mov x20, #93
    cbz x0, join
    cmn x0, #11             // EAGAIN: already cleared
    b.eq join
    b fail
joined:
    mov x20, #94
    adrp x9, left
    add x9, x9, :lo12:left
    ldr w9, [x9]
    cmp w9, #0x5a
    b.ne fail
    mov x20, #95
    ldr w9, [x21]
    cbnz w9, fail
    // The runner must tick again after the leaver is gone.
    ldr w23, [x19]
    mov x0, x19
    mov x1, #0              // FUTEX_WAIT on the count just read
    mov w2, w23
    adrp x3, deadline
    add x3, x3, :lo12:deadline
    mov x8, #98
    svc #0
    mov x20, #96
    ldr w9, [x19]
    cmp w9, w23
    b.eq fail
    mov x0, #1
    adrp x1, ok
    add x1, x1, :lo12:ok
    mov x2, #2
    mov x8, #64             // write
    svc #0
    mov x20, #42
fail:
    mov x0, x20
    mov x8, #94             // exit_group, beside the running runner
    svc #0
    brk #0

runner:
    ldr w9, [x19]
    add w9, w9, #1
    str w9, [x19]
    mov x0, x19
    mov x1, #1              // FUTEX_WAKE
    mov x2, #1
    mov x8, #98
    svc #0
    mov x0, #1              // CLOCK_MONOTONIC
    mov x1, #0
    adrp x2, tick
    add x2, x2, :lo12:tick
    mov x3, #0
    mov x8, #115            // clock_nanosleep
    svc #0
    b runner

leaver:
    adrp x9, left
    add x9, x9, :lo12:left
    mov w10, #0x5a
    str w10, [x9]
    mov x0, #0
    mov x8, #93             // exit: this thread only
    svc #0
    brk #0

.data
.balign 8
deadline: .quad 20, 0
tick: .quad 0, 1000000
ticks: .long 0
tidword: .long 1
left: .long 0
.section .bss
.balign 16
runner_stack: .skip 16384
runner_stack_end:
leaver_stack: .skip 16384
leaver_stack_end:
.section .note.GNU-stack,"",%progbits
.section .rodata
ok: .ascii "X\n"
