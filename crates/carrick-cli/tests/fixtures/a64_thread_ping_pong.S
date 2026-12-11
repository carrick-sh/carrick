// Two live threads futex ping-pong for the soft A64 CLI venue (#3901).
// The root clones one thread (CLONE_VM|FS|FILES|SIGHAND|THREAD|SYSVSEM|
// CHILD_CLEARTID). They hand `turn` back and forth ROUNDS times: the root
// stores 1 and wakes, the worker counts, stores 0 and wakes. Each side
// futex-waits while the word is the other's. The worker then leaves by a
// raw exit(0) and the root joins it on the cleared tid word.
// Expected stdout "P\n", exit 42. 91..96 name the step that went wrong:
// 91 clone refused, 92 a root futex wait failed, 94 the round count is
// wrong, 95 the join wait failed, 96 the tid word was not cleared.
.equ ROUNDS, 16
.global _start
.text
_start:
    adrp x19, turn
    add x19, x19, :lo12:turn
    adrp x21, tidword
    add x21, x21, :lo12:tidword
    adrp x22, rounds
    add x22, x22, :lo12:rounds
    ldr x0, =0x250f00       // thread flags | CLONE_CHILD_CLEARTID
    adrp x1, worker_stack_end
    add x1, x1, :lo12:worker_stack_end
    mov x2, #0
    mov x3, #0
    mov x4, x21             // child_tid: cleared and woken at exit
    mov x8, #220            // clone
    svc #0
    cbz x0, worker
    mov x20, #91
    cmp x0, #0
    b.lt fail
    mov x23, #ROUNDS
ping:
    mov w9, #1
    str w9, [x19]           // the worker's turn
    bl wake_turn
1:  ldr w9, [x19]
    cbz w9, 2f              // the worker handed it back
    mov x0, x19
    mov x1, #0              // FUTEX_WAIT
    mov x2, #1
    adrp x3, deadline
    add x3, x3, :lo12:deadline
    mov x8, #98             // futex
    svc #0
    mov x20, #92
    cbz x0, 1b
    cmn x0, #11             // EAGAIN: the word already changed
    b.eq 1b
    b fail
2:  subs x23, x23, #1
    b.ne ping
    mov w9, #2
    str w9, [x19]           // tell the worker to leave
    bl wake_turn
join:
    ldr w9, [x21]
    cbz w9, joined
    mov x0, x21
    mov x1, #0              // FUTEX_WAIT
    mov w2, w9
    adrp x3, deadline
    add x3, x3, :lo12:deadline
    mov x8, #98
    svc #0
    mov x20, #95
    cbz x0, join
    cmn x0, #11
    b.eq join
    b fail
joined:
    mov x20, #96
    ldr w9, [x21]
    cbnz w9, fail
    mov x20, #94
    ldr w9, [x22]
    cmp w9, #ROUNDS
    b.ne fail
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

wake_turn:
    mov x0, x19
    mov x1, #1              // FUTEX_WAKE
    mov x2, #1
    mov x8, #98
    svc #0
    ret

worker:
    ldr w9, [x19]
    cmp w9, #2
    b.eq worker_done
    cmp w9, #1
    b.eq worker_turn
    mov x0, x19
    mov x1, #0              // FUTEX_WAIT while the word is the root's
    mov x2, #0
    adrp x3, deadline
    add x3, x3, :lo12:deadline
    mov x8, #98
    svc #0
    b worker
worker_turn:
    ldr w9, [x22]
    add w9, w9, #1
    str w9, [x22]
    str wzr, [x19]          // hand the turn back
    bl wake_turn
    b worker
worker_done:
    mov x0, #0
    mov x8, #93             // exit: this thread only
    svc #0
    brk #0

.data
.balign 8
deadline: .quad 20, 0
turn: .long 0
tidword: .long 1
rounds: .long 0
.section .bss
.balign 16
worker_stack: .skip 16384
worker_stack_end:
.section .rodata
ok: .ascii "P\n"
.section .note.GNU-stack,"",%progbits
