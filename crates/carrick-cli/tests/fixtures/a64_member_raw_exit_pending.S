// #3981 / #4258 L7b.3a witness (b): a ring thread's raw exit with both a
// thread-directed pending signal (SIGUSR1) and a process-directed pending
// signal (SIGUSR2), beside a running sibling. Runs inside a forked child
// (PID != 1) because PID 1 ignores default SIGUSR2 per signal(7).
// Handler-free: uses only calls soft A64 serves in ring under
// `SignalDelivery::DefaultActionOnly` (`clone`, `wait4`, `rt_sigprocmask`,
// `getpid`, `gettid`, `kill`, `tgkill`, `rt_sigpending`, `futex`,
// `clock_nanosleep`, `write`, `exit`, `exit_group`).
//
// Expected Oracle: stdout "P\n", exit 140 (parent observed child WTERMSIG==12).
// Failure exits:
//   90 parent clone(SIGCHLD) or wait4 failed
//   91 rt_sigprocmask(SIG_BLOCK) failed
//   92 runner clone failed
//   93 leaver clone failed
//   94 join futex wait failed
//   95 leaver did not store 0x5a
//   96 runner stopped ticking after the leaver's exit
//   97 rt_sigpending failed
//   98 wrong pending mask (must contain SIGUSR2 and not SIGUSR1)
//   99 unblocking SIGUSR2 did not terminate the child group
//  100 leaver getpid/gettid/tgkill/kill failed
//  102 parent saw unexpected child wait status
.global _start
.text
_start:
    // Fork so the witness runs as a non-init process (PID != 1).
    mov x0, #17                 // SIGCHLD
    mov x1, #0
    mov x2, #0
    mov x3, #0
    mov x4, #0
    mov x8, #220                // clone
    svc #0
    cbz x0, child_main
    mov x20, #90
    cmp x0, #0
    b.lt fail
    mov x19, x0

parent_wait:
    mov x0, x19
    adrp x1, wstatus
    add x1, x1, :lo12:wstatus
    mov x2, #0
    mov x3, #0
    mov x8, #260                // wait4
    svc #0
    cmn x0, #4                  // EINTR
    b.eq parent_wait
    mov x20, #90
    cmp x0, x19
    b.ne fail
    adrp x9, wstatus
    add x9, x9, :lo12:wstatus
    ldr w9, [x9]
    and w10, w9, #0x7f
    cmp w10, #12                // WIFSIGNALED && WTERMSIG == SIGUSR2
    b.eq parent_ok
    cbz w10, parent_child_exit
    mov x20, #102
    b fail
parent_child_exit:
    lsr w20, w9, #8
    and w20, w20, #0xff
    b fail
parent_ok:
    mov x20, #140
    b fail

child_main:
    // Block SIGUSR1 (10, bit 0x200) and SIGUSR2 (12, bit 0x800).
    mov x0, #0                  // SIG_BLOCK
    adrp x1, usr12_mask
    add x1, x1, :lo12:usr12_mask
    mov x2, #0
    mov x3, #8
    mov x8, #135                // rt_sigprocmask
    svc #0
    mov x20, #91
    cbnz x0, fail

    adrp x19, ticks
    add x19, x19, :lo12:ticks
    adrp x21, tidword
    add x21, x21, :lo12:tidword

    // Clone the runner sibling.
    ldr x0, =0x50f00            // CLONE_VM|FS|FILES|SIGHAND|THREAD|SYSVSEM
    adrp x1, runner_stack_end
    add x1, x1, :lo12:runner_stack_end
    mov x2, #0
    mov x3, #0
    mov x4, #0
    mov x8, #220                // clone
    svc #0
    cbz x0, runner
    mov x20, #92
    cmp x0, #0
    b.lt fail

    // Clone the leaver sibling with CLONE_CHILD_CLEARTID.
    ldr x0, =0x250f00           // thread flags | CLONE_CHILD_CLEARTID
    adrp x1, leaver_stack_end
    add x1, x1, :lo12:leaver_stack_end
    mov x2, #0
    mov x3, #0
    mov x4, x21
    mov x8, #220                // clone
    svc #0
    cbz x0, leaver
    mov x20, #93
    cmp x0, #0
    b.lt fail

join:
    ldr w9, [x21]
    cbz w9, joined
    mov x0, x21
    mov x1, #0                  // FUTEX_WAIT
    mov w2, w9
    adrp x3, deadline
    add x3, x3, :lo12:deadline
    mov x8, #98                 // futex
    svc #0
    mov x20, #94
    cbz x0, join
    cmn x0, #11                 // EAGAIN
    b.eq join
    cmn x0, #4                  // EINTR
    b.eq join
    b fail

joined:
    mov x20, #95
    adrp x9, left
    add x9, x9, :lo12:left
    ldr w9, [x9]
    cmp w9, #0x5a
    b.ne fail

    // Verify the runner still ticks after the leaver's exit.
    ldr w23, [x19]
    mov x0, x19
    mov x1, #0                  // FUTEX_WAIT
    mov w2, w23
    adrp x3, deadline
    add x3, x3, :lo12:deadline
    mov x8, #98                 // futex
    svc #0
    mov x20, #96
    ldr w9, [x19]
    cmp w9, w23
    b.eq fail

    // SIGUSR2 must remain pending for the group; leaver's private SIGUSR1 must
    // have been discarded.
    adrp x22, pending
    add x22, x22, :lo12:pending
    mov x0, x22
    mov x1, #8
    mov x8, #136                // rt_sigpending
    svc #0
    mov x20, #97
    cbnz x0, fail
    mov x20, #98
    ldr x9, [x22]
    mov x10, #0xa00             // SIGUSR1 | SIGUSR2
    and x9, x9, x10
    cmp x9, #0x800              // SIGUSR2 only
    b.ne fail

    mov x0, #1
    adrp x1, ok
    add x1, x1, :lo12:ok
    mov x2, #2
    mov x8, #64                 // write("P\n")
    svc #0

    // Unblock SIGUSR2; its default action must terminate the group (sig 12).
    mov x0, #1                  // SIG_UNBLOCK
    adrp x1, usr2_mask
    add x1, x1, :lo12:usr2_mask
    mov x2, #0
    mov x3, #8
    mov x8, #135                // rt_sigprocmask
    svc #0

    mov x20, #99
fail:
    mov x0, x20
    mov x8, #94                 // exit_group
    svc #0
    brk #0

runner:
    ldr w9, [x19]
    add w9, w9, #1
    str w9, [x19]
    mov x0, x19
    mov x1, #1                  // FUTEX_WAKE
    mov x2, #1
    mov x8, #98                 // futex
    svc #0
    mov x0, #1                  // CLOCK_MONOTONIC
    mov x1, #0
    adrp x2, tick
    add x2, x2, :lo12:tick
    mov x3, #0
    mov x8, #115                // clock_nanosleep
    svc #0
    b runner

leaver:
    mov x8, #172                // getpid
    svc #0
    mov x20, #100
    cmp x0, #0
    b.le fail
    mov x24, x0

    mov x8, #178                // gettid
    svc #0
    mov x20, #100
    cmp x0, #0
    b.le fail
    mov x25, x0

    // Thread-directed SIGUSR1 (blocked on leaver; must be discarded on exit).
    mov x0, x24
    mov x1, x25
    mov x2, #10                 // SIGUSR1
    mov x8, #131                // tgkill
    svc #0
    mov x20, #100
    cbnz x0, fail

    // Process-directed SIGUSR2 (blocked on every thread; must stay pending).
    mov x0, x24
    mov x1, #12                 // SIGUSR2
    mov x8, #129                // kill
    svc #0
    mov x20, #100
    cbnz x0, fail

    adrp x9, left
    add x9, x9, :lo12:left
    mov w10, #0x5a
    str w10, [x9]

    mov x0, #0
    mov x8, #93                 // exit: this thread only
    svc #0
    brk #0

.data
.balign 8
wstatus: .long 0
         .long 0
deadline: .quad 20, 0
tick: .quad 0, 1000000
pending: .quad 0
ticks: .long 0
tidword: .long 1
left: .long 0
.section .bss
.balign 16
runner_stack: .skip 16384
runner_stack_end:
leaver_stack: .skip 16384
leaver_stack_end:
.section .rodata
.balign 8
usr12_mask: .quad 0xa00
usr2_mask: .quad 0x800
ok: .ascii "P\n"
.section .note.GNU-stack,"",@progbits
