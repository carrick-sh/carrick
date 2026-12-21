// #3981 / PR #4273 review P0 (soft A64 guest witness): soft A64 advertises
// SignalDelivery::DefaultActionOnly and TimerDelivery::Refused, so this
// handler-free witness forks a non-init child (PID != 1), sleeps an unblocked
// sibling in futex_wait, has a leaver send default-action SIGALRM via kill and
// raw-exit, and checks that the parent observes WTERMSIG == 14 (SIGALRM).
//
// Expected Oracle: stdout "S\n", exit 142 (parent observed child WTERMSIG==14).
// Failure exits:
//   90 parent clone(SIGCHLD) or wait4 failed
//   91 rt_sigprocmask failed
//   92 sleeper clone failed
//   93 leaver clone failed
//   94 futex_wait failed
//   95 leaver getpid/kill failed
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
    cmp w10, #14                // WIFSIGNALED && WTERMSIG == SIGALRM
    b.eq parent_ok
    cbz w10, parent_child_exit
    mov x20, #102
    b fail
parent_child_exit:
    lsr w20, w9, #8
    and w20, w20, #0xff
    b fail
parent_ok:
    mov x0, #1
    adrp x1, ok
    add x1, x1, :lo12:ok
    mov x2, #2
    mov x8, #64                 // write("S\n")
    svc #0
    mov x20, #142
    b fail

child_main:
    // Block SIGALRM on the child leader so delivery belongs to the unblocked siblings.
    mov x0, #0                  // SIG_BLOCK
    adrp x1, alrm_mask
    add x1, x1, :lo12:alrm_mask
    mov x2, #0
    mov x3, #8
    mov x8, #135                // rt_sigprocmask
    svc #0
    mov x20, #91
    cbnz x0, fail

    adrp x19, ready
    add x19, x19, :lo12:ready
    adrp x21, wait_word
    add x21, x21, :lo12:wait_word

    // Clone the unblocked sleeper sibling.
    ldr x0, =0x50f00            // CLONE_VM|FS|FILES|SIGHAND|THREAD|SYSVSEM
    adrp x1, sleeper_stack_end
    add x1, x1, :lo12:sleeper_stack_end
    mov x2, #0
    mov x3, #0
    mov x4, #0
    mov x8, #220                // clone
    svc #0
    cbz x0, sleeper
    mov x20, #92
    cmp x0, #0
    b.lt fail

wait_ready:
    ldr w9, [x19]
    cbnz w9, spawn_leaver
    mov x0, x19
    mov x1, #0                  // FUTEX_WAIT
    mov w2, #0
    adrp x3, deadline
    add x3, x3, :lo12:deadline
    mov x8, #98                 // futex
    svc #0
    mov x20, #94
    cbz x0, wait_ready
    cmn x0, #11                 // EAGAIN
    b.eq wait_ready
    cmn x0, #4                  // EINTR
    b.eq wait_ready
    b fail

spawn_leaver:
    ldr x0, =0x50f00            // CLONE_VM|FS|FILES|SIGHAND|THREAD|SYSVSEM
    adrp x1, leaver_stack_end
    add x1, x1, :lo12:leaver_stack_end
    mov x2, #0
    mov x3, #0
    mov x4, #0
    mov x8, #220                // clone
    svc #0
    cbz x0, leaver
    mov x20, #93
    cmp x0, #0
    b.lt fail

child_wait:
    mov x0, x21
    mov x1, #0                  // FUTEX_WAIT
    mov w2, #0
    adrp x3, deadline
    add x3, x3, :lo12:deadline
    mov x8, #98                 // futex
    svc #0
    b child_wait

sleeper:
    mov x0, #1                  // SIG_UNBLOCK
    adrp x1, alrm_mask
    add x1, x1, :lo12:alrm_mask
    mov x2, #0
    mov x3, #8
    mov x8, #135                // rt_sigprocmask
    svc #0
    mov x20, #91
    cbnz x0, fail
    mov w9, #1
    str w9, [x19]
    mov x0, x19
    mov x1, #1                  // FUTEX_WAKE
    mov x2, #1
    mov x8, #98                 // futex
    svc #0
sleeper_loop:
    mov x0, x21
    mov x1, #0                  // FUTEX_WAIT
    mov w2, #0
    adrp x3, deadline
    add x3, x3, :lo12:deadline
    mov x8, #98                 // futex
    svc #0
    b sleeper_loop

leaver:
    mov x0, #1                  // SIG_UNBLOCK
    adrp x1, alrm_mask
    add x1, x1, :lo12:alrm_mask
    mov x2, #0
    mov x3, #8
    mov x8, #135                // rt_sigprocmask
    svc #0
    mov x20, #91
    cbnz x0, fail
    mov x8, #172                // getpid
    svc #0
    mov x20, #95
    cmp x0, #0
    b.le fail
    mov x1, #14                 // SIGALRM
    mov x8, #129                // kill
    svc #0
    mov x20, #95
    cbnz x0, fail
    mov x0, #0
    mov x8, #93                 // exit: this thread only
    svc #0
    brk #0

fail:
    mov x0, x20
    mov x8, #94                 // exit_group
    svc #0
    brk #0

.data
.balign 8
wstatus: .long 0
         .long 0
deadline: .quad 20, 0
ready: .long 0
wait_word: .long 0
.section .bss
.balign 16
sleeper_stack: .skip 16384
sleeper_stack_end:
leaver_stack: .skip 16384
leaver_stack_end:
.section .rodata
.balign 8
alrm_mask: .quad 0x2000
ok: .ascii "S\n"
.section .note.GNU-stack,"",@progbits
