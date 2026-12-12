// Four freestanding Linux/arm64 terminal scenarios. Link the requested
// entry with -Wl,-e,<symbol>. Unsuccessful setup returns 91..97.

.macro mmap_page
    mov x0, #0
    mov x1, #4096
    mov x2, #3
    mov x3, #0x22
    mov x4, #-1
    mov x5, #0
    mov x8, #222           // mmap anonymous, private, read/write
    svc #0
.endm

.macro spawn_thread
    ldr x0, =0x50f00      // CLONE_VM | FS | FILES | SIGHAND | THREAD | SYSVSEM
    adrp x1, thread_stack_end
    add x1, x1, :lo12:thread_stack_end
    mov x2, #0
    mov x3, #0
    mov x4, #0
    mov x8, #220          // clone
    svc #0
.endm

.macro marker text
    mov x0, #1
    adrp x1, \text
    add x1, x1, :lo12:\text
    mov x2, #1
    mov x8, #64           // write
    svc #0
.endm

.text
.global kill_reader
kill_reader:
    mov w20, #9
    b start_reader
.global exit_group_with_reader
exit_group_with_reader:
    mov w20, #0
start_reader:
    sub sp, sp, #16
    mov x0, sp
    mov x1, #0
    mov x8, #59            // pipe2
    svc #0
    cbnz x0, pipe_failed

    mmap_page
    cmn x0, #4095
    b.cs mmap_failed
    mov x19, x0            // reader's destination remains untouched
    spawn_thread
    cbz x0, terminate_group
    tbnz x0, #63, clone_failed

    // Both descriptors stay open. Only process termination can end the
    // scenario. On soft-run's one seat, the reader blocks before the
    // sibling's mmap boundary switches its parked record out.
    ldr w0, [sp]
    mov x1, x19
    mov x2, #1
    mov x8, #63            // read
    svc #0
    mov w0, #94            // the empty read must never return
    b group_exit

terminate_group:
    mmap_page
    cmn x0, #4095
    b.cs mmap_failed
    mov x1, #4096
    mov x8, #215           // munmap
    svc #0
    cbnz x0, mmap_failed
    marker terminator
    cbz w20, group_42
    mov x8, #172           // getpid
    svc #0
    mov x1, x20
    mov x8, #129           // kill(getpid(), SIGKILL)
    svc #0
    mov w0, #95            // self SIGKILL must never return to user mode
    b group_exit
group_42:
    mov w0, #42
    b group_exit

.global last_member
last_member:
    adrp x19, root_tid
    add x19, x19, :lo12:root_tid
    mov x0, x19
    mov x8, #96            // set_tid_address
    svc #0
    cmp x0, #0
    b.le tid_failed
    spawn_thread
    cbz x0, join_root
    tbnz x0, #63, clone_failed
    mov x0, #0
    mov x8, #93            // raw exit leaves the sibling live
    svc #0
    brk #0

join_root:
    ldar w2, [x19]
    cbz w2, sole_member
    mov x0, x19
    mov x1, #0             // FUTEX_WAIT
    mov x3, #0
    mov x8, #98
    svc #0
    cbz x0, join_root
    cmn x0, #11            // EAGAIN: clear raced with enrolment
    b.eq join_root
    b tid_failed
sole_member:
    marker last
    mov w0, #43
    b group_exit

.global idle_root
idle_root:
    sub sp, sp, #16
    mov x0, sp
    mov x1, #0
    mov x8, #59            // pipe2
    svc #0
    cbnz x0, pipe_failed
    mmap_page
    cmn x0, #4095
    b.cs mmap_failed
    mov x19, x0

    // With no other member and no pipe writer runnable, ITIMER_REAL is
    // the only wake source. The seat must settle the root's terminal
    // after the timer's native SIGALRM default action.
    marker idle
    mov x0, #0             // ITIMER_REAL
    adrp x1, alarm_value
    add x1, x1, :lo12:alarm_value
    mov x2, #0
    mov x8, #103           // setitimer
    svc #0
    cbnz x0, timer_failed
    ldr w0, [sp]
    mov x1, x19
    mov x2, #1
    mov x8, #63            // blocking read
    svc #0
    mov w0, #94
    b group_exit

pipe_failed:
    mov w0, #91
    b group_exit
mmap_failed:
    mov w0, #92
    b group_exit
clone_failed:
    mov w0, #93
    b group_exit
tid_failed:
    mov w0, #96
    b group_exit
timer_failed:
    mov w0, #97
group_exit:
    mov x8, #94           // exit_group
    svc #0
    brk #0

.section .rodata
terminator: .ascii "T"
last: .ascii "L"
idle: .ascii "I"
.balign 8
alarm_value: .quad 0, 0, 0, 100000

.data
.balign 4
root_tid: .long 1
.bss
.balign 16
thread_stack: .skip 16384
thread_stack_end:
.section .note.GNU-stack,"",%progbits
