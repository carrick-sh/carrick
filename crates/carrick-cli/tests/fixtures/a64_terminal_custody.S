// L2a idle terminal custody: the root parks on a futex while its sibling
// exits the group without a host crossing. The terminal must cross on the
// idle seat, carrying the sibling's exit_group(61) status.

.text
.global idle_root
idle_root:
    ldr x0, =0x50f00      // CLONE_VM | FS | FILES | SIGHAND | THREAD | SYSVSEM
    adrp x1, thread_stack_end
    add x1, x1, :lo12:thread_stack_end
    mov x2, #0
    mov x3, #0
    mov x4, #0
    mov x8, #220          // clone
    svc #0
    cbz x0, idle_owner
    tbnz x0, #63, clone_failed

    // The root has no wake source of its own. The sibling makes no host
    // crossing before exit_group, so it can retire from the native lane.
    adrp x0, root_tid
    add x0, x0, :lo12:root_tid
    mov x1, #0             // FUTEX_WAIT
    mov x2, #1
    mov x3, #0
    mov x8, #98
    svc #0
    mov w0, #97            // only process termination should end the wait
    b group_exit
idle_owner:
    mov w0, #61
    b group_exit
clone_failed:
    mov w0, #93
group_exit:
    mov x8, #94            // exit_group
    svc #0
    brk #0

.data
.balign 4
root_tid: .long 1
.bss
.balign 16
thread_stack: .skip 16384
thread_stack_end:
.section .note.GNU-stack,"",%progbits
