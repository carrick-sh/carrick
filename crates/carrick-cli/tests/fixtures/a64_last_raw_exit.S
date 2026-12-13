// Two live threads leave by raw exit. The child exits first; the root waits
// for CLONE_CHILD_CLEARTID, verifies the child's write, then exits last with
// status 79. Native Linux reports 79. A failed clone or join exits 91..93.
.global _start
.text
_start:
    adrp x19, tidword
    add x19, x19, :lo12:tidword
    ldr x0, =0x250f00       // thread flags | CLONE_CHILD_CLEARTID
    adrp x1, child_stack_end
    add x1, x1, :lo12:child_stack_end
    mov x2, #0
    mov x3, #0
    mov x4, x19
    mov x8, #220            // clone
    svc #0
    cbz x0, child
    mov x20, #91
    cmp x0, #0
    b.lt fail
join:
    ldr w9, [x19]
    cbz w9, joined
    mov x0, x19
    mov x1, #0              // FUTEX_WAIT
    mov w2, w9
    adrp x3, deadline
    add x3, x3, :lo12:deadline
    mov x8, #98             // futex
    svc #0
    cbz x0, join
    cmn x0, #11             // EAGAIN: child already cleared
    b.eq join
    mov x20, #92
    b fail
joined:
    adrp x9, child_marker
    add x9, x9, :lo12:child_marker
    ldr w9, [x9]
    cmp w9, #0x5a
    mov x20, #93
    b.ne fail
    mov x0, #79
    mov x8, #93             // last raw exit
    svc #0
    brk #0
fail:
    mov x0, x20
    mov x8, #94             // report fixture failure
    svc #0
    brk #0
child:
    adrp x9, child_marker
    add x9, x9, :lo12:child_marker
    mov w10, #0x5a
    str w10, [x9]
    mov x0, #7
    mov x8, #93             // non-last raw exit
    svc #0
    brk #0

.data
.balign 8
deadline: .quad 20, 0
tidword: .long 1
child_marker: .long 0
.section .bss
.balign 16
child_stack: .skip 16384
child_stack_end:
.section .note.GNU-stack,"",%progbits
