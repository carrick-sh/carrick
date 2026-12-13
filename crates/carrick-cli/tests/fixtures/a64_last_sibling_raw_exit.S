// The root's raw exit(7) leaves a live sibling. The root registers a
// clear-tid word before clone; only retirement clears it. After the sibling
// joins that retirement, it takes raw exit(79) as the last member.
// Native Linux: stdout "S\n", status 79. Setup/join failures exit 91..93.
.global _start
.text
_start:
    adrp x19, root_tidword
    add x19, x19, :lo12:root_tidword
    mov x0, x19
    mov x8, #96             // set_tid_address
    svc #0
    mov x20, #91
    cmp x0, #0
    b.le fail
    ldr x0, =0x50f00       // thread clone flags
    adrp x1, sibling_stack_end
    add x1, x1, :lo12:sibling_stack_end
    mov x2, #0
    mov x3, #0
    mov x4, #0
    mov x8, #220            // clone
    svc #0
    cbz x0, sibling
    mov x20, #92
    cmp x0, #0
    b.lt fail
    mov x0, #7
    mov x8, #93             // root's non-last raw exit
    svc #0
    brk #0
sibling:
join:
    ldr w9, [x19]
    cbz w9, joined
    mov x0, x19
    mov x1, #0              // FUTEX_WAIT
    mov w2, w9
    adrp x3, deadline
    add x3, x3, :lo12:deadline
    mov x8, #98
    svc #0
    cbz x0, join
    cmn x0, #11             // EAGAIN: root already cleared
    b.eq join
    cmn x0, #4              // EINTR: inspect the word again
    b.eq join
    mov x20, #93
    b fail
joined:
    mov x0, #1
    adrp x1, ok
    add x1, x1, :lo12:ok
    mov x2, #2
    mov x8, #64             // write "S\n" after root retired
    svc #0
    mov x0, #79
    mov x8, #93             // sibling's last raw exit
    svc #0
    brk #0
fail:
    mov x0, x20
    mov x8, #94             // fixture failure
    svc #0
    brk #0

.data
.balign 8
deadline: .quad 20, 0
root_tidword: .long 1
.section .bss
.balign 16
sibling_stack: .skip 16384
sibling_stack_end:
.section .rodata
ok: .ascii "S\n"
.section .note.GNU-stack,"",%progbits
