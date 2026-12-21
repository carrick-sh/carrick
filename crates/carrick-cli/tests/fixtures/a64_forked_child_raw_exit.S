// #4258 L7b.3a witness (c): a forked child leaves by raw exit(5) and the
// parent's wait4 reads status 5.
// Expected stdout "C\n", exit 42.
// Failure exits:
//   91 clone(SIGCHLD) failed
//   92 wait4 failed or returned wrong pid
//   93 child wait status != WEXITED(5) (0x500)
.global _start
.text
_start:
    mov x0, #17                 // SIGCHLD
    mov x1, #0
    mov x2, #0
    mov x3, #0
    mov x4, #0
    mov x8, #220                // clone
    svc #0
    cbz x0, child
    mov x20, #91
    cmp x0, #0
    b.lt fail
    mov x19, x0                 // child pid

wait_loop:
    mov x0, x19
    adrp x1, wstatus
    add x1, x1, :lo12:wstatus
    mov x2, #0
    mov x3, #0
    mov x8, #260                // wait4
    svc #0
    cmn x0, #4                  // EINTR
    b.eq wait_loop
    mov x20, #92
    cmp x0, x19
    b.ne fail

    mov x20, #93
    adrp x9, wstatus
    add x9, x9, :lo12:wstatus
    ldr w9, [x9]
    cmp w9, #0x500              // exited with status 5
    b.ne fail

    mov x0, #1
    adrp x1, ok
    add x1, x1, :lo12:ok
    mov x2, #2
    mov x8, #64                 // write("C\n")
    svc #0
    mov x20, #42
fail:
    mov x0, x20
    mov x8, #94                 // exit_group
    svc #0
    brk #0

child:
    mov x0, #5
    mov x8, #93                 // raw exit(5)
    svc #0
    brk #0

.data
.balign 4
wstatus: .long 0
.section .rodata
ok: .ascii "C\n"
.section .note.GNU-stack,"",@progbits
