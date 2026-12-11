// Static AArch64 Linux fixture for the soft A64 inline-memory cost witness
// (#3897): 10000 calls (20000 with an argument) to a function shaped like
// a Go frame. The prologue
// is a pre-index SP store and an unscaled store, the body indexes its own
// frame through register offsets (LSL and a negative SXTW index whose upper
// word is garbage) and sign-extending loads, the epilogue an unscaled load
// and a post-index SP load. Every loaded value is checked: exit 0 when all
// match, 1 on the first mismatch.
.global _start
.text
_start:
    ldr x9, [sp]            // argc
    mov x19, #10000
    cmp x9, #1
    b.le 2f
    mov x19, #20000
2:
    mov x3, #1
1:
    bl frame
    subs x19, x19, #1
    b.ne 1b
    mov x0, #0
    mov x8, #94             // exit_group
    svc #0
    brk #0

frame:
    str x30, [sp, #-48]!    // pre-index SP
    stur x29, [sp, #-8]     // unscaled store
    sub x29, sp, #8
    mov x2, sp
    str x19, [x2, x3, lsl #3]   // register offset, LSL #3: [sp + 8]
    ldr x4, [x2, x3, lsl #3]
    cmp x4, x19
    b.ne bad
    mov x10, #-2
    add x7, sp, #24
    mov w5, #-2
    movk x5, #0x8123, lsl #48   // garbage above the SXTW index
    str w10, [x7, w5, sxtw #2]  // [sp + 24 - 8] = [sp + 16]
    ldrsw x11, [x7, w5, sxtw #2]
    cmn x11, #2
    b.ne bad
    ldursb w12, [sp, #16]       // 0xfe, sign-extended
    cmn w12, #2
    b.ne bad
    mov x6, #20
    mov w14, #0xbeef
    strh w14, [x2, x6, lsl #1]  // [sp + 40]
    ldrh w13, [x2, x6, lsl #1]
    cmp w13, w14
    b.ne bad
    ldur x29, [sp, #-8]         // unscaled load
    ldr x30, [sp], #48          // post-index SP
    ret
bad:
    mov x0, #1
    mov x8, #94
    svc #0
    brk #0
