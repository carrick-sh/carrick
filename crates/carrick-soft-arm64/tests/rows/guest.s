// The guests of the rows. Each label is where one CPU begins, at EL1, with the MMU on and no kernel.
//
// x0  the page that they share           x1  this CPU's flag   x2  the other CPU's
// x3  a page that comes and goes         x4  its table entry   x5, x6  two entries for it
// x7  the frame behind x5, elsewhere     x8  a page of code    x28 how many rounds
//
// What they say when they are through: x19 rounds done, x20 how often the two met, x21 wrong answers. x19 also shows
// the watchdog that the CPU gets on.
        .arch   armv8.1-a
        .text
        .balign 2048
        .globl  guest_start
guest_start:
// Only a data abort is expected, and only where x16 isn't 0. It counts them and skips the instruction.
vectors:
        .skip   0x200
        mrs     x17, esr_el1
        lsr     x17, x17, #26
        cmp     x17, #0x25
        b.ne    9f
        cbz     x16, 9f
        mrs     x17, elr_el1
        add     x17, x17, #4
        msr     elr_el1, x17
        add     x16, x16, #1
        eret
9:      hvc     #3
        .balign 2048

        .macro  through
        hvc     #2
        .endm
        .macro  again, label
        add     x19, x19, #1
        cmp     x19, x28
        b.lo    \label
        through
        .endm
// \old is what this CPU found, and \new what it left. If it finds something else than it left, the other was there.
        .macro  met_if_changed, old, new
        cmp     \old, x27
        cinc    x20, x20, ne
        mov     x27, \new
        .endm
// Waits until the other CPU's flag is at least \value.
        .macro  await, value
77:     ldar    x26, [x2]
        cmp     x26, \value
        b.lo    77b
        .endm

// Both add 1 to the word at x0.
        .globl  add_ldxr
add_ldxr:
1:      ldxr    x9, [x0]
        add     x10, x9, #1
        stxr    w11, x10, [x0]
        cbnz    w11, 1b
        met_if_changed x9, x10
        again   1b

// More instructions between the two halves than the engine copies.
        .globl  add_long
add_long:
1:      ldxr    x9, [x0]
        .rept   16
        nop
        .endr
        add     x10, x9, #1
        stxr    w11, x10, [x0]
        cbnz    w11, 1b
        met_if_changed x9, x10
        again   1b

// Its window names each of X0 to X28, so none is left for the engine.
        .globl  add_full
add_full:
1:      ldxr    x9, [x0]
        add     x10, x9, #1
        madd    x12, x1, x2, x3
        madd    x13, x4, x5, x6
        madd    x14, x7, x8, x16
        madd    x15, x17, x18, x19
        madd    x22, x20, x21, x25
        madd    x23, x26, x27, x28
        mov     x24, x9
        stxr    w11, x10, [x0]
        cbnz    w11, 1b
        met_if_changed x9, x10
        again   1b

        .globl  add_lse
add_lse:
        mov     x13, #1
1:      ldadd   x13, x9, [x0]
        add     x10, x9, #1
        met_if_changed x9, x10
        again   1b

        .globl  add_cas
add_cas:
1:      ldr     x9, [x0]
2:      add     x10, x9, #1
        mov     x11, x9
        cas     x11, x10, [x0]
        cmp     x11, x9
        mov     x9, x11
        b.ne    2b
        met_if_changed x9, x10
        again   1b

// A lock at 64 guards the word. The way back from a taken lock leaves its load-exclusive open.
        .globl  add_locked
add_locked:
        add     x22, x0, #64
        mov     w12, #1
1:      ldaxr   w9, [x22]
        cbnz    w9, 1b
        stxr    w10, w12, [x22]
        cbnz    w10, 1b
        ldr     x9, [x0]
        add     x10, x9, #1
        str     x10, [x0]
        stlr    wzr, [x22]
        met_if_changed x9, x10
        again   1b

        .globl  add_plain
add_plain:
1:      ldr     x9, [x0]
        add     x10, x9, #1
        str     x10, [x0]
        met_if_changed x9, x10
        again   1b

// Two words at once. They are always the same.
        .globl  add_pair
add_pair:
1:      ldxp    x9, x10, [x0]
        add     x11, x9, #1
        add     x12, x10, #1
        stxp    w13, x11, x12, [x0]
        cbnz    w13, 1b
        cmp     x9, x10
        cinc    x21, x21, ne
        met_if_changed x9, x11
        again   1b

// The same with one instruction, which begins with what it left the last time.
        .globl  add_casp
add_casp:
        ldp     x14, x15, [x0]
1:      mov     x10, x14
        mov     x11, x15
        add     x12, x14, #1
        add     x13, x15, #1
        casp    x10, x11, x12, x13, [x0]
        cmp     x10, x14
        ccmp    x11, x15, #0, eq
        mov     x14, x10
        mov     x15, x11
        b.ne    1b
        cmp     x10, x11
        cinc    x21, x21, ne
        met_if_changed x10, x12
        mov     x14, x12
        mov     x15, x13
        again   1b

// Exclusives that nobody finishes, in front of the adds: a store with no load before it, the same and then a way out of
// it, and a load with no store behind it, of the same word and of another one.
        .globl  stray_then_casp
stray_then_casp:
        stxr    w9, x10, [x0]
        b       add_casp
        .globl  stray_then_cas
stray_then_cas:
        stxr    w9, x10, [x0]
        b       add_cas
        .globl  stray_and_back
stray_and_back:
        stxr    w9, x10, [x0]
        clrex
        adr     x9, add_casp
        msr     elr_el1, x9
        mov     x9, #0x3c5
        msr     spsr_el1, x9
        eret
        .globl  open_then_casp
open_then_casp:
        ldxr    x9, [x0]
        b       add_casp
        .globl  open_elsewhere_then_casp
open_elsewhere_then_casp:
        add     x22, x0, #64
        ldxr    x9, [x22]
        b       add_casp

// As `add_casp`, but a load-exclusive of something else is open each time. So the engine runs it in Rust.
        .globl  add_casp_slowly
add_casp_slowly:
        add     x22, x0, #64
        ldp     x14, x15, [x0]
1:      mov     x10, x14
        mov     x11, x15
        add     x12, x14, #1
        add     x13, x15, #1
        ldxr    x9, [x22]
        casp    x10, x11, x12, x13, [x0]
        clrex
        cmp     x10, x14
        ccmp    x11, x15, #0, eq
        mov     x14, x10
        mov     x15, x11
        b.ne    1b
        cmp     x10, x11
        cinc    x21, x21, ne
        met_if_changed x10, x12
        mov     x14, x12
        mov     x15, x13
        again   1b

// Adds until the other CPU says at 128 that it's through.
        .globl  add_until
add_until:
1:      ldxr    x9, [x0]
        add     x9, x9, #1
        stxr    w10, x9, [x0]
        cbnz    w10, 1b
        add     x19, x19, #1
        ldr     x11, [x0, #128]
        cbz     x11, 1b
        through

        .globl  add_until_long
add_until_long:
1:      ldxr    x9, [x0]
        .rept   16
        nop
        .endr
        add     x9, x9, #1
        stxr    w10, x9, [x0]
        cbnz    w10, 1b
        add     x19, x19, #1
        ldr     x11, [x0, #128]
        cbz     x11, 1b
        through

// Stores a number in the word's upper half, and looks whether it stays. The adds only change the lower half.
        .globl  store_check
store_check:
1:      add     x9, x19, #1
        lsl     x10, x9, #32
        str     x10, [x0]
        dmb     ish
        mov     x11, #16
2:      ldr     x12, [x0]
        lsr     x13, x12, #32
        cmp     x13, x9
        b.ne    3f
        subs    x11, x11, #1
        b.ne    2b
        cmp     w12, #0
        cinc    x20, x20, ne
        b       4f
3:      add     x21, x21, #1
4:      add     x19, x19, #1
        cmp     x19, x28
        b.lo    1b
        str     x28, [x0, #128]
        through

// A stack of nodes without a lock: the word at x0 is its head. In a node, 0 is the next one, and 8 says that somebody
// has it. Each round takes two and gives both back, in the same order. So a head may be the same as before and
// have another node after it.
        .macro  pop, node
1:      ldaxr   \node, [x0]
        cbz     \node, 2f
        ldr     x10, [\node]
        stxr    w11, x10, [x0]
        cbz     w11, 3f
        b       1b
// It is never empty for long.
2:      clrex
        add     x23, x23, #1
        tbz     x23, #26, 1b
        add     x21, x21, #1
        through
3:
        .endm
        .macro  push, node
1:      ldr     x10, [x0]
        str     x10, [\node]
        ldxr    x12, [x0]
        cmp     x12, x10
        b.ne    1b
        stlxr   w11, \node, [x0]
        cbnz    w11, 1b
        .endm
        .globl  stack
stack:
7:      mov     x23, #0
        pop     x9
        cmp     x9, x27
        cinc    x20, x20, ne
        pop     x13
        ldr     x12, [x9, #8]
        ldr     x14, [x13, #8]
        orr     x12, x12, x14
        cmp     x12, #0
        cinc    x21, x21, ne
        str     x28, [x9, #8]
        str     x28, [x13, #8]
        dmb     ish
        str     xzr, [x9, #8]
        str     xzr, [x13, #8]
        push    x9
        push    x13
        mov     x27, x13
        again   7b

// Between the two halves, the other CPU stores what is there already.
        .globl  held_0
held_0:
1:      add     x22, x19, #1
        ldxr    x9, [x0]
        stlr    x22, [x1]
        await   x22
        stxr    w11, x9, [x0]
        cmp     w11, #0
        cinc    x21, x21, eq
        add     x20, x20, #1
        again   1b
        .globl  held_1
held_1:
1:      add     x22, x19, #1
        await   x22
        ldr     x9, [x0]
        str     x9, [x0]
        dmb     ish
        stlr    x22, [x1]
        again   1b

// Between the two halves, the page gets another frame, or the same one again.
        .macro  recycle, to, count
        str     x5, [x4]
        dsb     ish
        lsr     x10, x3, #12
1:      ldxr    x9, [x3]
        str     \to, [x4]
        dsb     ishst
        tlbi    vae1is, x10
        dsb     ish
        isb
        stxr    w11, x9, [x3]
        cmp     w11, #0
        cinc    \count, \count, eq
        str     x5, [x4]
        dsb     ishst
        tlbi    vae1is, x10
        dsb     ish
        isb
        again   1b
        .endm
        .globl  recycle_other
recycle_other:
        recycle x6, x21
        .globl  recycle_same
recycle_same:
        recycle x5, x20

// Takes the page away, and then writes 1 to its frame. Whoever still sees that used an old translation. It goes on when
// the reader has tried again twice.
        .globl  unmap_0
unmap_0:
        lsr     x10, x3, #12
        mov     x9, #1
1:      str     x5, [x4]
        dsb     ish
        ldr     x11, [x0, #64]
        add     x11, x11, #2
2:      ldr     x12, [x0, #64]
        cmp     x12, x11
        b.lo    2b
        str     xzr, [x4]
        dsb     ishst
        tlbi    vae1is, x10
        dsb     ish
        isb
        str     x9, [x7]
        dsb     ish
        ldr     x11, [x0, #192]
        add     x11, x11, #2
3:      ldr     x12, [x0, #192]
        cmp     x12, x11
        b.lo    3b
        str     xzr, [x7]
        dsb     ish
        add     x20, x20, #1
        add     x19, x19, #1
        cmp     x19, x28
        b.lo    1b
        str     x9, [x0, #128]
        through
        .globl  unmap_1
unmap_1:
        mov     x16, #1
        mov     x10, #0
1:      mov     x9, #2
        ldr     x9, [x3]
        cmp     x9, #1
        cinc    x21, x21, eq
        cbnz    x9, 2f
        add     x10, x10, #1
        str     x10, [x0, #64]
2:      add     x19, x19, #1
        str     x19, [x0, #192]
        ldr     x11, [x0, #128]
        cbz     x11, 1b
        through

// At x8 there is a branch to one of 64 functions, and each returns its number. This changes the branch as the
// manual says (B2.4.4), and then says so. It goes on when somebody has called it since.
        .macro  rewrite, tell:vararg
1:      ldr     x11, [x0, #64]
2:      ldr     x12, [x0, #64]
        cmp     x12, x11
        b.eq    2b
        add     x9, x19, #1
        and     x10, x9, #63
        lsl     x10, x10, #1
        add     x10, x10, #16
        movz    w11, #0x1400, lsl #16
        orr     w11, w11, w10
        str     w11, [x8]
        dc      cvau, x8
        dsb     ish
        \tell
        dsb     ish
        isb
        stlr    x9, [x0]
        // STLR does not hold back the next round's plain store of the branch (Arm ARM B2.3);
        // without this barrier the next branch can be fetched before this number is seen, giving r = b + 2 (#5125).
        dmb     ish
        add     x20, x20, #1
        again   1b
        .endm
        .globl  rewrite_page
rewrite_page:
        rewrite ic ivau, x8
        .globl  rewrite_all
rewrite_all:
        rewrite ic ialluis
// \store may come between the two looks at the number.
        .macro  call, to, store:vararg
1:      ldar    x9, [x0]
        \store
        // LDAR does not order a following ISB or instruction fetch in Arm ARM B2.3 (IFB-ob);
        // DSB ISHLD makes the ISB wait for the load so the fetch cannot see code older than x9 (#5125).
        dsb     ishld
        isb
        blr     \to
        ldar    x11, [x0]
        // How new was it, and how new may it have been? After 62 changes in one call nobody knows.
        sub     x12, x15, x9
        and     x12, x12, #63
        sub     x13, x11, x9
        add     x13, x13, #1
        cmp     x13, #62
        b.hi    2f
        cmp     x12, x13
        b.ls    2f
        cmp     x21, #16
        b.hs    3f
        add     x14, x1, x21, lsl #2
        orr     x12, x12, x13, lsl #8
        str     w12, [x14]
3:      add     x21, x21, #1
2:      add     x19, x19, #1
        str     x19, [x0, #64]
        cmp     x9, x28
        b.lo    1b
        through
        .endm
        .globl  call_latest
call_latest:
        call    x8
// Before the branch there are another look at the number, a DSB ISHLD and an ISB, in one block with it.
        .globl  call_behind_isb
call_behind_isb:
        sub     x22, x8, #12
        call    x22
// It also stores into the page that its own code is in. The engine does such a store in Rust.
        .balign 64
beside: .skip   16
        .globl  call_and_store
call_and_store:
        adr     x22, beside
        call    x8, str q0, [x22]

// One stores a number at 0 and then at 64. The other reads them the other way round. It must not find the second newer.
        .macro  writes, store, fence:vararg
1:      add     x9, x19, #1
        add     x22, x0, #64
        str     x9, [x0]
        \fence
        \store  x9, [x22]
        again   1b
        .endm
        .macro  reads, load, fence:vararg
        add     x22, x0, #64
1:      \load   x9, [x22]
        \fence
        ldr     x10, [x0]
        cmp     x10, x9
        cinc    x21, x21, lo
        met_if_changed x9, x9
        add     x19, x19, #1
        cmp     x9, x28
        b.lo    1b
        through
        .endm
        .globl  mp_dmb_0
mp_dmb_0:
        writes  str, dmb ishst
        .globl  mp_dmb_1
mp_dmb_1:
        reads   ldr, dmb ishld
        .globl  mp_acquire_0
mp_acquire_0:
        writes  stlr
        .globl  mp_acquire_1
mp_acquire_1:
        reads   ldar

// Each stores to its own word and then reads the other's. It is wrong if both miss the store. CPU 0 counts that.
        .macro  buffer, mine, other, store, load, counts, fence:vararg
        add     x23, x0, #\mine
        add     x24, x0, #\other
1:      add     x22, x19, #1
        stlr    x22, [x1]
        await   x22
        \store  x22, [x23]
        \fence
        \load   x9, [x24]
        cmp     x9, x22
        cset    x10, lo
        orr     x11, x10, x22, lsl #1
        str     x11, [x1, #8]
        dmb     ish
2:      ldr     x12, [x2, #8]
        cmp     x12, x22, lsl #1
        b.lo    2b
        and     x10, x10, x12
        .if     \counts
        add     x21, x21, x10
        .endif
        add     x20, x20, #1
        again   1b
        .endm
        .globl  sb_plain_0
sb_plain_0:
        buffer  0, 64, str, ldr, 1
        .globl  sb_plain_1
sb_plain_1:
        buffer  64, 0, str, ldr, 0
        .globl  sb_dmb_0
sb_dmb_0:
        buffer  0, 64, str, ldr, 1, dmb ish
        .globl  sb_dmb_1
sb_dmb_1:
        buffer  64, 0, str, ldr, 0, dmb ish
        .globl  sb_acquire_0
sb_acquire_0:
        buffer  0, 64, stlr, ldar, 1
        .globl  sb_acquire_1
sb_acquire_1:
        buffer  64, 0, stlr, ldar, 0

// They take turns: each waits for its number and stores the next one. A second store wipes out the answer, and then both
// wait for good. The engine runs these stores in Rust.
        .macro  turns, first, at, store:vararg
        mov     x9, #\first
        add     x22, x0, #\at
1:      ldur    x11, [x0, #\at]
        cmp     x11, x9
        b.ne    1b
        add     x10, x9, #1
        fmov    d0, x10
        \store
        add     x9, x9, #2
        add     x20, x20, #1
        again   1b
        .endm
        .globl  turns_simd_0
turns_simd_0:
        turns   0, 0, st1 {v0.1d}, [x22]
        .globl  turns_simd_1
turns_simd_1:
        turns   1, 0, st1 {v0.1d}, [x22]
        .globl  turns_odd_0
turns_odd_0:
        turns   0, 3, str x10, [x22]
        .globl  turns_odd_1
turns_odd_1:
        turns   1, 3, str x10, [x22]

// All four quarters of what one stores are the same.
        .globl  tear_0
tear_0:
        mov     x12, #0x0001000100010001
1:      and     x9, x19, #0xffff
        mul     x9, x9, x12
        fmov    d0, x9
        st1     {v0.1d}, [x0]
        add     x19, x19, #1
        cmp     x19, x28
        b.lo    1b
        str     x28, [x0, #128]
        through
        .globl  tear_1
tear_1:
1:      ldr     x9, [x0]
        ror     x10, x9, #16
        cmp     x9, x10
        cinc    x21, x21, ne
        met_if_changed x9, x9
        add     x19, x19, #1
        ldr     x11, [x0, #128]
        cbz     x11, 1b
        through

// `DC CVAU` where a page is, and where none is. x20 and x21 say how many faults each took.
        .globl  clean
clean:
        mov     x16, #1
        dc      cvau, x0
        sub     x20, x16, #1
        mov     x16, #1
        dc      cvau, x3
        sub     x21, x16, #1
        through

// Atomics and exclusives on a page that may only be read, after a load has found it. Each has to fault, and the word
// stays as it is. x20 and x21 say how many of each kind wrote.
        .globl  read_only
read_only:
        orr     x9, x5, #0x80
        str     x9, [x4]
        dsb     ish
        isb
1:      mov     x16, #1
        ldr     x10, [x3]
        mov     x9, #1
        ldadd   x9, x11, [x3]
        swp     x9, x11, [x3]
        cas     x10, x9, [x3]
        casp    x10, x11, x12, x13, [x3]
        add     x20, x20, #5
        sub     x20, x20, x16
        mov     x16, #1
        ldr     x10, [x3]
        mov     w12, #0
        ldxr    x11, [x3]
        add     x11, x11, #1
        stxr    w12, x11, [x3]
        cbnz    w12, 2f
        add     x21, x21, #2
        sub     x21, x21, x16
2:      again   1b

        .globl  spin
spin:
        add     x19, x19, #1
        b       spin

// One program for each fault, at EL0. x0 is a multiple of 16, and x1 is 8 more. Nothing is at address 0. A program whose
// instruction doesn't fault gets to its `hvc`, which is undefined at EL0.
        .macro  faulting, name
        .globl  \name
\name:
        .endm
// The stack's two pages are in use before that. Otherwise the engine would take its slow way for the page's sake, and
// nobody would see whether translated code looks at the stack pointer.
        .macro  on_odd_stack, name, instruction:vararg
        faulting \name
        ldr     x9, [x0]
        str     x9, [x0]
        ldr     x9, [x0, #-16]
        str     x9, [x0, #-16]
        mov     sp, x1
        b       1f
1:
        \instruction
        through
        .endm
        on_odd_stack stack_load, ldr x9, [sp]
        on_odd_stack stack_store, str xzr, [sp, #-16]!
        on_odd_stack stack_byte, ldrb w9, [sp, #8]
        on_odd_stack stack_pair, ldp x9, x10, [sp], #16
        on_odd_stack stack_vector, ldr q0, [sp, #8]
        on_odd_stack stack_vectors, ld1 {v0.16b}, [sp]
        on_odd_stack stack_acquire, ldar x9, [sp]
        on_odd_stack stack_exclusive, ldxr x9, [sp]
        on_odd_stack stack_prefetch, prfm pldl1keep, [sp]
        on_odd_stack stack_address, add x9, sp, #8
// The engine copies this one whole.
        faulting stack_window
        mov     sp, x1
1:      ldxr    x9, [sp]
        stxr    w10, x9, [sp]
        cbnz    w10, 1b
        through
        faulting even_stack
        mov     sp, x0
        str     xzr, [sp, #-16]!
        ldp     x9, x10, [sp], #16
        through
        faulting odd_load
        add     x9, x0, #12
        ldr     x10, [x9]
        through
        faulting odd_acquire
        add     x9, x0, #12
        ldar    x10, [x9]
        through
        faulting odd_release
        add     x9, x0, #12
        stlr    x10, [x9]
        through
        faulting odd_exclusive
        add     x9, x0, #12
        ldxr    x10, [x9]
        through
        faulting odd_pair
        casp    x10, x11, x12, x13, [x1]
        through
        faulting odd_jump
        adr     x9, 1f + 2
        br      x9
1:      through
        faulting nothing_there
        mov     x9, #0
        ldr     x10, [x9]
        through
        faulting undefined
        udf     #0
        faulting breakpoint
        brk     #0
        faulting privileged
        msr     daifset, #15

// At EL1: the system registers that are only values, and loads of what is beside the code. All in one block.
        .globl  values
values:
        mvn     x0, xzr
        msr     tpidr_el1, x0
        sub     x1, x0, #1
        msr     elr_el1, x1
        sub     x2, x0, #2
        msr     spsr_el1, x2
        sub     x3, x0, #3
        msr     esr_el1, x3
        sub     x4, x0, #4
        msr     far_el1, x4
        sub     x5, x0, #5
        msr     tpidr_el0, x5
        sub     x6, x0, #6
        msr     tpidrro_el0, x6
        mrs     x7, tpidr_el1
        mrs     x8, elr_el1
        mrs     x9, spsr_el1
        mrs     x10, esr_el1
        mrs     x11, far_el1
        mrs     x12, tpidr_el0
        mrs     x13, tpidrro_el0
        mrs     xzr, tpidr_el1
        msr     tpidr_el1, xzr
        mrs     x14, tpidr_el1
        ldr     w15, 1f
        ldr     x16, 1f
        ldrsw   x17, 1f
        hvc     #2
        .balign 8
1:      .quad   0x12345678fedcba98

// Each vector register twice as large, half of them in a block of their own.
        .globl  doubles
doubles:
        .irp    n, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15
        add     v\n\().2d, v\n\().2d, v\n\().2d
        .endr
        b       1f
1:
        .irp    n, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31
        add     v\n\().2d, v\n\().2d, v\n\().2d
        .endr
        hvc     #2

// At EL1, on SP_EL1 at first. X9 = SP_EL0, X10 = SP_EL1, X11 = DAIF at the end.
        .globl  stacks
stacks:
        mov     x1, #0x1000
        msr     sp_el0, x1
        mov     x2, #0x2000
        mov     sp, x2
        msr     spsel, #1
        add     sp, sp, #0x10
        msr     spsel, #0
        add     sp, sp, #0x20
        mov     x9, sp
        msr     spsel, #0
        add     sp, sp, #0x40
        msr     spsel, #1
        mov     x10, sp
        mrs     x3, sp_el0
        mrs     xzr, sp_el0
        msr     daifset, #2
        msr     daifset, #1
        hvc     #2
// SP_EL0 is in use, so its name isn't.
        .globl  own_stack
own_stack:
        msr     spsel, #0
        mrs     x3, sp_el0
        hvc     #2

// Two looks at the clock, as our kernel does it.
        .globl  clock
clock:
        ldr     x5, 1f
        isb
        mrs     x9, cntvct_el0
        isb
        mrs     x10, cntvct_el0
        mrs     xzr, tpidr_el1
        hvc     #2
        .balign 8
1:      .quad   0

// Reads the word in x3 each time that somebody lets it go on.
        .globl  look
look:   ldr     x9, [x3]
        hvc     #2
        b       look
// Gives the page at x3 its other frame, and then flushes another page x0 times.
        .globl  flush_often
flush_often:
        str     x6, [x4]
        dsb     ishst
        lsr     x10, x3, #12
        tlbi    vae1is, x10
        dsb     ish
        add     x10, x10, #64
1:      cbz     x0, 2f
        tlbi    vae1is, x10
        dsb     ish
        sub     x0, x0, #1
        b       1b
2:      hvc     #2
// Calls the code at x3, gives that page its other frame, flushes the space, and calls again. X11 and X12 are the answers.
// Neither page is global.
        .globl  call_own
call_own:
        orr     x5, x5, #0x800
        orr     x6, x6, #0x800
        str     x5, [x4]
        dsb     ishst
        isb
        blr     x3
        mov     x11, x15
        str     x6, [x4]
        dsb     ishst
        tlbi    aside1, xzr
        dsb     nsh
        isb
        blr     x3
        mov     x12, x15
        hvc     #2
// One call of the code at x3, by the kernel and by a program. X15 is the answer.
        .globl  kernel_calls
kernel_calls:
        blr     x3
        hvc     #2
        .globl  program_calls
program_calls:
        blr     x3
        svc     #0
// A program reads from the window's page and writes to it, three times. The CPU has to look for it once, and then its code
// does so by itself. Then it calls the kernel, and does the same again.
        .globl  program_reads
program_reads:
        .rept   3
        ldr     x15, [x3]
        str     x15, [x3, #8]
        b       . + 4
        .endr
        svc     #0
        b       program_reads
// A program uses X24 pages that are X10 apart, X19 times by turns. It adds up what it loads (X21) and what the code there
// answers (X22), and stores X23 into a word for each of them. Then it calls the kernel, and does it all again. X27 and X28
// are the sums of the time before.
        .globl  program_goes_round
program_goes_round:
        mov     x26, x19
1:      mov     x9, x3
        mov     x20, x24
        mov     x17, #16
2:      ldr     x15, [x9, #8]
        add     x21, x21, x15
        str     x23, [x9, x17]
        blr     x9
        add     x22, x22, x15
        add     x17, x17, #8
        add     x9, x9, x10
        sub     x20, x20, #1
        cbnz    x20, 2b
        sub     x26, x26, #1
        cbnz    x26, 1b
        svc     #0
        mov     x27, x21
        mov     x28, x22
        mov     x21, #0
        mov     x22, #0
        add     x23, x23, #1
        b       program_goes_round
// X0 turns of a loop that waits for somebody.
        .globl  wait_loop
wait_loop:
        isb
        sub     x0, x0, #1
        cbnz    x0, wait_loop
        hvc     #2
// A load that is fine, and gets the page. Then one that isn't aligned if x11 is odd.
        .globl  odd_look
odd_look:
        ldr     x9, [x0]
        ldr     x10, [x11]
        hvc     #2
// X0 turns of eight blocks, with a flush of the space in each. The code is global.
        .globl  flush_space
flush_space:
        tlbi    aside1, xzr
        dsb     nsh
        isb
        .rept   8
        b       . + 4
        .endr
        sub     x0, x0, #1
        cbnz    x0, flush_space
        hvc     #2
// X0 turns: a flush of one page, and a look at another one.
        .globl  flush_beside
flush_beside:
        ldr     x9, [x3]
        lsr     x10, x3, #12
        add     x10, x10, #64
1:      tlbi    vae1is, x10
        dsb     ish
        ldr     x9, [x3]
        sub     x0, x0, #1
        cbnz    x0, 1b
        hvc     #2

// X0 turns of one block, which adds 3 to X1 each time.
        .globl  turns
turns:
        mov     x1, #0
        mov     x0, #1000
        b       1f
1:      add     x1, x1, #3
        subs    x0, x0, #1
        b.ne    1b
        hvc     #2

// What catches them on the engine.
        .balign 4096
        .globl  fault_vectors
fault_vectors:
        .skip   0x200
        hvc     #3
        .skip   0x1fc
        hvc     #3
        .skip   0x3fc
// Another table of vectors, which only has an entry for a program's call. The page is the only one that EL1 may run when all the
// others are a program's, so these are here too: a flush of the space, and one of the page in x10.
        .globl  next_page_vectors
next_page_vectors:
        .globl  flush_the_space
flush_the_space:
        tlbi    aside1, xzr
        dsb     nsh
        isb
        hvc     #2
        .globl  flush_the_page
flush_the_page:
        tlbi    vae1, x10
        dsb     nsh
        isb
        hvc     #2
// The kernel puts X11 into the table at X12, and flushes what X2 names. 1 is the X24 pages that are X10 apart, one by one, 2 is
// the space, and 3 is everything. \cpus is `is` if the flush is for every CPU. A CPU stops for such a flush, and gives back all
// the pages that its translated code uses by itself. If the flush is only its own, it has to find them.
        .macro  change_and_flush, cpus
        str     x11, [x12]
        dsb     ishst
        cmp     x2, #2
        b.eq    3f
        b.hi    4f
        mov     x16, x3
        mov     x18, x24
2:      lsr     x25, x16, #12
        tlbi    vae1\cpus, x25
        add     x16, x16, x10
        sub     x18, x18, #1
        cbnz    x18, 2b
        b       5f
3:      tlbi    aside1\cpus, xzr
        b       5f
4:      tlbi    vmalle1\cpus
5:      dsb     ish
        isb
        .endm
        .globl  change_the_page
change_the_page:
        change_and_flush is
        hvc     #2
// At the program's first call, which has X14 = 0, the kernel puts X11 into the table at X12 and flushes this CPU's space, or
// what X2 names if that isn't 0. X13 is what the program had read.
        .balign 1024
        cbnz    x14, 1f
        mov     x14, #1
        mov     x13, x15
        cbnz    x2, 6f
        str     x11, [x12]
        dsb     ishst
        tlbi    aside1, xzr
        dsb     nsh
        isb
        eret
6:      change_and_flush
        eret
1:      hvc     #2
        .balign 4096
        .globl  guest_end
guest_end:
