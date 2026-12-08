// Static AArch64 Linux first-touch fixture for the soft A64 cost contract
// (#3787). argv[1] names the memory whose pages the program writes, one byte
// per page, PAGES pages:
//   "bss"   fresh pages of its own BSS;
//   "anon"  a fresh private anonymous mmap;
//   "half"  the same mmap, only its first PAGES/2 pages;
//   "none"  the same mmap, never touched (the baseline for "anon").
// "anon" minus "half" is the cost of PAGES/2 first touches alone: boot,
// the mmap and every one-time translation cancel out.
// Exit 0 on success, 2 on a bad argument, 3 if the mmap failed, 4 if a
// written byte does not read back.
.equ PAGES, 64
.equ PAGE, 4096
.global _start
.text
_start:
    ldr x0, [sp]            // argc
    cmp x0, #2
    b.lt bad
    ldr x1, [sp, #16]       // argv[1]
    ldrb w2, [x1]
    mov x14, #PAGES         // pages to touch
    cmp w2, #'b'
    b.eq bss
    cmp w2, #'a'
    b.eq anon
    cmp w2, #'n'
    b.eq anon
    mov x14, #(PAGES / 2)
    cmp w2, #'h'
    b.eq anon
bad:
    mov x0, #2
    b exit
anon:
    mov w12, w2             // remember "anon" vs "none"
    mov x0, #0              // addr
    mov x1, #(PAGES * PAGE) // length
    mov x2, #3              // PROT_READ | PROT_WRITE
    mov x3, #0x22           // MAP_PRIVATE | MAP_ANONYMOUS
    mov x4, #-1             // fd
    mov x5, #0              // offset
    mov x8, #222            // mmap
    svc #0
    cmn x0, #4096
    b.hi mapfail
    mov x9, x0
    cmp w12, #'n'
    b.eq ok
    b touch
bss:
    adrp x9, buf
    add x9, x9, :lo12:buf
touch:
    mov x10, x14
    mov x11, x9
1:  strb w10, [x11]
    add x11, x11, #PAGE
    subs x10, x10, #1
    b.ne 1b
    // Read every byte back: the writes landed on distinct pages.
    mov x10, x14
    mov x11, x9
2:  ldrb w13, [x11]
    cmp w13, w10
    b.ne lost
    add x11, x11, #PAGE
    subs x10, x10, #1
    b.ne 2b
ok:
    mov x0, #0
    b exit
mapfail:
    mov x0, #3
    b exit
lost:
    mov x0, #4
exit:
    mov x8, #94             // exit_group
    svc #0
    brk #0

.data
// One initialized word gives the RW segment file content.
seed: .quad 1
.bss
.balign PAGE
buf: .skip PAGES * PAGE
