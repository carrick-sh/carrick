// madvise over an anonymous mapping placed at a free hint outside the
// allocation layout (#3811). V8 reserves its code space this way: mmap a
// PROT_NONE MAP_NORESERVE range at a random high hint, mprotect it RWX,
// then MADV_DONTFORK it and discard pages with MADV_DONTNEED. Linux answers
// each call 0; Carrick answered the madvise calls ENOSYS, and V8 aborts on
// a failed MADV_DONTNEED ("Check failed: 0 == ret").
//
// The root runs the sequence, then marks a second external mapping
// MADV_DONTFORK and forks. The child runs the sequence at another hint, and
// its hinted map of the DONTFORK range must land at the hint: Linux never
// copies a DONTFORK mapping into the child. Exit 7 means every row matched
// Linux. A root failure exits with its row's code (78..90); a child failure
// exits with the child's code plus 10 (77: the DONTFORK range was inherited).
//
// No libc and no startup code.
static long sc(long n, long a, long b, long c, long d, long e, long f) {
    register long r10 __asm__("r10") = d;
    register long r8 __asm__("r8") = e;
    register long r9 __asm__("r9") = f;
    long ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9) : "rcx", "r11", "memory");
    return ret;
}
#define LEN 0x8000L
static void leave(long code) {
    sc(231, code, 0, 0, 0, 0, 0);
    for (;;) {
    }
}
static long run(long hint) {
    // PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE.
    long mapped = sc(9, hint, LEN, 0, 0x4022, -1, 0);
    if (mapped != hint) return 80;
    if (sc(10, mapped, LEN, 7, 0, 0, 0) != 0) return 81;
    if (sc(28, mapped, LEN, 10, 0, 0, 0) != 0) return 82; // MADV_DONTFORK
    if (sc(28, mapped, LEN, 11, 0, 0, 0) != 0) return 83; // MADV_DOFORK
    volatile unsigned char *byte = (volatile unsigned char *)(mapped + 0x1000);
    *byte = 0x5a;
    if (*byte != 0x5a) return 84;
    if (sc(28, mapped, LEN, 4, 0, 0, 0) != 0) return 85; // MADV_DONTNEED
    if (*byte != 0) return 86;
    if (sc(11, mapped, LEN, 0, 0, 0, 0) != 0) return 87;
    return 0;
}
#define WITHHELD 0x2a6ff6600000L
void _start(void) {
    long code = run(0x2a6ff65dd000L);
    if (code) leave(code);
    if (sc(9, WITHHELD, LEN, 3, 0x4022, -1, 0) != WITHHELD) leave(78);
    if (sc(28, WITHHELD, LEN, 10, 0, 0, 0) != 0) leave(79);
    long child = sc(57, 0, 0, 0, 0, 0, 0);
    if (child == 0) {
        // A free hint lands at the hint; an inherited range would move it.
        if (sc(9, WITHHELD, LEN, 3, 0x22, -1, 0) != WITHHELD) leave(67);
        leave(run(0x3a6ff65dd000L));
    }
    if (child < 0) leave(88);
    int status = 0;
    if (sc(61, child, (long)&status, 0, 0, 0, 0) != child) leave(89);
    if ((status & 0x7f) != 0) leave(90);
    code = (status >> 8) & 0xff;
    leave(code ? code + 10 : 7);
}
