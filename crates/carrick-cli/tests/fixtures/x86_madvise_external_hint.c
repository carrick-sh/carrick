// madvise over an anonymous mapping placed at a free hint outside the
// allocation layout (#3811). V8 reserves its code space this way: mmap a
// PROT_NONE MAP_NORESERVE range at a random high hint, mprotect it RWX,
// then MADV_DONTFORK it and discard pages with MADV_DONTNEED. Linux answers
// each call 0; Carrick answered the madvise calls ENOSYS, and V8 aborts on
// a failed MADV_DONTNEED ("Check failed: 0 == ret").
//
// The root runs the sequence, then a fork child runs it at another hint.
// Exit 7 means every row matched Linux. A root failure exits with its row's
// code (80..86); a child failure exits with the child's code plus 10.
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
void _start(void) {
    long code = run(0x2a6ff65dd000L);
    if (code) leave(code);
    long child = sc(57, 0, 0, 0, 0, 0, 0);
    if (child == 0) leave(run(0x3a6ff65dd000L));
    if (child < 0) leave(88);
    int status = 0;
    if (sc(61, child, (long)&status, 0, 0, 0, 0) != child) leave(89);
    if ((status & 0x7f) != 0) leave(90);
    code = (status >> 8) & 0xff;
    leave(code ? code + 10 : 7);
}
