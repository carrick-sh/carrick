// #3176: a shared file window slot lives exactly as long as a mapping of its
// chunk: munmap(2) of the last one gives the slot back to the carrier.
//
// ROUNDS sequential cycles each map one 4 KiB page of a sparse file, at a
// fresh 2 MiB chunk every cycle (so no cycle can reuse an earlier cycle's
// window), check it reads zero, store a distinct byte into it, and unmap it:
// at most one such mapping is live at any time. The run then reads back the
// first and the last cycle's byte through read(2), so each store reached the
// file. A carrier that kept every unmapped chunk's slot runs out of window
// slots after its budget (about 2048 chunks on KVM) and mmap answers ENOSYS.
//
// Linux prints `F` and exits 7. 98: a fresh page read nonzero. 97: a byte
// did not reach the file. 99: a failed syscall (openat, ftruncate, mmap,
// munmap, pread); 96: an mmap answered ENOSYS (window slots ran out).
//
// Files are created in the working directory. No libc.
#ifndef ROUNDS
#define ROUNDS 10000
#endif
#define PAGE 4096L
#define CHUNK (2L << 20)
#define PROT_RW 3L
#define MAP_SHARED 1L
#define AT_FDCWD (-100L)
#define O_RDWR 2L
#define O_CREAT 0100L
#define O_TRUNC 01000L
#define O_CLOEXEC 02000000L
#define ENOSYS (-38L)

static long sc(long n, long a, long b, long c, long d, long e, long f) {
    register long r10 __asm__("r10") = d;
    register long r8 __asm__("r8") = e;
    register long r9 __asm__("r9") = f;
    long ret;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9)
                     : "rcx", "r11", "memory");
    return ret;
}

static void quit(long code) {
    sc(231, code, 0, 0, 0, 0, 0);
    for (;;) {
    }
}

static int is_err(long p) {
    return p < 0 && p >= -4095L;
}

static char tag(long round) {
    return (char)((round % 251) + 1);
}

static void check_byte(long fd, long round) {
    char byte = 0;
    if (sc(17, fd, (long)&byte, 1, round * CHUNK, 0, 0) != 1)
        quit(99);
    if (byte != tag(round))
        quit(97);
}

void _start(void) {
    long fd = sc(257, AT_FDCWD, (long)"window-cycles",
                 O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0644, 0, 0);
    if (fd < 0 || sc(77, fd, ROUNDS * CHUNK, 0, 0, 0, 0) != 0)
        quit(99);
    for (long round = 0; round < ROUNDS; round++) {
        long p = sc(9, 0, PAGE, PROT_RW, MAP_SHARED, fd, round * CHUNK);
        if (p == ENOSYS)
            quit(96);
        if (is_err(p))
            quit(99);
        volatile char *page = (volatile char *)p;
        if (page[0] != 0 || page[PAGE - 1] != 0)
            quit(98);
        page[0] = tag(round);
        if (sc(11, p, PAGE, 0, 0, 0, 0) != 0)
            quit(99);
    }
    check_byte(fd, 0);
    check_byte(fd, ROUNDS - 1);
    sc(3, fd, 0, 0, 0, 0, 0);
    sc(1, 1, (long)"F\n", 2, 0, 0, 0);
    quit(7);
}
