// #3176: a `MAP_SHARED|MAP_ANONYMOUS` object lives exactly as long as a
// mapping of it: munmap(2) of the last one, in the last process that
// inherited it, frees it.
//
// ROUNDS sequential cycles each map one 4 KiB shared anonymous page, check
// it reads zero, store into it and unmap it: at most one such page is live
// at any time. ROUNDS more cycles never touch their page. Then FORKS cycles
// each map a page the parent never touches, fork a child and unmap the page
// in the parent while the child still maps it; the child waits on a pipe
// until the parent's unmap, reads zero, stores 'c' and reports through a
// second, long-lived shared page, then exits. The parent reaps it. The last
// child's object goes with the child's retirement: no map request follows
// it. Two pages stay mapped to the end.
//
// Linux prints `A` and exits 7. 98: a fresh map read nonzero. 97: the child
// lost the inherited page or its store did not reach the parent; a carrier
// that freed the object under the child stops with a fatal fault instead.
// 99: a failed syscall (mmap, munmap, fork, pipe, wait4).
//
// No libc.
#ifndef ROUNDS
#define ROUNDS 10000
#endif
#ifndef FORKS
#define FORKS 32
#endif
#ifndef CHILDREN
#define CHILDREN 0
#endif
#define PAGE 4096L
#define PROT_RW 3L
#define MAP_SHARED_ANONYMOUS 0x21L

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

static volatile char *map_untouched(void) {
    long p = sc(9, 0, PAGE, PROT_RW, MAP_SHARED_ANONYMOUS, -1, 0);
    if (p < 0 && p >= -4095L)
        quit(99);
    return (volatile char *)p;
}

static volatile char *map_shared(void) {
    volatile char *page = map_untouched();
    if (page[0] != 0 || page[PAGE - 1] != 0)
        quit(98);
    return page;
}

void _start(void) {
    for (long round = 0; round < ROUNDS; round++) {
        volatile char *page = map_shared();
        page[0] = (char)(round | 1);
        if (page[0] != (char)(round | 1))
            quit(97);
        if (sc(11, (long)page, PAGE, 0, 0, 0, 0) != 0)
            quit(99);
    }
    // The same cycles with no page ever touched: no leaf is published, so
    // an unmap leaves no owed return to settle, and only the next map
    // request's release can free each object.
    for (long round = 0; round < ROUNDS; round++) {
        volatile char *page = map_untouched();
        if (sc(11, (long)page, PAGE, 0, 0, 0, 0) != 0)
            quit(99);
    }
    volatile char *report = map_shared();
    // The parent never touches a fork cycle's page: the child inherits the
    // object with no page of it faulted in either process, so only the
    // child's retained source keeps it once the parent unmaps it.
    volatile char *page = map_untouched();
    for (long round = 0; round < FORKS; round++) {
        int fds[2];
        if (sc(22, (long)fds, 0, 0, 0, 0, 0) != 0)
            quit(99);
        report[0] = 0;
        long child = sc(57, 0, 0, 0, 0, 0, 0);
        if (child < 0)
            quit(99);
        if (child == 0) {
            char byte;
            sc(3, fds[1], 0, 0, 0, 0, 0);
            if (sc(0, fds[0], (long)&byte, 1, 0, 0, 0) != 1)
                quit(99);
            if (page[0] != 0)
                quit(98);
            page[0] = 'c';
            report[0] = page[0];
            quit(0);
        }
        sc(3, fds[0], 0, 0, 0, 0, 0);
        // The parent's unmap leaves the child the object's last mapping,
        // and the parent's next map request releases the parent's source
        // while the child still maps the object.
        if (sc(11, (long)page, PAGE, 0, 0, 0, 0) != 0)
            quit(99);
        page = map_untouched();
        if (sc(1, fds[1], (long)"x", 1, 0, 0, 0) != 1)
            quit(99);
        sc(3, fds[1], 0, 0, 0, 0, 0);
        int status = -1;
        if (sc(61, child, (long)&status, 0, 0, 0, 0) != child)
            quit(99);
        if (status != 0)
            quit(status >> 8 & 0xff ? status >> 8 & 0xff : 96);
        if (report[0] != 'c')
            quit(97);
    }
    // Each child creates the object's only mapping, faults and writes it, and
    // records its round through the inherited shared `report` page. Its
    // retirement must release the child-created source without depending on a
    // later map request by the child or parent. This crosses the production
    // exit lifecycle edge, including live alias and drain retirement.
    for (long round = 0; round < CHILDREN; round++) {
        char mark = (char)((round & 0x7f) | 1);
        report[0] = 0;
        long child = sc(57, 0, 0, 0, 0, 0, 0);
        if (child < 0)
            quit(99);
        if (child == 0) {
            volatile char *child_page = map_shared();
            child_page[0] = mark;
            if (child_page[0] != mark)
                quit(97);
            report[0] = mark;
            if ((round & 1) != 0 && sc(11, (long)child_page, PAGE, 0, 0, 0, 0) != 0)
                quit(99);
            quit(0);
        }
        int status = -1;
        if (sc(61, child, (long)&status, 0, 0, 0, 0) != child)
            quit(99);
        if (status != 0)
            quit(status >> 8 & 0xff ? status >> 8 & 0xff : 96);
        if (report[0] != mark)
            quit(97);
    }
    // No map request follows the last child's exit: only its retirement
    // can release the last fork's object. `report` and `page` stay live.
    sc(1, 1, (long)"A\n", 2, 0, 0, 0);
    quit(7);
}
