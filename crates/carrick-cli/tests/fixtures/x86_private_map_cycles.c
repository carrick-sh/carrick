// One thread maps, touches and unmaps a fresh 1 MiB private anonymous map
// ROUNDS times (#3623), as the #3275 readers and Go's heap spans do.
//
// Every page of every fresh map must read zero before this thread writes
// it: Linux zero-fills a new anonymous map (mmap(2)), however the carrier
// backs it. The thread then stores a distinct nonzero word per round and
// page, and unmaps the map.
//
// Prints `A` and exits 7 on success; exits 98 when a fresh map's page held
// a nonzero word (the round's earlier store, or any other), and 99 when
// mmap or munmap failed.
//
// No libc.
#ifndef ROUNDS
#define ROUNDS 64
#endif
#define MAP_LEN (1UL << 20)
#define PAGE 4096UL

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

void start_c(void) {
    for (unsigned long round = 0; round < ROUNDS; round++) {
        // PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS.
        long map = sc(9, 0, MAP_LEN, 3, 0x22, -1, 0);
        if (map < 0 && map > -4096) {
            quit(99);
        }
        volatile unsigned long *words = (volatile unsigned long *)map;
        for (unsigned long page = 0; page < MAP_LEN / PAGE; page++) {
            volatile unsigned long *word = words + page * (PAGE / sizeof(unsigned long));
            if (*word != 0 || word[PAGE / sizeof(unsigned long) - 1] != 0) {
                quit(98);
            }
            // High bits set and distinct per round and page.
            *word = 0xa5a5000000000000UL | (round << 16) | page;
            word[PAGE / sizeof(unsigned long) - 1] = ~*word;
        }
        if (sc(11, map, MAP_LEN, 0, 0, 0, 0) != 0) {
            quit(99);
        }
    }
    sc(1, 1, (long)"A\n", 2, 0, 0, 0);
    quit(7);
}

__asm__(".globl _start\n_start:\n and $-16,%rsp\n call start_c\n hlt\n");
