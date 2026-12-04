// Two live threads (#3623): a sibling on another CPU reads every page of
// a 1 MiB private anonymous map, so its translations of that map are warm,
// and the mapping thread then unmaps it. On the next map, the carrier may
// take the unmapped map's backing slot back. ROUNDS such rounds run, then a
// last one: after the unmap, the mapping thread maps a fresh map at another
// address and stores a marker in every page. The sibling probes the last
// unmapped page, so an invalidation that covers only the first page fails.
//
// Linux answers that read with SIGSEGV (munmap(2): later references to the
// range fault). The sibling's handler prints `A` and exits 7. A read that
// returns instead saw memory the process no longer maps: exit 95 if it held
// the unmapped map's own bytes, 96 if it held the fresh map's marker (the
// reused slot through a stale translation), 94 for any other word. 98: a
// fresh map read nonzero. 99: a failed mmap, munmap, clone or sigaction.
// 97: the fresh map landed on the unmapped address (no witness possible).
//
// No libc.
#ifndef ROUNDS
#define ROUNDS 16
#endif
#define MAP_LEN (1UL << 20)
#define PAGE 4096UL
#define WORDS (PAGE / sizeof(unsigned long))
#define CLONE_THREAD_FLAGS 0x50f00 /* VM | FS | FILES | SIGHAND | THREAD | SYSVSEM */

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

// rdi: clone flags; rsi: the new stack, holding the argument then the entry.
long thread_spawn(long flags, void *stack);
__asm__(".globl thread_spawn\n"
        "thread_spawn:\n"
        " mov $56,%eax\n"
        " xor %edx,%edx\n"
        " xor %r10d,%r10d\n"
        " xor %r8d,%r8d\n"
        " syscall\n"
        " test %rax,%rax\n"
        " jnz 1f\n"
        " pop %rdi\n"
        " pop %rax\n"
        " call *%rax\n"
        " mov $60,%eax\n"
        " xor %edi,%edi\n"
        " syscall\n"
        "1: ret\n");
void restorer(void);
__asm__(".globl restorer\nrestorer:\n mov $15,%eax\n syscall\n hlt\n");

// The round the sibling reads, published with its address; the sibling
// acknowledges each read round. `last` asks the sibling for its read of
// the unmapped address.
static volatile unsigned long map_addr;
static volatile long posted = -1;
static volatile long read_done = -1;
static volatile int last;
static volatile int expect_fault;
static volatile long sibling_tid;
static volatile unsigned long fault_addr;

static unsigned long pattern(unsigned long round, unsigned long page) {
    return 0xa5a5000000000000UL | (round << 16) | page;
}
#define MARKER 0x5a5a5a5a00c0ffeeUL

// Linux x86_64 siginfo_t: si_code is the signed word at byte 8 and
// si_addr is the pointer at byte 16. SEGV_MAPERR is 1.
static void on_segv(int sig, void *info, void *context) {
    (void)context;
    if (!expect_fault || sig != 11 || sc(186, 0, 0, 0, 0, 0, 0) != sibling_tid ||
        *(int *)((char *)info + 8) != 1 ||
        *(unsigned long *)((char *)info + 16) != fault_addr) {
        quit(93);
    }
    sc(1, 1, (long)"A\n", 2, 0, 0, 0);
    quit(7);
}

static void sibling(void *unused) {
    (void)unused;
    sibling_tid = sc(186, 0, 0, 0, 0, 0, 0);
    for (long round = 0;; round++) {
        while (posted < round && !last) {
        }
        if (last) {
            break;
        }
        volatile unsigned long *words = (volatile unsigned long *)map_addr;
        for (unsigned long page = 0; page < MAP_LEN / PAGE; page++) {
            if (words[page * WORDS] != pattern(round, page)) {
                quit(94);
            }
        }
        read_done = round;
    }
    // A first-page-only invalidation must fail this last-page probe.
    volatile unsigned long *words = (volatile unsigned long *)map_addr;
    volatile unsigned long *fault_word = words + (MAP_LEN / PAGE - 1) * WORDS;
    fault_addr = (unsigned long)fault_word;
    expect_fault = 1;
    unsigned long word = *fault_word;
    quit(word == MARKER ? 96 : (word >> 48) == 0xa5a5 ? 95 : 94);
}

static unsigned long fresh_map(unsigned long hint) {
    // PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS.
    long map = sc(9, (long)hint, MAP_LEN, 3, 0x22, -1, 0);
    if (map < 0 && map > -4096) {
        quit(99);
    }
    volatile unsigned long *words = (volatile unsigned long *)map;
    for (unsigned long page = 0; page < MAP_LEN / PAGE; page++) {
        if (words[page * WORDS] != 0 || words[page * WORDS + WORDS - 1] != 0) {
            quit(98);
        }
    }
    return (unsigned long)map;
}

void start_c(void) {
    // struct kernel_sigaction: handler, flags, restorer, mask.
    unsigned long action[4] = {(unsigned long)on_segv,
                               0x04000004UL /* SA_RESTORER | SA_SIGINFO */,
                               (unsigned long)restorer, 0};
    if (sc(13, 11, (long)action, 0, 8, 0, 0) != 0) {
        quit(99);
    }
    long stack = sc(9, 0, 65536, 3, 0x22, -1, 0);
    if (stack < 0 && stack > -4096) {
        quit(99);
    }
    long *top = (long *)(stack + 65536) - 2;
    top[0] = 0;
    top[1] = (long)sibling;
    if (thread_spawn(CLONE_THREAD_FLAGS, top) < 0) {
        quit(99);
    }
    unsigned long unmapped = 0;
    for (long round = 0; round < ROUNDS; round++) {
        unsigned long map = fresh_map(0);
        volatile unsigned long *words = (volatile unsigned long *)map;
        for (unsigned long page = 0; page < MAP_LEN / PAGE; page++) {
            words[page * WORDS] = pattern(round, page);
        }
        map_addr = map;
        posted = round;
        while (read_done < round) {
        }
        if (sc(11, (long)map, MAP_LEN, 0, 0, 0, 0) != 0) {
            quit(99);
        }
        unmapped = map;
    }
    // A fresh map well away from the unmapped one may take its vacated slot.
    unsigned long fresh = fresh_map(unmapped + (64UL << 20));
    if (fresh <= unmapped + MAP_LEN && fresh + MAP_LEN > unmapped) {
        quit(97);
    }
    volatile unsigned long *words = (volatile unsigned long *)fresh;
    for (unsigned long page = 0; page < MAP_LEN / PAGE; page++) {
        words[page * WORDS] = MARKER;
    }
    map_addr = unmapped;
    last = 1;
    for (;;) {
        long pause[2] = {1, 0};
        sc(35, (long)pause, 0, 0, 0, 0, 0);
    }
}

__asm__(".globl _start\n_start:\n and $-16,%rsp\n call start_c\n hlt\n");
