/*
 * #4073 (L4c layer 2) review P0-2: the soft A64 idle seat's ticket
 * branches (S4: a ticket handed back to the pool as `Service`; S6: a
 * thread-stock ticket), on the #3988 terminal-owner harness.
 *
 * The root clones a reader and a worker, then blocks in `read(pipe)` into an
 * untouched anonymous page (the #3902 owner-wait origin), so it waits on the
 * host. The reader waits for one byte from the real stdin pipe, which the
 * host witness writes only after the run's report shows the root's host
 * wait; the reader's host crossing hands it to a host executor, and it
 * exits. The worker never crosses before its tickets: it parks in the ring
 * in short timed futex waits until the reader's exit cleared its tid word,
 * so its next wake comes from the slot timer while no task is loaded, on
 * the idle seat, which holds no task lease. There it:
 *   - asks getrandom for entropy: the ticket goes back to the pool (S4);
 *   - clones LEAVES threads one after another, each joined before the next,
 *     so the host-stocked birth pool runs dry and EL1 asks the carrier for
 *     thread stock from the idle seat (S6);
 *   - writes one byte into the root's pipe, which ends the root's wait.
 * The root then joins the worker and exits 0. The polls wait on events
 * (the reader's exit), never on elapsed time.
 *
 * Failure codes (never an expected status): 81 release read, 83 getrandom,
 * 84 a leaf's clone, 85 a leaf's join, 86 the worker's clone, 87 the
 * worker's join, 88 the root's release write, 89 a poll wait, 90 the
 * reader's clone, 91 pipe2, 94 mmap, 95 the root's read returned something
 * else.
 */

typedef unsigned long u64;
typedef long i64;
typedef unsigned int u32;

struct timespec {
    i64 tv_sec;
    i64 tv_nsec;
};

static inline i64 sys0(u64 nr) {
    register u64 x8 __asm__("x8") = nr;
    register i64 x0 __asm__("x0");
    __asm__ volatile("svc #0" : "=r"(x0) : "r"(x8) : "memory");
    return x0;
}

static inline i64 sys1(u64 nr, u64 a0) {
    register u64 x8 __asm__("x8") = nr;
    register i64 x0 __asm__("x0") = (i64)a0;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8) : "memory");
    return x0;
}

static inline i64 sys2(u64 nr, u64 a0, u64 a1) {
    register u64 x8 __asm__("x8") = nr;
    register i64 x0 __asm__("x0") = (i64)a0;
    register u64 x1 __asm__("x1") = a1;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x8) : "memory");
    return x0;
}

static inline i64 sys3(u64 nr, u64 a0, u64 a1, u64 a2) {
    register u64 x8 __asm__("x8") = nr;
    register i64 x0 __asm__("x0") = (i64)a0;
    register u64 x1 __asm__("x1") = a1;
    register u64 x2 __asm__("x2") = a2;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x8) : "memory");
    return x0;
}

static inline i64 sys4(u64 nr, u64 a0, u64 a1, u64 a2, u64 a3) {
    register u64 x8 __asm__("x8") = nr;
    register i64 x0 __asm__("x0") = (i64)a0;
    register u64 x1 __asm__("x1") = a1;
    register u64 x2 __asm__("x2") = a2;
    register u64 x3 __asm__("x3") = a3;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x3), "r"(x8) : "memory");
    return x0;
}

static inline i64 sys6(u64 nr, u64 a0, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5) {
    register u64 x8 __asm__("x8") = nr;
    register i64 x0 __asm__("x0") = (i64)a0;
    register u64 x1 __asm__("x1") = a1;
    register u64 x2 __asm__("x2") = a2;
    register u64 x3 __asm__("x3") = a3;
    register u64 x4 __asm__("x4") = a4;
    register u64 x5 __asm__("x5") = a5;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x8)
                     : "memory");
    return x0;
}

static __attribute__((noreturn)) void exit_group(int code) {
    sys1(94, (u64)code);
    __asm__ volatile("brk #0");
    __builtin_unreachable();
}

static __attribute__((noreturn)) void exit_thread(int code) {
    sys1(93, (u64)code);
    __asm__ volatile("brk #0");
    __builtin_unreachable();
}

static char *mmap_untouched_page(void) {
    /* mmap(NULL, 4096, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0) */
    i64 addr = sys6(222, 0, 4096, 3, 0x22, (u64)-1L, 0);
    if (addr < 0 && addr >= -4095) {
        return (char *)0;
    }
    return (char *)addr;
}

static int join_tid(volatile u32 *tidword) {
    struct timespec join_timeout = { 20, 0 };
    for (;;) {
        u32 cur = __atomic_load_n(tidword, __ATOMIC_ACQUIRE);
        if (cur == 0) {
            return 0;
        }
        i64 r = sys4(98, (u64)tidword, 0, cur, (u64)&join_timeout);
        if (r != 0 && r != -11) {
            return -1;
        }
    }
}

static __attribute__((noinline)) i64 read_into_page(int fd, char *buf, u64 len) {
    return sys3(63, (u64)fd, (u64)buf, len);
}


#define LEAVES 24

static int pipe_a[2];
static unsigned char worker_stack[16384] __attribute__((aligned(16)));
static unsigned char reader_stack[4096] __attribute__((aligned(16)));
static volatile u32 reader_tidword = 1;
static volatile u32 poll_word;
static unsigned char leaf_stacks[LEAVES][4096] __attribute__((aligned(16)));
static volatile u32 worker_tidword = 1;
static volatile u32 leaf_tidwords[LEAVES];

static __attribute__((noreturn, used)) void leaf_entry(void) {
    exit_thread(0);
}

static i64 spawn_leaf(int index) {
    u64 flags = 0x250f00UL; /* CLONE_VM|FS|FILES|SIGHAND|THREAD|SYSVSEM|CHILD_CLEARTID */
    leaf_tidwords[index] = 1;
    register u64 x0 __asm__("x0") = flags;
    register u64 x1 __asm__("x1") = (u64)(leaf_stacks[index] + sizeof(leaf_stacks[index]));
    register u64 x2 __asm__("x2") = 0;
    register u64 x3 __asm__("x3") = 0;
    register u64 x4 __asm__("x4") = (u64)&leaf_tidwords[index];
    register u64 x8 __asm__("x8") = 220; /* clone */
    __asm__ volatile(
        "svc #0\n"
        "cbnz x0, 1f\n"
        "bl leaf_entry\n"
        "1:\n"
        : "+r"(x0)
        : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x8)
        : "memory", "x30"
    );
    return (i64)x0;
}

static __attribute__((noreturn, used)) void reader_entry(void) {
    char release = 0;
    if (read_into_page(0, &release, 1) != 1 || release != 'K') {
        exit_group(81);
    }
    exit_thread(0);
}

/* One timed wait on a word nobody writes: an in-ring park the slot timer
 * ends. */
static void poll_park(void) {
    struct timespec tick = { 0, 20 * 1000 * 1000 };
    /* futex(&poll_word, FUTEX_WAIT_PRIVATE, 0, &tick) */
    i64 r = sys4(98, (u64)&poll_word, 128, 0, (u64)&tick);
    if (r != -110 && r != -11 && r != -4) {
        exit_group(89);
    }
}

static __attribute__((noreturn, used)) void worker_entry(void) {
    /* Park in the ring until the reader, released only after the root's
     * host wait, has exited. The reader's lane is then gone and the root
     * waits on the host, so the next wake runs on the idle seat. One more
     * park lets the reader's exit leave the slot first. */
    while (__atomic_load_n(&reader_tidword, __ATOMIC_ACQUIRE) != 0) {
        poll_park();
    }
    poll_park();
    unsigned char entropy[16];
    if (sys3(278, (u64)entropy, sizeof(entropy), 0) != (i64)sizeof(entropy)) {
        exit_group(83);
    }
    for (int i = 0; i < LEAVES; i++) {
        if (spawn_leaf(i) < 0) {
            exit_group(84);
        }
        if (join_tid(&leaf_tidwords[i]) != 0) {
            exit_group(85);
        }
    }
    static const char done = 'd';
    if (sys3(64, (u64)pipe_a[1], (u64)&done, 1) != 1) {
        exit_group(88);
    }
    exit_thread(0);
}

static i64 spawn_reader(void) {
    u64 flags = 0x250f00UL;
    register u64 x0 __asm__("x0") = flags;
    register u64 x1 __asm__("x1") = (u64)(reader_stack + sizeof(reader_stack));
    register u64 x2 __asm__("x2") = 0;
    register u64 x3 __asm__("x3") = 0;
    register u64 x4 __asm__("x4") = (u64)&reader_tidword;
    register u64 x8 __asm__("x8") = 220; /* clone */
    __asm__ volatile(
        "svc #0\n"
        "cbnz x0, 1f\n"
        "bl reader_entry\n"
        "1:\n"
        : "+r"(x0)
        : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x8)
        : "memory", "x30"
    );
    return (i64)x0;
}

static i64 spawn_worker(void) {
    u64 flags = 0x250f00UL;
    register u64 x0 __asm__("x0") = flags;
    register u64 x1 __asm__("x1") = (u64)(worker_stack + sizeof(worker_stack));
    register u64 x2 __asm__("x2") = 0;
    register u64 x3 __asm__("x3") = 0;
    register u64 x4 __asm__("x4") = (u64)&worker_tidword;
    register u64 x8 __asm__("x8") = 220; /* clone */
    __asm__ volatile(
        "svc #0\n"
        "cbnz x0, 1f\n"
        "bl worker_entry\n"
        "1:\n"
        : "+r"(x0)
        : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x8)
        : "memory", "x30"
    );
    return (i64)x0;
}

void _start(void) {
    if (sys2(59, (u64)pipe_a, 0) != 0) {
        exit_group(91);
    }
    char *buf = mmap_untouched_page();
    if (!buf) {
        exit_group(94);
    }
    if (spawn_reader() < 0) {
        exit_group(90);
    }
    if (spawn_worker() < 0) {
        exit_group(86);
    }
    if (read_into_page(pipe_a[0], buf, 2) != 1 || buf[0] != 'd') {
        exit_group(95);
    }
    if (join_tid(&worker_tidword) != 0) {
        exit_group(87);
    }
    exit_group(0);
}
