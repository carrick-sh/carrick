/*
 * #4073 (L4c layer 2) review P0-2: the soft A64 idle seat's ticket
 * branches (S4: a ticket handed back to the pool as `Service`; S6: a
 * thread-stock ticket). The root spawns one worker and parks joining it.
 * The worker pins itself to CPU 1, the idle vCPU, so every stop it makes
 * from then on is an idle-seat stop. There it:
 *   - writes one byte to stdout, a real host crossing the idle seat holds
 *     no task lease for (S4), and asks getrandom for entropy;
 *   - clones LEAVES threads one after another, each joined before the
 *     next, so the host-stocked birth pool runs dry and EL1 asks the
 *     carrier for thread stock from the idle seat (S6).
 * Linux: exit status 0. No timing sleeps.
 *
 * Failure codes (never an expected status): 81 sched_setaffinity,
 * 82 write, 83 getrandom, 84 a leaf's clone, 85 a leaf's join,
 * 86 the worker's clone, 87 the worker's join.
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

#define LEAVES 24

static unsigned char worker_stack[16384] __attribute__((aligned(16)));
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

static __attribute__((noreturn, used)) void worker_entry(void) {
    u64 mask = 2; /* CPU 1 only: the idle vCPU */
    if (sys3(122, 0, sizeof(mask), (u64)&mask) != 0) {
        exit_group(81);
    }
    sys0(124); /* sched_yield: leave CPU 0 under the new mask */
    static const char byte = 'i';
    if (sys3(64, 1, (u64)&byte, 1) != 1) {
        exit_group(82);
    }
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
    exit_thread(0);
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
    if (spawn_worker() < 0) {
        exit_group(86);
    }
    if (join_tid(&worker_tidword) != 0) {
        exit_group(87);
    }
    exit_group(0);
}
