/*
 * #4073 (L4c layer 2) review P0-2: the soft A64 idle seat, whose `Ok(None)`
 * return (S2) this fixture witnesses. S4's witness is the CLI lane; see
 * scripts/mutants/4073-soft-a64-idle-tickets-cli.sh.
 *
 * The seat is idle only while the root is off it, blocked on the host. Since
 * #3948 L7b.4 the root waits for a guest object on its own seat, so the root
 * blocks in a host read of the real stdin pipe:
 *   1. The harness writes one byte once the run's report shows the root's
 *      host wait. The root takes it, releases the worker and blocks in the
 *      same read again; nobody writes that second byte.
 *   2. The worker first sees the second read in
 *      `/proc/self/task/<root>/syscall`. On the idle seat it then asks
 *      getrandom for entropy and clones LEAVES threads one after another,
 *      each joined before the next.
 *   3. The worker's exit_group(0) ends the run and the root's read.
 * No timing sleeps.
 *
 * Failure codes (never an expected status): 70 dup, 71..73 the worker could not
 * observe the root's read, 81 the release read, 82 the release wake, 83
 * getrandom, 84 a leaf's clone, 85 a leaf's join, 86 the worker's clone, 87
 * the worker's release wait, 95 the root's second read returned.
 */

typedef unsigned long u64;
typedef long i64;
typedef unsigned int u32;

struct timespec {
    i64 tv_sec;
    i64 tv_nsec;
};

static inline i64 sys1(u64 nr, u64 a0) {
    register u64 x8 __asm__("x8") = nr;
    register i64 x0 __asm__("x0") = (i64)a0;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8) : "memory");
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

#include "a64_observe_root_read.h"

#define LEAVES 24

static unsigned char worker_stack[16384] __attribute__((aligned(16)));
static unsigned char leaf_stacks[LEAVES][4096] __attribute__((aligned(16)));
static volatile u32 released = 0;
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
    while (__atomic_load_n(&released, __ATOMIC_ACQUIRE) == 0) {
        i64 r = sys4(98, (u64)&released, 0, 0, 0); /* FUTEX_WAIT */
        if (r != 0 && r != -11) {
            exit_group(87);
        }
    }
    int unseen = observe_root_in_host_read();
    if (unseen != 0) {
        exit_group(70 + unseen);
    }
    static unsigned char entropy[16];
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
    exit_group(0);
}

static i64 spawn_worker(void) {
    u64 flags = 0x50f00UL; /* CLONE_VM|FS|FILES|SIGHAND|THREAD|SYSVSEM */
    register u64 x0 __asm__("x0") = flags;
    register u64 x1 __asm__("x1") = (u64)(worker_stack + sizeof(worker_stack));
    register u64 x2 __asm__("x2") = 0;
    register u64 x3 __asm__("x3") = 0;
    register u64 x4 __asm__("x4") = 0;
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
    char byte = 0;
    if (open_host_input() != 0) {
        exit_group(70);
    }
    if (spawn_worker() < 0) {
        exit_group(86);
    }
    if (sys3(63, HOST_INPUT, (u64)&byte, 1) != 1 || byte != 'K') {
        exit_group(81);
    }
    __atomic_store_n(&released, 1, __ATOMIC_RELEASE);
    if (sys3(98, (u64)&released, 1, 1) < 0) { /* FUTEX_WAKE */
        exit_group(82);
    }
    (void)sys3(63, HOST_INPUT, (u64)&byte, 1);
    exit_group(95);
}
