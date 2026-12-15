/*
 * #4099: live thread births on the soft A64 CLI venue (`carrick debug
 * soft-run`), where the process's threads run in the ring on the idle seat.
 * Each leaf parks in a timed FUTEX_WAIT in the ring; the gate's wake hands
 * a leaf to the host, whose first entry must start it with the wait ended.
 * Built with -DLEAVES=4 the births stay within the page's own entries.
 *
 * The root clones LEAVES threads that all stay alive: each parks on `gate`
 * in a futex wait until the root opens it. Live births keep the root's
 * birth pool from refilling by reuse, so past the lifecycle page's 8
 * entries (and past each 16-entry segment) a birth needs the ring's thread
 * stock to link another segment (#4114). The root then
 * opens the gate, joins every leaf on its cleared tid word and writes "S\n".
 * Expected stdout "S\n", exit 42 (as on Linux). 91 a clone failed, 92 a
 * leaf's gate wait failed (its errno on stdout as "Ennn"), 93 a join
 * failed, 94 the write failed. A failed clone names its leaf index and
 * errno on stdout first ("Cnnn", "Ennn").
 *
 * The leaf and join bounds (60 s) outlast the witness's 30 s run bound, so a
 * stalled birth is reported as the stall itself, not as a leaf's timeout.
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

#ifndef LEAVES
#define LEAVES 24
#endif

static unsigned char leaf_stacks[LEAVES][4096] __attribute__((aligned(16)));
/* Initialized, so the RW segment carries .data and its file offset stays
 * inside the file: a bss-only PT_LOAD past EOF is refused today (#4104). */
static volatile u32 leaf_tidwords[LEAVES] = { 1 };
static volatile u32 gate;

/* Name a failed call on stdout before its exit: "E" and its errno in
 * three digits. */
static void report(char tag, u64 value) {
    char line[5] = { tag, (char)('0' + (value / 100) % 10), (char)('0' + (value / 10) % 10),
                     (char)('0' + value % 10), '\n' };
    sys3(64, 1, (u64)line, sizeof(line));
}
static void report_errno(i64 r) {
    report('E', (u64)(-r));
}

static __attribute__((noreturn, used)) void leaf_entry(void) {
    struct timespec bound = { 60, 0 };
    while (__atomic_load_n(&gate, __ATOMIC_ACQUIRE) == 0) {
        /* futex(&gate, FUTEX_WAIT_PRIVATE, 0, &bound) */
        i64 r = sys4(98, (u64)&gate, 128, 0, (u64)&bound);
        if (r != 0 && r != -11 && r != -4) {
            report_errno(r);
            /* Status 92; the errno rides above the status byte, so a
             * stalled exit's record (its x0) still names it. */
            exit_group(92 + 256 * (int)(-r));
        }
    }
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

static int join_tid(volatile u32 *tidword) {
    struct timespec join_timeout = { 60, 0 };
    for (;;) {
        u32 cur = __atomic_load_n(tidword, __ATOMIC_ACQUIRE);
        if (cur == 0) {
            return 0;
        }
        i64 r = sys4(98, (u64)tidword, 0, cur, (u64)&join_timeout);
        if (r != 0 && r != -11 && r != -4) {
            return -1;
        }
    }
}

void _start(void) {
    for (int i = 0; i < LEAVES; i++) {
        i64 r = spawn_leaf(i);
        if (r < 0) {
            /* Name the failed clone on stdout: "C" and its leaf index,
             * then its errno, so the run pins the capacity edge. */
            report('C', (u64)i);
            report_errno(r);
            exit_group(91);
        }
    }
    __atomic_store_n(&gate, 1, __ATOMIC_RELEASE);
    /* futex(&gate, FUTEX_WAKE_PRIVATE, INT_MAX) */
    sys3(98, (u64)&gate, 129, 0x7fffffff);
    for (int i = 0; i < LEAVES; i++) {
        if (join_tid(&leaf_tidwords[i]) != 0) {
            exit_group(93);
        }
    }
    static const char out[2] = { 'S', '\n' };
    if (sys3(64, 1, (u64)out, 2) != 2) {
        exit_group(94);
    }
    exit_group(42);
}
