/*
 * #4118 Bug (a): ARM root leader and ring-born CLONE_FILES sibling share one
 * host FileTable owner.
 *
 * Across 16 ping-pong rounds:
 *   1. Root opens "/dev/null" via openat -> asserts fd == 3 (no -EBUSY).
 *   2. Ring-born sibling calls fstat(3), read(3), close(3), then calls
 *      openat("/dev/null") (asserts fd == 3, no -EBUSY / -ENOSYS),
 *      newfstatat(AT_FDCWD, "/dev/null", ...), read(3), close(3).
 *   3. Next round root opens "/dev/null" again -> asserts fd == 3 (reused
 *      cleanly without -EBUSY from a stale FileTable.open_files entry).
 *
 * Expected stdout "R\n", exit 42.
 * Failure codes: 91 clone failed, 92 root openat != 3 (or -EBUSY),
 * 93 sibling fstat failed, 94 sibling read failed, 95 sibling close failed,
 * 96 sibling openat != 3 (or -ENOSYS/-EBUSY), 97 sibling newfstatat failed,
 * 98 join/write failed.
 */

typedef unsigned long u64;
typedef long i64;
typedef unsigned int u32;

#define AT_FDCWD ((u64)-100L)
#define O_RDONLY 0UL
#define FUTEX_WAIT_PRIVATE 128UL
#define FUTEX_WAKE_PRIVATE 129UL
#define ROUNDS 16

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

static unsigned char worker_stack[16384] __attribute__((aligned(16)));
static volatile u32 worker_tidword = 1;
static volatile u32 turn = 0; /* 0 = root's turn, 1 = sibling's turn */
static const char dev_null[] = "/dev/null";

static void wait_turn(u32 expected) {
    while (__atomic_load_n(&turn, __ATOMIC_ACQUIRE) != expected) {
        (void)sys4(98, (u64)&turn, FUTEX_WAIT_PRIVATE, expected ^ 1U, 0);
    }
}

static void give_turn(u32 next) {
    __atomic_store_n(&turn, next, __ATOMIC_RELEASE);
    (void)sys3(98, (u64)&turn, FUTEX_WAKE_PRIVATE, 1);
}

static __attribute__((noreturn, used)) void worker_entry(void) {
    unsigned char statbuf[128];
    unsigned char buf[16];
    for (int i = 0; i < ROUNDS; i++) {
        wait_turn(1);
        if (sys2(80, 3, (u64)statbuf) != 0) {
            exit_group(93);
        }
        if (sys3(63, 3, (u64)buf, sizeof(buf)) != 0) {
            exit_group(94);
        }
        if (sys1(57, 3) != 0) {
            exit_group(95);
        }
        i64 fd = sys4(56, AT_FDCWD, (u64)dev_null, O_RDONLY, 0);
        if (fd != 3) {
            exit_group(96);
        }
        if (sys4(79, AT_FDCWD, (u64)dev_null, (u64)statbuf, 0) != 0) {
            exit_group(97);
        }
        if (sys3(63, 3, (u64)buf, sizeof(buf)) != 0) {
            exit_group(94);
        }
        if (sys1(57, 3) != 0) {
            exit_group(95);
        }
        give_turn(0);
    }
    exit_thread(0);
}

static i64 spawn_worker(void) {
    u64 flags = 0x250f00UL;
    u64 stack_top = (u64)(worker_stack + sizeof(worker_stack));
    register u64 x0 __asm__("x0") = flags;
    register u64 x1 __asm__("x1") = stack_top;
    register u64 x2 __asm__("x2") = 0;
    register u64 x3 __asm__("x3") = 0;
    register u64 x4 __asm__("x4") = (u64)&worker_tidword;
    register u64 x8 __asm__("x8") = 220;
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
        exit_group(91);
    }
    for (int i = 0; i < ROUNDS; i++) {
        wait_turn(0);
        i64 fd = sys4(56, AT_FDCWD, (u64)dev_null, O_RDONLY, 0);
        if (fd != 3) {
            exit_group(92);
        }
        give_turn(1);
    }
    wait_turn(0);
    while (__atomic_load_n(&worker_tidword, __ATOMIC_ACQUIRE) != 0) {
        u32 cur = __atomic_load_n(&worker_tidword, __ATOMIC_ACQUIRE);
        if (cur == 0) {
            break;
        }
        (void)sys4(98, (u64)&worker_tidword, FUTEX_WAIT_PRIVATE, cur, 0);
    }
    const char ok[2] = { 'R', '\n' };
    if (sys3(64, 1, (u64)ok, 2) != 2) {
        exit_group(98);
    }
    exit_group(42);
}
