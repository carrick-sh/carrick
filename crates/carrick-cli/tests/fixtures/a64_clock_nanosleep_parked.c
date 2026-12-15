/*
 * #4151: ring-served `clock_nanosleep` (relative and TIMER_ABSTIME,
 * CLOCK_MONOTONIC and CLOCK_REALTIME) in a worker thread while every other
 * thread in the process is parked on an untimed futex.
 *
 * The root thread spawns a worker (`CLONE_VM|FS|FILES|SIGHAND|THREAD|SYSVSEM|
 * CHILD_CLEARTID`) and immediately parks on `futex(&done, FUTEX_WAIT_PRIVATE,
 * 0, NULL)` (untimed: zero runnable siblings). The worker first synchronizes
 * through a futex wait on `go` (matching CPython's worker-thread adoption in
 * `_xxinterpchannels::test_send_recv_different_threads`), then while the root
 * is parked in untimed `FUTEX_WAIT_PRIVATE` executes all four `clock_nanosleep`
 * cases:
 *   1. relative CLOCK_MONOTONIC (20 ms)
 *   2. relative CLOCK_REALTIME (20 ms)
 *   3. TIMER_ABSTIME CLOCK_MONOTONIC (`clock_gettime(CLOCK_MONOTONIC) + 20 ms`,
 *      the exact CPython `time.sleep` syscall sequence)
 *   4. TIMER_ABSTIME CLOCK_REALTIME (`clock_gettime(CLOCK_REALTIME) + 20 ms`)
 *   5. TIMER_ABSTIME CLOCK_MONOTONIC against a host-dispatched monotonic
 *      deadline (`clock_gettime(CLOCK_MONOTONIC_COARSE) + 20 ms`): under
 *      `--features syscall-shim`, `clock_gettime(CLOCK_MONOTONIC)` is answered
 *      by the EL1 `el1_clock` fast path from `CNTVCT_EL0`, whereas
 *      `CLOCK_MONOTONIC_COARSE` bypasses `el1_clock` and reads host monotonic
 *      uptime via `SyscallDispatcher`. If `CNTVCT_EL0` starts at a private 0
 *      epoch (M1/M2), case 5 parks in ring for +host_uptime (~hours) and stalls
 *      until killed (matching CPython's host-dispatched `clock_gettime` + ring
 *      `clock_nanosleep` stall in #4151).
 *
 * Expected stdout "T\n", exit 42 (as on Linux).
 * Failure codes: 91 clone failed, 92 clock_gettime failed, 93..96 sleep case
 * 1..4 failed or returned early, 97 root join failed, 98 write failed,
 * 99 cross-clock monotonic epoch case 5 failed.
 */

typedef unsigned long u64;
typedef long i64;
typedef unsigned int u32;

struct timespec {
    i64 tv_sec;
    i64 tv_nsec;
};

#define CLOCK_REALTIME 0UL
#define CLOCK_MONOTONIC 1UL
#define CLOCK_MONOTONIC_COARSE 6UL
#define TIMER_ABSTIME 1UL
#define FUTEX_WAIT_PRIVATE 128UL
#define FUTEX_WAKE_PRIVATE 129UL
#define NS_PER_SEC 1000000000L
#define SLEEP_NS 20000000L /* 20 ms */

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

static unsigned char worker_stack[8192] __attribute__((aligned(16)));
/* Initialized so RW PT_LOAD carries .data inside the file (#4104). */
static volatile u32 worker_tid = 1;
static volatile u32 worker_ready = 0;
static volatile u32 go = 0;
static volatile u32 done = 0;

static i64 read_clock_ns(u64 clock_id) {
    struct timespec ts = { 0, 0 };
    if (sys2(113, clock_id, (u64)&ts) != 0) {
        exit_group(92);
    }
    return ts.tv_sec * NS_PER_SEC + ts.tv_nsec;
}

static struct timespec ns_to_timespec(i64 ns) {
    struct timespec ts;
    ts.tv_sec = ns / NS_PER_SEC;
    ts.tv_nsec = ns % NS_PER_SEC;
    return ts;
}

static void run_sleep_case(u64 clock_id, u64 flags, int fail_code) {
    struct timespec req;
    i64 before = read_clock_ns(clock_id);
    if ((flags & TIMER_ABSTIME) != 0) {
        req = ns_to_timespec(before + SLEEP_NS);
    } else {
        req.tv_sec = 0;
        req.tv_nsec = SLEEP_NS;
    }
    i64 r;
    do {
        r = sys4(115, clock_id, flags, (u64)&req, 0);
    } while (r == -4); /* EINTR */
    if (r != 0) {
        exit_group(fail_code);
    }
    i64 after = read_clock_ns(clock_id);
    if (after - before < SLEEP_NS) {
        exit_group(fail_code);
    }
}

static __attribute__((noreturn, used)) void worker_entry(void) {
    __atomic_store_n(&worker_ready, 1, __ATOMIC_RELEASE);
    sys4(98, (u64)&worker_ready, FUTEX_WAKE_PRIVATE, 1, 0);

    /* Park briefly on `go` so the worker crosses a futex wait and releases the
     * root to enter untimed `FUTEX_WAIT_PRIVATE` on `done`. */
    while (__atomic_load_n(&go, __ATOMIC_ACQUIRE) == 0) {
        i64 r = sys4(98, (u64)&go, FUTEX_WAIT_PRIVATE, 0, 0);
        if (r != 0 && r != -11 && r != -4) {
            exit_group(91);
        }
    }

    /* All four clock_nanosleep variants while the root is parked on `done`. */
    run_sleep_case(CLOCK_MONOTONIC, 0, 93);
    run_sleep_case(CLOCK_REALTIME, 0, 94);
    run_sleep_case(CLOCK_MONOTONIC, TIMER_ABSTIME, 95);
    run_sleep_case(CLOCK_REALTIME, TIMER_ABSTIME, 96);

    /* Case 5: absolute CLOCK_MONOTONIC sleep against a host-dispatched
     * CLOCK_MONOTONIC_COARSE deadline (bypasses EL1 `el1_clock` fast path).
     * Proves CNTVCT_EL0 and host CLOCK_MONOTONIC share the same uptime epoch. */
    i64 before_coarse = read_clock_ns(CLOCK_MONOTONIC_COARSE);
    i64 deadline = before_coarse + SLEEP_NS;
    struct timespec abs_req = ns_to_timespec(deadline);
    i64 abs_r;
    do {
        abs_r = sys4(115, CLOCK_MONOTONIC, TIMER_ABSTIME, (u64)&abs_req, 0);
    } while (abs_r == -4);
    if (abs_r != 0) {
        exit_group(99);
    }
    i64 after_coarse = read_clock_ns(CLOCK_MONOTONIC_COARSE);
    i64 after_mono = read_clock_ns(CLOCK_MONOTONIC);
    if (after_coarse < before_coarse || after_mono < deadline || after_mono < after_coarse) {
        exit_group(99);
    }

    __atomic_store_n(&done, 1, __ATOMIC_RELEASE);
    sys4(98, (u64)&done, FUTEX_WAKE_PRIVATE, 1, 0);
    exit_thread(0);
}

static i64 spawn_worker(void) {
    u64 flags = 0x250f00UL; /* CLONE_VM|FS|FILES|SIGHAND|THREAD|SYSVSEM|CHILD_CLEARTID */
    worker_tid = 1;
    register u64 x0 __asm__("x0") = flags;
    register u64 x1 __asm__("x1") = (u64)(worker_stack + sizeof(worker_stack));
    register u64 x2 __asm__("x2") = 0;
    register u64 x3 __asm__("x3") = 0;
    register u64 x4 __asm__("x4") = (u64)&worker_tid;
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
        exit_group(91);
    }

    /* Wait until the worker is live and ready to park on `go`. */
    while (__atomic_load_n(&worker_ready, __ATOMIC_ACQUIRE) == 0) {
        i64 r = sys4(98, (u64)&worker_ready, FUTEX_WAIT_PRIVATE, 0, 0);
        if (r != 0 && r != -11 && r != -4) {
            exit_group(91);
        }
    }

    /* Wake the worker and immediately park on untimed futex `done` so every
     * other thread is parked while the worker runs its four sleeps. */
    __atomic_store_n(&go, 1, __ATOMIC_RELEASE);
    sys4(98, (u64)&go, FUTEX_WAKE_PRIVATE, 1, 0);

    while (__atomic_load_n(&done, __ATOMIC_ACQUIRE) == 0) {
        i64 r = sys4(98, (u64)&done, FUTEX_WAIT_PRIVATE, 0, 0);
        if (r != 0 && r != -11 && r != -4) {
            exit_group(97);
        }
    }

    /* Join the worker on its cleared child TID word. */
    for (;;) {
        u32 tid = __atomic_load_n(&worker_tid, __ATOMIC_ACQUIRE);
        if (tid == 0) {
            break;
        }
        i64 r = sys4(98, (u64)&worker_tid, 0 /* FUTEX_WAIT */, tid, 0);
        if (r != 0 && r != -11 && r != -4) {
            exit_group(97);
        }
    }

    static const char ok[2] = { 'T', '\n' };
    if (sys3(64, 1, (u64)ok, sizeof(ok)) != (i64)sizeof(ok)) {
        exit_group(98);
    }
    exit_group(42);
}
