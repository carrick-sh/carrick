/*
 * #4151 (x86 ISA witness): ring-served `clock_nanosleep` (relative
 * CLOCK_MONOTONIC, relative CLOCK_REALTIME, and TIMER_ABSTIME CLOCK_MONOTONIC)
 * in a worker thread while the root thread is parked on an untimed futex.
 *
 * Also checks TIMER_ABSTIME CLOCK_REALTIME: on native Linux it returns 0 after
 * 20 ms; on x86 CPL0 ring-first (#1981) it is an unserved crossing (-ENOSYS).
 * Both outcomes are reported on stdout ("T:R=0\n" or "T:R=-38\n") so the test
 * asserts exact behavior without weakening Linux parity tracking (#1981).
 *
 * Expected exit 42. Failure codes: 91 clone/wait failed, 92 clock_gettime
 * failed, 93..96 sleep case 1..4 failed or returned early, 97 join failed,
 * 98 write failed.
 */

typedef unsigned long u64;
typedef long i64;
typedef unsigned int u32;

struct timespec {
    i64 tv_sec;
    i64 tv_nsec;
};

#define CLOCK_REALTIME 0L
#define CLOCK_MONOTONIC 1L
#define CLOCK_MONOTONIC_COARSE 6L
#define TIMER_ABSTIME 1L
#define FUTEX_WAIT_PRIVATE 128L
#define FUTEX_WAKE_PRIVATE 129L
#define NS_PER_SEC 1000000000L
#define SLEEP_NS 20000000L /* 20 ms */

static inline i64 sc(i64 n, i64 a, i64 b, i64 c, i64 d, i64 e, i64 f) {
    register i64 r10 __asm__("r10") = d;
    register i64 r8 __asm__("r8") = e;
    register i64 r9 __asm__("r9") = f;
    i64 ret;
    __asm__ volatile(
        "syscall"
        : "=a"(ret)
        : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9)
        : "rcx", "r11", "memory"
    );
    return ret;
}

static __attribute__((noreturn)) void exit_group(int code) {
    sc(231, code, 0, 0, 0, 0, 0);
    __asm__ volatile("hlt");
    __builtin_unreachable();
}

static __attribute__((noreturn)) void exit_thread(int code) {
    sc(60, code, 0, 0, 0, 0, 0);
    __asm__ volatile("hlt");
    __builtin_unreachable();
}

static unsigned char worker_stack[8192] __attribute__((aligned(16), used));
static volatile u32 worker_tid __attribute__((used)) = 1;
static volatile u32 worker_ready = 0;
static volatile u32 go = 0;
static volatile u32 done = 0;
static volatile i64 abs_realtime_ret = 0;

static i64 read_clock_ns(i64 clock_id) {
    struct timespec ts = { 0, 0 };
    if (sc(228, clock_id, (i64)&ts, 0, 0, 0, 0) != 0) {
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

static void run_sleep_case(i64 clock_id, i64 flags, int fail_code) {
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
        r = sc(230, clock_id, flags, (i64)&req, 0, 0, 0);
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
    sc(202, (i64)&worker_ready, FUTEX_WAKE_PRIVATE, 1, 0, 0, 0);

    while (__atomic_load_n(&go, __ATOMIC_ACQUIRE) == 0) {
        i64 r = sc(202, (i64)&go, FUTEX_WAIT_PRIVATE, 0, 0, 0, 0);
        if (r != 0 && r != -11 && r != -4) {
            exit_group(91);
        }
    }

    run_sleep_case(CLOCK_MONOTONIC, 0, 93);
    run_sleep_case(CLOCK_REALTIME, 0, 94);
    run_sleep_case(CLOCK_MONOTONIC, TIMER_ABSTIME, 95);

    /* Case 5: absolute CLOCK_MONOTONIC sleep against CLOCK_MONOTONIC_COARSE
     * deadline, verifying both clocks share one monotonic epoch. */
    i64 before_coarse = read_clock_ns(CLOCK_MONOTONIC_COARSE);
    i64 deadline = before_coarse + SLEEP_NS;
    struct timespec abs_req = ns_to_timespec(deadline);
    i64 abs_r;
    do {
        abs_r = sc(230, CLOCK_MONOTONIC, TIMER_ABSTIME, (i64)&abs_req, 0, 0, 0);
    } while (abs_r == -4);
    if (abs_r != 0) {
        exit_group(99);
    }
    i64 after_coarse = read_clock_ns(CLOCK_MONOTONIC_COARSE);
    i64 after_mono = read_clock_ns(CLOCK_MONOTONIC);
    if (after_coarse < before_coarse || after_mono < deadline || after_mono < after_coarse) {
        exit_group(99);
    }

    /* Case 4: TIMER_ABSTIME CLOCK_REALTIME (0 on Linux, -ENOSYS on x86 #1981). */
    i64 before_rt = read_clock_ns(CLOCK_REALTIME);
    struct timespec rt_req = ns_to_timespec(before_rt + SLEEP_NS);
    i64 rt_ret;
    do {
        rt_ret = sc(230, CLOCK_REALTIME, TIMER_ABSTIME, (i64)&rt_req, 0, 0, 0);
    } while (rt_ret == -4);
    if (rt_ret == 0) {
        if (read_clock_ns(CLOCK_REALTIME) - before_rt < SLEEP_NS) {
            exit_group(96);
        }
    } else if (rt_ret != -38) {
        exit_group(96);
    }
    __atomic_store_n(&abs_realtime_ret, rt_ret, __ATOMIC_RELEASE);

    __atomic_store_n(&done, 1, __ATOMIC_RELEASE);
    sc(202, (i64)&done, FUTEX_WAKE_PRIVATE, 1, 0, 0, 0);
    exit_thread(0);
}

i64 spawn_worker(void);
__asm__(
    ".globl spawn_worker\n"
    "spawn_worker:\n"
    " mov $56, %eax\n"
    " mov $0x250f00, %edi\n" /* CLONE_VM|FS|FILES|SIGHAND|THREAD|SYSVSEM|CHILD_CLEARTID */
    " lea worker_stack+8192(%rip), %rsi\n"
    " xor %edx, %edx\n"
    " lea worker_tid(%rip), %r10\n"
    " xor %r8d, %r8d\n"
    " syscall\n"
    " test %rax, %rax\n"
    " jnz 1f\n"
    " and $-16, %rsp\n"
    " call worker_entry\n"
    "1: ret\n"
);

void start_c(void) {
    worker_tid = 1;
    if (spawn_worker() < 0) {
        exit_group(91);
    }

    while (__atomic_load_n(&worker_ready, __ATOMIC_ACQUIRE) == 0) {
        i64 r = sc(202, (i64)&worker_ready, FUTEX_WAIT_PRIVATE, 0, 0, 0, 0);
        if (r != 0 && r != -11 && r != -4) {
            exit_group(91);
        }
    }

    __atomic_store_n(&go, 1, __ATOMIC_RELEASE);
    sc(202, (i64)&go, FUTEX_WAKE_PRIVATE, 1, 0, 0, 0);

    while (__atomic_load_n(&done, __ATOMIC_ACQUIRE) == 0) {
        i64 r = sc(202, (i64)&done, FUTEX_WAIT_PRIVATE, 0, 0, 0, 0);
        if (r != 0 && r != -11 && r != -4) {
            exit_group(97);
        }
    }

    for (;;) {
        u32 tid = __atomic_load_n(&worker_tid, __ATOMIC_ACQUIRE);
        if (tid == 0) {
            break;
        }
        i64 r = sc(202, (i64)&worker_tid, 0 /* FUTEX_WAIT */, tid, 0, 0, 0);
        if (r != 0 && r != -11 && r != -4) {
            exit_group(97);
        }
    }

    i64 rt_ret = __atomic_load_n(&abs_realtime_ret, __ATOMIC_ACQUIRE);
    const char *msg = rt_ret == 0 ? "T:R=0\n" : "T:R=-38\n";
    i64 len = rt_ret == 0 ? 6 : 8;
    if (sc(1, 1, (i64)msg, len, 0, 0, 0) != len) {
        exit_group(98);
    }
    exit_group(42);
}

__asm__(".globl _start\n_start:\n and $-16, %rsp\n call start_c\n hlt\n");
