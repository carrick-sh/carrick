/*
 * Two live threads exercising blocking ring pipe reads across zone-wait IPC
 * custody (#3901 Runtime P0-1).
 *
 * Round 1: the born worker thread blocks in `read(pipe_a[0], ...)` (EL1 parks
 * it on the pipe's wait queue with an IPC Adapter custody token; Soft A64
 * parks the record in a zone wait and releases the sole seat). The root thread
 * sleeps 25 ms in ring (`nanosleep`) and writes "PI" to `pipe_a[1]`, waking
 * the worker through `ZoneWaitEnding::Custody` -> shared `resume_ipc_operation`.
 *
 * Round 2: the root blocks in `read(pipe_b[0], ...)` while the worker sleeps
 * 25 ms and writes "PE" to `pipe_b[1]`, exercising root IPC custody wake too.
 *
 * The worker then retires via raw `exit(0)` (CLONE_CHILD_CLEARTID); the root
 * joins on `tidword`, echoes "PIPE\n" to stdout, and exits 42.
 *
 * Failure codes:
 *   91: pipe2 failed
 *   92: clone failed
 *   93: root write to pipe_a failed
 *   94: root read from pipe_b failed or wrong bytes
 *   95: join futex wait failed or tidword not cleared
 *   96: worker reported failure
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

static int pipe_a[2];
static int pipe_b[2];
static volatile u32 tidword = 1;
static volatile u32 worker_state = 0; /* 1 = worker entered, 2 = ok, 3 = err */
static char worker_buf[4];
static char root_buf[4];
static unsigned char worker_stack[16384] __attribute__((aligned(16)));

static void sleep_ms(i64 ms) {
    struct timespec ts = { 0, ms * 1000000L };
    (void)sys2(101, (u64)&ts, 0);
}

static __attribute__((noreturn, used)) void worker_entry(void) {
    __atomic_store_n(&worker_state, 1, __ATOMIC_RELEASE);
    /* Block on empty pipe_a[0] until root sleeps and writes "PI". */
    i64 n = sys3(63, (u64)pipe_a[0], (u64)worker_buf, 2);
    if (n != 2 || worker_buf[0] != 'P' || worker_buf[1] != 'I') {
        __atomic_store_n(&worker_state, 3, __ATOMIC_RELEASE);
        exit_thread(0);
    }
    /* Let root enter its blocking read on pipe_b[0], then wake it. */
    sleep_ms(25);
    const char pe[2] = { 'P', 'E' };
    i64 w = sys3(64, (u64)pipe_b[1], (u64)pe, 2);
    if (w != 2) {
        __atomic_store_n(&worker_state, 3, __ATOMIC_RELEASE);
        exit_thread(0);
    }
    __atomic_store_n(&worker_state, 2, __ATOMIC_RELEASE);
    exit_thread(0);
}

static i64 spawn_worker(void) {
    u64 flags = 0x250f00UL; /* CLONE_VM|FS|FILES|SIGHAND|THREAD|SYSVSEM|CHILD_CLEARTID */
    u64 stack_top = (u64)(worker_stack + sizeof(worker_stack));
    register u64 x0 __asm__("x0") = flags;
    register u64 x1 __asm__("x1") = stack_top;
    register u64 x2 __asm__("x2") = 0;
    register u64 x3 __asm__("x3") = 0;
    register u64 x4 __asm__("x4") = (u64)&tidword;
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
    if (sys2(59, (u64)pipe_b, 0) != 0) {
        exit_group(91);
    }
    if (spawn_worker() < 0) {
        exit_group(92);
    }
    /* Wait until worker is running, then sleep so it parks in read(pipe_a[0]). */
    while (__atomic_load_n(&worker_state, __ATOMIC_ACQUIRE) == 0) {
        sleep_ms(1);
    }
    sleep_ms(25);
    const char pi[2] = { 'P', 'I' };
    if (sys3(64, (u64)pipe_a[1], (u64)pi, 2) != 2) {
        exit_group(93);
    }
    /* Now root blocks in read(pipe_b[0]) until worker sleeps and writes "PE". */
    i64 n = sys3(63, (u64)pipe_b[0], (u64)root_buf, 2);
    if (n != 2 || root_buf[0] != 'P' || root_buf[1] != 'E') {
        exit_group(94);
    }
    /* Join worker on CLONE_CHILD_CLEARTID. */
    struct timespec join_timeout = { 20, 0 };
    for (;;) {
        u32 cur = __atomic_load_n(&tidword, __ATOMIC_ACQUIRE);
        if (cur == 0) {
            break;
        }
        i64 r = sys4(98, (u64)&tidword, 0, cur, (u64)&join_timeout);
        if (r != 0 && r != -11) {
            exit_group(95);
        }
    }
    if (__atomic_load_n(&tidword, __ATOMIC_ACQUIRE) != 0) {
        exit_group(95);
    }
    if (__atomic_load_n(&worker_state, __ATOMIC_ACQUIRE) != 2) {
        exit_group(96);
    }
    char out[5] = { worker_buf[0], worker_buf[1], root_buf[0], root_buf[1], '\n' };
    (void)sys3(64, 1, (u64)out, 5);
    exit_group(42);
}
