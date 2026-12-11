/*
 * Two live threads reading from ring pipes into untouched anonymous mmap pages
 * (#3901 N1 / IPC owner-memory convergence witness).
 *
 * Round 1 (blocking worker read -> Custody -> untouched mmap destination):
 *   The worker maps a fresh, untouched anonymous page `buf1` and blocks in
 *   `read(pipe_a[0], buf1, 4)` on an empty pipe. Root sleeps 25 ms in ring
 *   (`nanosleep`) and writes "MMAP" to `pipe_a[1]`.
 *
 * Round 2 (blocking root read -> Custody -> untouched mmap destination):
 *   Root maps a fresh, untouched anonymous page `buf2` and blocks in
 *   `read(pipe_b[0], buf2, 2)` on an empty pipe while the worker sleeps 25 ms
 *   and writes "PA" to `pipe_b[1]`, waking root through
 *   `ZoneWaitEnding::Custody` -> shared `resume_ipc_operation` + copyout into
 *   the non-resident page.
 *
 * Round 3 (ready pipe -> untouched mmap destination across callee frame):
 *   The worker writes "GE" to `pipe_c[1]` and publishes `worker_wrote = 1`.
 *   Root maps a third untouched anonymous page `buf3` and calls a noinline
 *   helper that issues `read(pipe_c[0], buf3, 2)` and checks the bytes and
 *   its return link/frame state.
 *
 * The worker exits via raw `exit(0)` (CLONE_CHILD_CLEARTID); root joins on
 * `tidword`, writes "MMAPPAGE\n" to stdout, and exits 42.
 *
 * Failure codes:
 *   91: pipe2 failed
 *   92: clone failed
 *   93: root write to pipe_a failed
 *   94: mmap failed
 *   95: root read from pipe_b or pipe_c into untouched mmap failed or wrong bytes
 *   96: join futex wait failed or tidword not cleared
 *   97: worker reported failure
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

static int pipe_a[2];
static int pipe_b[2];
static int pipe_c[2];
static volatile u32 tidword = 1;
static volatile u32 worker_state = 0; /* 1 = entered, 2 = ok, 3 = err */
static volatile u32 worker_wrote = 0;
static char worker_result[4];
static unsigned char worker_stack[16384] __attribute__((aligned(16)));

static void sleep_ms(i64 ms) {
    struct timespec ts = { 0, ms * 1000000L };
    (void)sys2(101, (u64)&ts, 0);
}

static char *mmap_untouched_page(void) {
    /* mmap(NULL, 4096, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0) */
    i64 addr = sys6(222, 0, 4096, 3, 0x22, (u64)-1L, 0);
    if (addr < 0 && addr >= -4095) {
        return (char *)0;
    }
    return (char *)addr;
}

static __attribute__((noinline)) i64 read_into_page(int fd, char *buf, u64 len) {
    /* Non-inlined frame so lr/fp/sp preservation across IPC handback is checked. */
    return sys3(63, (u64)fd, (u64)buf, len);
}

static __attribute__((noreturn, used)) void worker_entry(void) {
    char *buf1 = mmap_untouched_page();
    if (!buf1) {
        __atomic_store_n(&worker_state, 3, __ATOMIC_RELEASE);
        exit_thread(0);
    }
    __atomic_store_n(&worker_state, 1, __ATOMIC_RELEASE);
    /* Round 1: block on empty pipe_a[0] into untouched mmap page `buf1`. */
    i64 n = read_into_page(pipe_a[0], buf1, 4);
    if (n != 4 || buf1[0] != 'M' || buf1[1] != 'M' || buf1[2] != 'A' || buf1[3] != 'P') {
        __atomic_store_n(&worker_state, 3, __ATOMIC_RELEASE);
        exit_thread(0);
    }
    for (int i = 0; i < 4; i++) {
        worker_result[i] = buf1[i];
    }
    /* Round 2: let root block on empty pipe_b[0] into untouched `buf2`, then wake it. */
    sleep_ms(25);
    const char pa[2] = { 'P', 'A' };
    if (sys3(64, (u64)pipe_b[1], (u64)pa, 2) != 2) {
        __atomic_store_n(&worker_state, 3, __ATOMIC_RELEASE);
        exit_thread(0);
    }
    /* Round 3: write "GE" to pipe_c[1] before root reads into untouched `buf3`. */
    const char ge[2] = { 'G', 'E' };
    if (sys3(64, (u64)pipe_c[1], (u64)ge, 2) != 2) {
        __atomic_store_n(&worker_state, 3, __ATOMIC_RELEASE);
        exit_thread(0);
    }
    __atomic_store_n(&worker_wrote, 1, __ATOMIC_RELEASE);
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
    if (sys2(59, (u64)pipe_a, 0) != 0 || sys2(59, (u64)pipe_b, 0) != 0 ||
        sys2(59, (u64)pipe_c, 0) != 0) {
        exit_group(91);
    }
    if (spawn_worker() < 0) {
        exit_group(92);
    }
    while (__atomic_load_n(&worker_state, __ATOMIC_ACQUIRE) == 0) {
        sleep_ms(1);
    }
    sleep_ms(25);
    const char mmap_msg[4] = { 'M', 'M', 'A', 'P' };
    if (sys3(64, (u64)pipe_a[1], (u64)mmap_msg, 4) != 4) {
        exit_group(93);
    }
    /* Round 2: root blocks on empty pipe_b[0] into untouched mmap page `buf2`. */
    char *buf2 = mmap_untouched_page();
    if (!buf2) {
        exit_group(94);
    }
    i64 n2 = read_into_page(pipe_b[0], buf2, 2);
    if (n2 != 2 || buf2[0] != 'P' || buf2[1] != 'A') {
        exit_group(95);
    }
    /* Round 3: ready read from pipe_c[0] into untouched mmap page `buf3`. */
    while (__atomic_load_n(&worker_wrote, __ATOMIC_ACQUIRE) == 0) {
        sleep_ms(1);
    }
    char *buf3 = mmap_untouched_page();
    if (!buf3) {
        exit_group(94);
    }
    i64 n3 = read_into_page(pipe_c[0], buf3, 2);
    if (n3 != 2 || buf3[0] != 'G' || buf3[1] != 'E') {
        exit_group(95);
    }
    struct timespec join_timeout = { 20, 0 };
    for (;;) {
        u32 cur = __atomic_load_n(&tidword, __ATOMIC_ACQUIRE);
        if (cur == 0) {
            break;
        }
        i64 r = sys4(98, (u64)&tidword, 0, cur, (u64)&join_timeout);
        if (r != 0 && r != -11) {
            exit_group(96);
        }
    }
    if (__atomic_load_n(&tidword, __ATOMIC_ACQUIRE) != 0) {
        exit_group(96);
    }
    if (__atomic_load_n(&worker_state, __ATOMIC_ACQUIRE) != 2) {
        exit_group(97);
    }
    char out[9] = {
        worker_result[0], worker_result[1], worker_result[2], worker_result[3],
        buf2[0], buf2[1], buf3[0], buf3[1], '\n',
    };
    (void)sys3(64, 1, (u64)out, 9);
    exit_group(42);
}
