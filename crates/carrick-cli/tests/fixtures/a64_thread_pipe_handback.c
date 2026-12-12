/*
 * #3918 N1: pipe reads whose destinations are not resident when EL1's copy
 * runs: one parked in EL1 and resumed into an untouched MAP_PRIVATE file
 * page, one into an untouched anonymous page. A task with a native process
 * service completes both in ring; EL1 hands an operation back to the host
 * (`IPC_HANDBACK_NR`) only for a task without one.
 * Zero timing sleeps; on one vCPU seat exactly one thread is runnable.
 *
 * Protocol:
 *   1. Root creates `pipe_a`, opens its own image `/pipe_handback`, maps its
 *      first page MAP_PRIVATE read/write (a host-backed file page no thread
 *      has touched) and an untouched anonymous page, spawns `worker`, and
 *      blocks in `read_into_page(pipe_a[0], file_page + 64, 8)`: the pipe is
 *      empty, so EL1 parks the read with its owned operation.
 *   2. `worker` writes "HANDBACK" to `pipe_a[1]` (EL1 wakes the parked read;
 *      its resumed copy meets the non-resident file page) and then, after
 *      the root joins nothing yet, writes "ANONPAGE" for round 2 and exits
 *      via raw `exit(0)`.
 *   3. Root checks the 8 bytes in the file page, then reads round 2 into
 *      the untouched anonymous page, joins `worker`, writes
 *      "HANDBACK\n" to stdout and exits 42.
 *
 * Failure codes:
 *   91: pipe2 failed
 *   92: clone failed
 *   93: open or file mmap failed
 *   94: anonymous mmap failed
 *   95: round 1 (file page) read failed or wrong bytes
 *   96: round 2 (anonymous page) read failed or wrong bytes
 *   97: join failed or worker reported failure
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

static char *mmap_untouched_page(void) {
    /* mmap(NULL, 4096, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0) */
    i64 addr = sys6(222, 0, 4096, 3, 0x22, (u64)-1L, 0);
    if (addr < 0 && addr >= -4095) {
        return (char *)0;
    }
    return (char *)addr;
}

static int force_host_crossing(void) {
    char *page = mmap_untouched_page();
    if (!page) {
        return -1;
    }
    if (sys2(215, (u64)page, 4096) != 0) {
        return -1;
    }
    return 0;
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
    /* Non-inlined frame so lr/fp/sp preservation across IPC handback is checked. */
    return sys3(63, (u64)fd, (u64)buf, len);
}

static int pipe_a[2];
static volatile u32 tidword = 1;
static volatile u32 worker_state = 0; /* 2 = ok, 3 = err */
static unsigned char worker_stack[16384] __attribute__((aligned(16)));

static __attribute__((noreturn, used)) void worker_entry(void) {
    const char one[8] = { 'H', 'A', 'N', 'D', 'B', 'A', 'C', 'K' };
    if (sys3(64, (u64)pipe_a[1], (u64)one, 8) != 8) {
        __atomic_store_n(&worker_state, 3, __ATOMIC_RELEASE);
        exit_thread(0);
    }
    const char two[8] = { 'A', 'N', 'O', 'N', 'P', 'A', 'G', 'E' };
    if (sys3(64, (u64)pipe_a[1], (u64)two, 8) != 8) {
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

static int same8(const char *got, const char *want) {
    for (int i = 0; i < 8; i++) {
        if (got[i] != want[i]) {
            return 0;
        }
    }
    return 1;
}

void _start(void) {
    if (sys2(59, (u64)pipe_a, 0) != 0) {
        exit_group(91);
    }
    static const char path[] = "/pipe_handback";
    /* openat(AT_FDCWD, path, O_RDONLY) */
    i64 fd = sys3(56, (u64)-100L, (u64)path, 0);
    if (fd < 0) {
        exit_group(93);
    }
    /* mmap(NULL, 4096, PROT_READ|PROT_WRITE, MAP_PRIVATE, fd, 0) */
    i64 file = sys6(222, 0, 4096, 3, 0x02, (u64)fd, 0);
    if (file < 0 && file >= -4095) {
        exit_group(93);
    }
    char *file_page = (char *)file;
    char *anon_page = mmap_untouched_page();
    if (!anon_page) {
        exit_group(94);
    }
    if (spawn_worker() < 0) {
        exit_group(92);
    }
    /* Round 1: block on empty pipe_a[0] into the untouched file page. */
    i64 n1 = read_into_page(pipe_a[0], file_page + 64, 8);
    if (n1 != 8 || !same8(file_page + 64, "HANDBACK")) {
        exit_group(95);
    }
    /* Round 2: into the untouched anonymous page. */
    i64 n2 = read_into_page(pipe_a[0], anon_page + 64, 8);
    if (n2 != 8 || !same8(anon_page + 64, "ANONPAGE")) {
        exit_group(96);
    }
    if (join_tid(&tidword) != 0 || __atomic_load_n(&worker_state, __ATOMIC_ACQUIRE) != 2) {
        exit_group(97);
    }
    char out[9];
    for (int i = 0; i < 8; i++) {
        out[i] = file_page[64 + i];
    }
    out[8] = '\n';
    (void)sys3(64, 1, (u64)out, 9);
    exit_group(42);
}
