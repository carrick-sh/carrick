/*
 * Two live threads exercising blocking ring `epoll_pwait(2)` across zone-wait
 * IPC custody (#3901 Runtime P0-1) with zero timing sleeps.
 *
 * Protocol (100% deterministic under fairness preemption and load):
 *   1. Root creates a ring pipe (`pipe_a`) and a ring epoll instance (`epfd`),
 *      registers `pipe_a[0]` with `EPOLLIN` and a 64-bit asymmetric cookie,
 *      spawns `worker` via `clone`, and immediately blocks in
 *      `epoll_pwait(epfd, &out_ev, 1, -1, NULL, 8)`.
 *   2. `worker` waits for one release byte `'K'` from stdin (fd 0). The host
 *      witness (`ReportWatch`) writes `'K'` only after observing `root` parked
 *      in `ZoneParkedObjectWait`, eliminating any scheduler race between
 *      `clone` and `epoll_pwait`.
 *   3. `worker` executes a host-crossing `mmap` + `munmap` pair, writes "EP"
 *      to `pipe_a[1]` (waking `root`'s parked record onto slot 0's run queue
 *      with `holds_custody() == true`), and immediately exits via raw `exit(0)`.
 *      `root` resumes through `ZoneWaitEnding::Custody` -> shared
 *      `zone::resume_ipc_operation` (`ipc_custody_resumes >= 1`).
 *   4. `root` verifies the returned event count, `EPOLLIN`, the 64-bit cookie,
 *      reads "EP" from `pipe_a[0]`, joins `worker` on `tidword`, writes
 *      "EPOLL\n" to stdout, and exits 42.
 *
 * Failure codes:
 *   91: pipe2 or epoll_create1 or epoll_ctl failed
 *   92: clone failed
 *   93: epoll_pwait failed or wrong event/cookie
 *   94: read from pipe_a failed or wrong bytes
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

/* AArch64 Linux `struct epoll_event`: 16 bytes (u32 events, u32 pad, u64 data). */
struct epoll_event {
    u32 events;
    u32 pad;
    u64 data;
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

static int force_host_crossing(void) {
    /* mmap(NULL, 4096, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0) */
    i64 addr = sys6(222, 0, 4096, 3, 0x22, (u64)-1L, 0);
    if (addr < 0 && addr >= -4095) {
        return -1;
    }
    if (sys2(215, (u64)addr, 4096) != 0) {
        return -1;
    }
    return 0;
}

static const u64 EPOLL_COOKIE = 0xCAFEBABE12345678UL;

static int pipe_a[2];
static volatile u32 tidword = 1;
static volatile u32 worker_state = 0; /* 2 = ok, 3 = err */
static unsigned char worker_stack[16384] __attribute__((aligned(16)));

static __attribute__((noreturn, used)) void worker_entry(void) {
    char release = 0;
    if (sys3(63, 0, (u64)&release, 1) != 1 || release != 'K') {
        __atomic_store_n(&worker_state, 3, __ATOMIC_RELEASE);
        exit_thread(0);
    }
    if (force_host_crossing() != 0) {
        __atomic_store_n(&worker_state, 3, __ATOMIC_RELEASE);
        exit_thread(0);
    }
    const char ep[2] = { 'E', 'P' };
    if (sys3(64, (u64)pipe_a[1], (u64)ep, 2) != 2) {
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
    i64 epfd = sys1(20, 0); /* epoll_create1(0) */
    if (epfd < 0) {
        exit_group(91);
    }
    struct epoll_event reg = { 0x001, 0, EPOLL_COOKIE }; /* EPOLLIN */
    if (sys4(21, (u64)epfd, 1, (u64)pipe_a[0], (u64)&reg) != 0) { /* EPOLL_CTL_ADD */
        exit_group(91);
    }
    if (spawn_worker() < 0) {
        exit_group(92);
    }
    struct epoll_event out_ev = { 0, 0, 0 };
    i64 ready = sys6(22, (u64)epfd, (u64)&out_ev, 1, (u64)-1L, 0, 8); /* epoll_pwait */
    if (ready != 1 || (out_ev.events & 0x001) == 0 || out_ev.data != EPOLL_COOKIE) {
        exit_group(93);
    }
    char buf[2] = { 0, 0 };
    if (sys3(63, (u64)pipe_a[0], (u64)buf, 2) != 2 || buf[0] != 'E' || buf[1] != 'P') {
        exit_group(94);
    }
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
    const char out[6] = { 'E', 'P', 'O', 'L', 'L', '\n' };
    (void)sys3(64, 1, (u64)out, 6);
    exit_group(42);
}
