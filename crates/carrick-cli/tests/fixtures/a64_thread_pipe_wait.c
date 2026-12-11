/*
 * Live threads exercising blocking ring pipe reads across zone-wait IPC
 * custody (#3901 Runtime P0-1) with zero timing sleeps.
 *
 * Protocol (100% deterministic on a single vCPU seat; exactly one thread is
 * runnable at every step):
 *   1. Root creates `pipe_a` and `pipe_b`, spawns `worker1`, and immediately
 *      blocks in `read(pipe_b[0], root_buf, 2)`.
 *   2. `worker1` executes a host-crossing `mmap` + `munmap` pair, settling
 *      `root` into a host `BlockedContinuation::ZoneWait` holding `pipe_b`'s
 *      IPC custody token and adopting `worker1` (`ExitHostAdopted`) on seat 0.
 *   3. `worker1` spawns `worker2` and immediately blocks in
 *      `read(pipe_a[0], worker1_buf, 2)`.
 *   4. `worker2` executes `mmap` + `munmap` (settling `worker1` into a host
 *      `ZoneWait` holding `pipe_a`'s IPC custody token and adopting `worker2`
 *      on seat 0), writes "PI" to `pipe_a[1]` (queuing `worker1` on slot 0
 *      with `holds_custody() == true`), and immediately exits via raw `exit(0)`.
 *      Because `worker2` is host-adopted (`live == 3 > 1`), `SYS_exit` forwards
 *      to the host, retires `worker2`, and vacates seat 0 (`mm = 0`), forcing
 *      `probe_zone_runnable` to resume sibling `worker1` through
 *      `ZoneWaitEnding::Custody` -> shared `zone::resume_ipc_operation`
 *      (`ipc_custody_resumes == 1`).
 *   5. `worker1` verifies "PI", joins `worker2`, writes "PE" to `pipe_b[1]`
 *      (queuing `root` on slot 0 with `holds_custody() == true`), and exits
 *      via raw `exit(0)`. Because `worker1` is host-adopted (`live == 2 > 1`),
 *      `SYS_exit` forwards to the host, retires `worker1`, and vacates seat 0,
 *      forcing `probe_zone_runnable` to resume `root` through
 *      `ZoneWaitEnding::Custody` (`ipc_custody_resumes == 2`).
 *   6. `root` verifies "PE", joins `worker1`, echoes "PIPE\n" to stdout, and
 *      exits 42.
 *
 * Failure codes:
 *   91: pipe2 failed
 *   92: clone failed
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

static int pipe_a[2];
static int pipe_b[2];
static volatile u32 tidword1 = 1;
static volatile u32 tidword2 = 1;
static volatile u32 worker1_state = 0; /* 2 = ok, 3 = err */
static volatile u32 worker2_state = 0; /* 2 = ok, 3 = err */
static char worker1_buf[4];
static char root_buf[4];
static unsigned char worker1_stack[16384] __attribute__((aligned(16)));
static unsigned char worker2_stack[16384] __attribute__((aligned(16)));

static __attribute__((noreturn, used)) void worker2_entry(void) {
    if (force_host_crossing() != 0) {
        __atomic_store_n(&worker2_state, 3, __ATOMIC_RELEASE);
        exit_thread(0);
    }
    const char pi[2] = { 'P', 'I' };
    if (sys3(64, (u64)pipe_a[1], (u64)pi, 2) != 2) {
        __atomic_store_n(&worker2_state, 3, __ATOMIC_RELEASE);
        exit_thread(0);
    }
    __atomic_store_n(&worker2_state, 2, __ATOMIC_RELEASE);
    exit_thread(0);
}

static i64 spawn_worker2(void) {
    u64 flags = 0x250f00UL; /* CLONE_VM|FS|FILES|SIGHAND|THREAD|SYSVSEM|CHILD_CLEARTID */
    u64 stack_top = (u64)(worker2_stack + sizeof(worker2_stack));
    register u64 x0 __asm__("x0") = flags;
    register u64 x1 __asm__("x1") = stack_top;
    register u64 x2 __asm__("x2") = 0;
    register u64 x3 __asm__("x3") = 0;
    register u64 x4 __asm__("x4") = (u64)&tidword2;
    register u64 x8 __asm__("x8") = 220; /* clone */
    __asm__ volatile(
        "svc #0\n"
        "cbnz x0, 1f\n"
        "bl worker2_entry\n"
        "1:\n"
        : "+r"(x0)
        : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x8)
        : "memory", "x30"
    );
    return (i64)x0;
}

static __attribute__((noreturn, used)) void worker1_entry(void) {
    if (force_host_crossing() != 0) {
        __atomic_store_n(&worker1_state, 3, __ATOMIC_RELEASE);
        exit_thread(0);
    }
    if (spawn_worker2() < 0) {
        __atomic_store_n(&worker1_state, 3, __ATOMIC_RELEASE);
        exit_thread(0);
    }
    /* Block on empty pipe_a[0] until worker2 wakes us and exits via SYS_exit. */
    i64 n = sys3(63, (u64)pipe_a[0], (u64)worker1_buf, 2);
    if (n != 2 || worker1_buf[0] != 'P' || worker1_buf[1] != 'I') {
        __atomic_store_n(&worker1_state, 3, __ATOMIC_RELEASE);
        exit_thread(0);
    }
    if (join_tid(&tidword2) != 0 ||
        __atomic_load_n(&worker2_state, __ATOMIC_ACQUIRE) != 2) {
        __atomic_store_n(&worker1_state, 3, __ATOMIC_RELEASE);
        exit_thread(0);
    }
    const char pe[2] = { 'P', 'E' };
    if (sys3(64, (u64)pipe_b[1], (u64)pe, 2) != 2) {
        __atomic_store_n(&worker1_state, 3, __ATOMIC_RELEASE);
        exit_thread(0);
    }
    __atomic_store_n(&worker1_state, 2, __ATOMIC_RELEASE);
    exit_thread(0);
}

static i64 spawn_worker1(void) {
    u64 flags = 0x250f00UL; /* CLONE_VM|FS|FILES|SIGHAND|THREAD|SYSVSEM|CHILD_CLEARTID */
    u64 stack_top = (u64)(worker1_stack + sizeof(worker1_stack));
    register u64 x0 __asm__("x0") = flags;
    register u64 x1 __asm__("x1") = stack_top;
    register u64 x2 __asm__("x2") = 0;
    register u64 x3 __asm__("x3") = 0;
    register u64 x4 __asm__("x4") = (u64)&tidword1;
    register u64 x8 __asm__("x8") = 220; /* clone */
    __asm__ volatile(
        "svc #0\n"
        "cbnz x0, 1f\n"
        "bl worker1_entry\n"
        "1:\n"
        : "+r"(x0)
        : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x8)
        : "memory", "x30"
    );
    return (i64)x0;
}

void _start(void) {
    if (sys2(59, (u64)pipe_a, 0) != 0 || sys2(59, (u64)pipe_b, 0) != 0) {
        exit_group(91);
    }
    if (spawn_worker1() < 0) {
        exit_group(92);
    }
    /* Block immediately on empty pipe_b[0] until worker1 wakes us and exits. */
    i64 n = sys3(63, (u64)pipe_b[0], (u64)root_buf, 2);
    if (n != 2 || root_buf[0] != 'P' || root_buf[1] != 'E') {
        exit_group(94);
    }
    if (join_tid(&tidword1) != 0) {
        exit_group(95);
    }
    if (__atomic_load_n(&worker1_state, __ATOMIC_ACQUIRE) != 2) {
        exit_group(96);
    }
    char out[5] = { worker1_buf[0], worker1_buf[1], root_buf[0], root_buf[1], '\n' };
    (void)sys3(64, 1, (u64)out, 5);
    exit_group(42);
}
