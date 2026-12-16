/*
 * Two-live-process + live sibling thread soft AArch64 witness (#4102, #4145 P0-9).
 *
 * Protocol (100% deterministic via pipes + futex, zero sleeps):
 *   1. Root creates pipe_ready and pipe_go, spawns a live CLONE_THREAD sibling
 *      worker with CLONE_CHILD_SETTID | CLONE_CHILD_CLEARTID.
 *   2. Worker initializes inherited_lock = 0x5a5a1234U, signals readiness by
 *      writing 'W' to pipe_ready[1], then blocks in read(pipe_go[0], &ch, 1).
 *   3. Root reads 'W' from pipe_ready[0] (guaranteeing sibling worker is live
 *      and inherited_lock is stamped), records parent_pid/parent_tid, then
 *      forks a child process via clone(SIGCHLD, 0, 0, 0, 0).
 *   4. Forked child verifies:
 *      - Single-thread child identity: gettid() == getpid(), child_pid != parent_pid,
 *        and getppid() == parent_pid (only the calling thread exists in child).
 *      - Inherited futex/lock state: inherited_lock == 0x5a5a1234U, worker_tid != 0,
 *        FUTEX_WAIT(&inherited_lock, wrong_val) returns -EAGAIN, COW-mutating
 *        inherited_lock and calling FUTEX_WAKE wakes 0 waiters, and sibling
 *        worker never runs in child.
 *      - Closes inherited pipes, prints "FORK_CHILD\n", exits 37.
 *   5. Parent reaps child via wait4(pid, &status, 0, 0), verifies exit 37 and
 *      that parent's inherited_lock is untouched (0x5a5a1234U).
 *   6. Parent writes 'G' to pipe_go[1] and IMMEDIATELY calls blocking
 *      FUTEX_WAIT(&worker_tid, tid, NULL) (worker yields before exit(0)),
 *      proving FUTEX_WAIT genuinely parks and returns 0 on clear_child_tid
 *      wake (futex_woken == 1), worker_tid == 0, and worker_ok == 1.
 *   7. Prints "FORK_THREAD_OK\n" and exits 0.
 */

typedef unsigned long u64;
typedef long i64;
typedef unsigned int u32;

#define NR_CLOSE 57
#define NR_PIPE2 59
#define NR_READ 63
#define NR_WRITE 64
#define NR_EXIT 93
#define NR_EXIT_GROUP 94
#define NR_FUTEX 98
#define NR_SCHED_YIELD 124
#define NR_GETPID 172
#define NR_GETPPID 173
#define NR_GETTID 178
#define NR_CLONE 220
#define NR_WAIT4 260

#define SIGCHLD 17
#define CLONE_VM 0x00000100UL
#define CLONE_FS 0x00000200UL
#define CLONE_FILES 0x00000400UL
#define CLONE_SIGHAND 0x00000800UL
#define CLONE_THREAD 0x00010000UL
#define CLONE_SYSVSEM 0x00040000UL
#define CLONE_CHILD_CLEARTID 0x00200000UL
#define CLONE_CHILD_SETTID 0x01000000UL

#define FUTEX_WAIT 0UL
#define FUTEX_WAKE 1UL
#define EINTR 4
#define EAGAIN 11

static inline i64 sys0(u64 nr) {
    register u64 x8 __asm__("x8") = nr;
    register i64 x0 __asm__("x0");
    __asm__ volatile("svc #0" : "=r"(x0) : "r"(x8) : "memory");
    return x0;
}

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

static inline i64 sys5(u64 nr, u64 a0, u64 a1, u64 a2, u64 a3, u64 a4) {
    register u64 x8 __asm__("x8") = nr;
    register i64 x0 __asm__("x0") = (i64)a0;
    register u64 x1 __asm__("x1") = a1;
    register u64 x2 __asm__("x2") = a2;
    register u64 x3 __asm__("x3") = a3;
    register u64 x4 __asm__("x4") = a4;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x8)
                     : "memory");
    return x0;
}

static void die(u64 code) {
    sys1(NR_EXIT_GROUP, code);
    for (;;) {
        __asm__ volatile("brk #0");
    }
}

static void write_str(const char *s, u64 len) {
    if (sys3(NR_WRITE, 1, (u64)s, len) != (i64)len) {
        die(90);
    }
}

static void write_hex64(char *buf, u64 *pos, u64 value) {
    const char hex[] = "0123456789abcdef";
    for (int shift = 60; shift >= 0; shift -= 4) {
        buf[(*pos)++] = hex[(value >> shift) & 0xfUL];
    }
}

static __attribute__((noinline)) void write_child_id_fail(
    i64 parent_pid,
    i64 worker_id,
    i64 child_pid,
    i64 child_tid,
    i64 child_ppid
) {
    char buf[128];
    u64 n = 0;
    const char p0[] = "CHILD_IDS p=";
    for (u64 i = 0; p0[i] != '\0'; i++) buf[n++] = p0[i];
    write_hex64(buf, &n, (u64)parent_pid);
    const char p1[] = " w=";
    for (u64 i = 0; p1[i] != '\0'; i++) buf[n++] = p1[i];
    write_hex64(buf, &n, (u64)worker_id);
    const char p2[] = " c=";
    for (u64 i = 0; p2[i] != '\0'; i++) buf[n++] = p2[i];
    write_hex64(buf, &n, (u64)child_pid);
    const char p3[] = " t=";
    for (u64 i = 0; p3[i] != '\0'; i++) buf[n++] = p3[i];
    write_hex64(buf, &n, (u64)child_tid);
    const char p4[] = " pp=";
    for (u64 i = 0; p4[i] != '\0'; i++) buf[n++] = p4[i];
    write_hex64(buf, &n, (u64)child_ppid);
    buf[n++] = '\n';
    sys3(NR_WRITE, 1, (u64)buf, n);
}

static void write_status_fail(u32 status) {
    char buf[32];
    const char hex[] = "0123456789abcdef";
    const char prefix[] = "CHILD_STATUS=0x";
    u64 n = 0;
    while (prefix[n] != '\0') {
        buf[n] = prefix[n];
        n++;
    }
    for (int shift = 28; shift >= 0; shift -= 4) {
        buf[n++] = hex[(status >> shift) & 0xfU];
    }
    buf[n++] = '\n';
    sys3(NR_WRITE, 1, (u64)buf, n);
}

static int pipe_ready[2];
static int pipe_go[2];
static volatile u32 worker_tid = 1;
static volatile u32 worker_ok = 0;
static volatile u32 inherited_lock = 0;
__attribute__((aligned(16))) static unsigned char worker_stack[32768];

static __attribute__((noreturn, used)) void worker_entry(void) {
    __atomic_store_n(&inherited_lock, 0x5a5a1234U, __ATOMIC_RELEASE);
    char ready = 'W';
    if (sys3(NR_WRITE, (u64)pipe_ready[1], (u64)&ready, 1) != 1) {
        sys1(NR_EXIT, 1);
    }
    char go = 0;
    i64 got;
    do {
        got = sys3(NR_READ, (u64)pipe_go[0], (u64)&go, 1);
    } while (got == -EINTR);
    if (got == 1 && go == 'G') {
        // Yield so parent is parked in FUTEX_WAIT(&worker_tid, tid) before clear_child_tid fires.
        for (int i = 0; i < 8; i++) {
            sys0(NR_SCHED_YIELD);
        }
        __atomic_store_n(&worker_ok, 1U, __ATOMIC_RELEASE);
        write_str("WORKER_DONE\n", 12);
    }
    sys1(NR_EXIT, 0);
    for (;;) {
        __asm__ volatile("brk #0");
    }
}

static i64 spawn_worker(void) {
    u64 flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD
                | CLONE_SYSVSEM | CLONE_CHILD_SETTID | CLONE_CHILD_CLEARTID;
    u64 stack_top = (u64)(worker_stack + sizeof(worker_stack));
    register u64 x0 __asm__("x0") = flags;
    register u64 x1 __asm__("x1") = stack_top;
    register u64 x2 __asm__("x2") = 0;
    register u64 x3 __asm__("x3") = 0;
    register u64 x4 __asm__("x4") = (u64)&worker_tid;
    register u64 x8 __asm__("x8") = NR_CLONE;
    __asm__ volatile(
        "svc #0\n"
        "cbnz x0, 1f\n"
        "mov x29, #0\n"
        "bl worker_entry\n"
        "brk #0\n"
        "1:\n"
        : "+r"(x0)
        : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x8)
        : "memory", "x30");
    return (i64)x0;
}

void _start(void) {
    if (sys2(NR_PIPE2, (u64)pipe_ready, 0) != 0 || sys2(NR_PIPE2, (u64)pipe_go, 0) != 0) {
        die(91);
    }
    i64 parent_pid = sys0(NR_GETPID);
    i64 parent_tid = sys0(NR_GETTID);
    if (parent_pid <= 0 || parent_tid != parent_pid) {
        die(88);
    }
    i64 tid = spawn_worker();
    if (tid <= 0 || tid == parent_tid) {
        die(92);
    }
    char ready = 0;
    i64 got;
    do {
        got = sys3(NR_READ, (u64)pipe_ready[0], (u64)&ready, 1);
    } while (got == -EINTR);
    if (got != 1 || ready != 'W') {
        die(93);
    }
    if (__atomic_load_n(&worker_tid, __ATOMIC_ACQUIRE) != (u32)tid
        || __atomic_load_n(&inherited_lock, __ATOMIC_ACQUIRE) != 0x5a5a1234U)
    {
        die(89);
    }

    // Sibling thread is now live and blocked in pipe_go[0]; fork a child process.
    i64 pid = sys5(NR_CLONE, SIGCHLD, 0, 0, 0, 0);
    if (pid < 0) {
        die(94);
    }
    if (pid == 0) {
        // 1. Verify child contains only the calling thread (thread-group leader).
        i64 child_pid = sys0(NR_GETPID);
        i64 child_tid = sys0(NR_GETTID);
        i64 child_ppid = sys0(NR_GETPPID);
        if (child_pid <= 0 || child_tid != child_pid || child_pid == parent_pid
            || child_ppid != parent_pid)
        {
            write_child_id_fail(parent_pid, tid, child_pid, child_tid, child_ppid);
            if (child_pid <= 0) {
                die(111);
            }
            if (child_tid != child_pid) {
                die(112);
            }
            if (child_pid == parent_pid) {
                die(113);
            }
            die(114);
        }
        // 2. Verify inherited lock/futex state snapshot and private COW isolation.
        if (__atomic_load_n(&inherited_lock, __ATOMIC_ACQUIRE) != 0x5a5a1234U
            || __atomic_load_n(&worker_tid, __ATOMIC_ACQUIRE) != (u32)tid
            || __atomic_load_n(&worker_ok, __ATOMIC_ACQUIRE) != 0U)
        {
            die(102);
        }
        if (sys4(NR_FUTEX, (u64)&inherited_lock, FUTEX_WAIT, 0x99999999UL, 0) != -EAGAIN) {
            die(103);
        }
        __atomic_store_n(&inherited_lock, 0xdead0001U, __ATOMIC_RELEASE);
        if (sys4(NR_FUTEX, (u64)&inherited_lock, FUTEX_WAKE, 1, 0) != 0) {
            die(104);
        }
        sys1(NR_CLOSE, (u64)pipe_ready[0]);
        sys1(NR_CLOSE, (u64)pipe_ready[1]);
        sys1(NR_CLOSE, (u64)pipe_go[0]);
        sys1(NR_CLOSE, (u64)pipe_go[1]);
        write_str("FORK_CHILD\n", 11);
        die(37);
    }

    u32 status = 0;
    i64 waited;
    do {
        waited = sys4(NR_WAIT4, (u64)pid, (u64)&status, 0, 0);
    } while (waited == -EINTR);
    if (waited != pid) {
        die(95);
    }
    if ((status & 0x7fU) != 0 || ((status >> 8) & 0xffU) != 37U) {
        write_status_fail(status);
        die(96);
    }
    // Verify child's COW mutation of inherited_lock did not leak to parent.
    if (__atomic_load_n(&inherited_lock, __ATOMIC_ACQUIRE) != 0x5a5a1234U) {
        die(105);
    }

    // Wake live sibling worker and genuinely park in FUTEX_WAIT on clear_child_tid.
    char go = 'G';
    if (sys3(NR_WRITE, (u64)pipe_go[1], (u64)&go, 1) != 1) {
        die(97);
    }
    u32 futex_woken = 0;
    for (;;) {
        u32 cur = __atomic_load_n(&worker_tid, __ATOMIC_ACQUIRE);
        if (cur == 0) {
            break;
        }
        i64 r = sys4(NR_FUTEX, (u64)&worker_tid, FUTEX_WAIT, cur, 0);
        if (r == 0) {
            futex_woken = 1;
        } else if (r != -EAGAIN && r != -EINTR) {
            die(98);
        }
    }
    if (futex_woken != 1U || __atomic_load_n(&worker_ok, __ATOMIC_ACQUIRE) != 1U) {
        die(99);
    }
    write_str("FORK_THREAD_OK\n", 15);
    die(0);
}
