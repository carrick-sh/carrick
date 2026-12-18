/*
 * Non-last thread's raw SYS_exit during a fork + live sibling thread witness
 * (#4102 L6a-2 slice 3, addressing #4145 Round-2 P0-10 & AGENTS.md).
 *
 * Protocol (100% deterministic, ZERO sleeps, ZERO sched_yield):
 *   1. Root spawns TWO live CLONE_THREAD sibling workers with
 *      CLONE_CHILD_SETTID | CLONE_CHILD_CLEARTID:
 *      - Worker A (`worker_a_tid`): stays live across the fork and child lifetime,
 *        stamps `inherited_lock = 0x5a5a1234U`, writes 'A' on pipe_ready[1], and
 *        blocks reading 'G' from host stdin (fd 0).
 *      - Worker B (`worker_b_tid`): writes 'B' on pipe_ready[1], blocks on
 *        pipe_b_go[0], and upon release performs raw `SYS_exit(0)` (NR_EXIT = 93,
 *        NOT exit_group) during the fork lifecycle!
 *   2. Root waits for both 'A' and 'B', releases Worker B ('B' on pipe_b_go[1]),
 *      and immediately forks a child process via clone(SIGCHLD, 0, 0, 0, 0).
 *   3. Forked child verifies:
 *      - Single-thread child identity AND membership: gettid() == getpid(),
 *        child_pid != parent_pid, getppid() == parent_pid, AND
 *        tgkill(child_pid, worker_a_tid, 0) == -ESRCH AND
 *        tgkill(child_pid, worker_b_tid, 0) == -ESRCH (neither parent sibling exists).
 *      - Inherited futex/lock state snapshot + private COW isolation.
 *      - Signals parent 'C' on p_child_live[1] and blocks on p_child_exit[0] so it
 *        remains live while parent joins Worker B's raw exit.
 *   4. Parent reads 'C' (child live), joins Worker B via FUTEX_WAIT(&worker_b_tid)
 *      until worker_b_tid == 0 (proving non-last thread raw exit ended ONLY Worker B
 *      while leaving parent, Worker A, and the live forked child running!).
 *   5. Parent releases child ('E' on p_child_exit[1]); child prints "FORK_CHILD\n"
 *      and exits 37 via exit_group(37). Parent reaps 37 via wait4 and verifies
 *      inherited_lock is still 0x5a5a1234U.
 *   6. Parent immediately enters blocking FUTEX_WAIT(&worker_a_tid, tid_a, 0); host
 *      watches `--stall-report` for `ZoneParkedFutexWait`, then writes 'G' to stdin.
 *      Worker A wakes, stores worker_a_ok = 1, prints "WORKER_A_DONE\n", and exits
 *      via raw SYS_exit(0), waking parent's genuinely parked FUTEX_WAIT (returns 0).
 *   7. Parent verifies futex_woken == 1, worker_a_tid == 0, worker_a_ok == 1,
 *      prints "FORK_THREAD_OK\n", and exits 0.
 */

typedef unsigned long u64;
typedef long i64;
typedef unsigned int u32;

#define NR_OPENAT 56
#define NR_MUNMAP 215
#define NR_MMAP 222
#define NR_CLOSE 57
#define NR_PIPE2 59
#define NR_READ 63
#define NR_WRITE 64
#define NR_EXIT 93
#define NR_EXIT_GROUP 94
#define NR_FUTEX 98
#define NR_TGKILL 131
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
#define ESRCH 3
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

static __attribute__((noreturn)) void die(u64 code) {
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

static i64 read_retry(int fd, char *buf, u64 len) {
    i64 r;
    do {
        r = sys3(NR_READ, (u64)fd, (u64)buf, len);
    } while (r == -EINTR);
    return r;
}

static int pipe_ready[2];
static int pipe_b_go[2];
static volatile u32 worker_a_tid = 1;
static volatile u32 worker_b_tid = 1;
static volatile u32 worker_a_ok = 0;
static volatile u32 worker_b_exited = 0;
static volatile u32 inherited_lock = 0;
__attribute__((aligned(16))) static unsigned char worker_a_stack[32768];
__attribute__((aligned(16))) static unsigned char worker_b_stack[32768];

static __attribute__((noreturn, used)) void worker_a_entry(void) {
    __atomic_store_n(&inherited_lock, 0x5a5a1234U, __ATOMIC_RELEASE);
    char ready = 'A';
    if (sys3(NR_WRITE, (u64)pipe_ready[1], (u64)&ready, 1) != 1) {
        sys1(NR_EXIT, 1);
    }
    /* Block on host stdin until host observes parent enrolled in ZoneParkedFutexWait. */
    char go = 0;
    if (read_retry(0, &go, 1) == 1 && go == 'G') {
        __atomic_store_n(&worker_a_ok, 1U, __ATOMIC_RELEASE);
        write_str("WORKER_A_DONE\n", 14);
    }
    sys1(NR_EXIT, 0);
    for (;;) {
        __asm__ volatile("brk #0");
    }
}

static __attribute__((noreturn, used)) void worker_b_entry(void) {
    char ready = 'B';
    if (sys3(NR_WRITE, (u64)pipe_ready[1], (u64)&ready, 1) != 1) {
        sys1(NR_EXIT, 1);
    }
    char go = 0;
    if (read_retry(pipe_b_go[0], &go, 1) == 1 && go == 'B') {
        __atomic_store_n(&worker_b_exited, 1U, __ATOMIC_RELEASE);
    }
    /* Non-last thread's raw SYS_exit(0) during fork lifecycle! */
    sys1(NR_EXIT, 0);
    for (;;) {
        __asm__ volatile("brk #0");
    }
}

static i64 spawn_worker_a(void) {
    u64 flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD
                | CLONE_SYSVSEM | CLONE_CHILD_SETTID | CLONE_CHILD_CLEARTID;
    u64 stack_top = (u64)(worker_a_stack + sizeof(worker_a_stack));
    register u64 x0 __asm__("x0") = flags;
    register u64 x1 __asm__("x1") = stack_top;
    register u64 x2 __asm__("x2") = 0;
    register u64 x3 __asm__("x3") = 0;
    register u64 x4 __asm__("x4") = (u64)&worker_a_tid;
    register u64 x8 __asm__("x8") = NR_CLONE;
    __asm__ volatile(
        "svc #0\n"
        "cbnz x0, 1f\n"
        "mov x29, #0\n"
        "bl worker_a_entry\n"
        "brk #0\n"
        "1:\n"
        : "+r"(x0)
        : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x8)
        : "memory", "x30");
    return (i64)x0;
}

static i64 spawn_worker_b(void) {
    u64 flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD
                | CLONE_SYSVSEM | CLONE_CHILD_SETTID | CLONE_CHILD_CLEARTID;
    u64 stack_top = (u64)(worker_b_stack + sizeof(worker_b_stack));
    register u64 x0 __asm__("x0") = flags;
    register u64 x1 __asm__("x1") = stack_top;
    register u64 x2 __asm__("x2") = 0;
    register u64 x3 __asm__("x3") = 0;
    register u64 x4 __asm__("x4") = (u64)&worker_b_tid;
    register u64 x8 __asm__("x8") = NR_CLONE;
    __asm__ volatile(
        "svc #0\n"
        "cbnz x0, 1f\n"
        "mov x29, #0\n"
        "bl worker_b_entry\n"
        "brk #0\n"
        "1:\n"
        : "+r"(x0)
        : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x8)
        : "memory", "x30");
    return (i64)x0;
}

void _start(void) {
    int p_child_live[2];
    int p_child_exit[2];
    if (sys2(NR_PIPE2, (u64)pipe_ready, 0) != 0
        || sys2(NR_PIPE2, (u64)pipe_b_go, 0) != 0
        || sys2(NR_PIPE2, (u64)p_child_live, 0) != 0
        || sys2(NR_PIPE2, (u64)p_child_exit, 0) != 0)
    {
        die(91);
    }
    i64 parent_pid = sys0(NR_GETPID);
    i64 parent_tid = sys0(NR_GETTID);
    if (parent_pid <= 0 || parent_tid != parent_pid) {
        die(88);
    }

    /* #4182: a read-only MAP_SHARED file uses the host alias arena.
     * Its lifetime must cross fork even after both close and parent unmap. */
    i64 fd = sys4(NR_OPENAT, (u64)-100, (u64)"/shared-page", 0, 0);
    if (fd < 0) {
        die(116);
    }
    i64 view = sys6(NR_MMAP, 0, 4096, 1 /* PROT_READ */, 1 /* MAP_SHARED */, (u64)fd, 0);
    if (view <= 0 || sys1(NR_CLOSE, (u64)fd) != 0
        || *(volatile const u64 *)view != 0xc3a59e370f1e2d4bUL) {
        die(117);
    }

    i64 tid_a = spawn_worker_a();
    i64 tid_b = spawn_worker_b();
    if (tid_a <= 0 || tid_a == parent_tid || tid_b <= 0 || tid_b == parent_tid || tid_a == tid_b) {
        die(92);
    }

    u32 seen_a = 0;
    u32 seen_b = 0;
    for (int i = 0; i < 2; i++) {
        char ch = 0;
        if (read_retry(pipe_ready[0], &ch, 1) != 1) {
            die(93);
        }
        if (ch == 'A') {
            seen_a = 1;
        } else if (ch == 'B') {
            seen_b = 1;
        } else {
            die(93);
        }
    }
    if (!seen_a || !seen_b
        || __atomic_load_n(&worker_a_tid, __ATOMIC_ACQUIRE) != (u32)tid_a
        || __atomic_load_n(&worker_b_tid, __ATOMIC_ACQUIRE) != (u32)tid_b
        || __atomic_load_n(&inherited_lock, __ATOMIC_ACQUIRE) != 0x5a5a1234U)
    {
        die(89);
    }

    /* Release Worker B to perform a raw SYS_exit(0) concurrently with fork! */
    char go_b = 'B';
    if (sys3(NR_WRITE, (u64)pipe_b_go[1], (u64)&go_b, 1) != 1) {
        die(94);
    }

    i64 pid = sys6(NR_CLONE, SIGCHLD, 0, 0, 0, 0, 0);
    if (pid < 0) {
        die(95);
    }
    if (pid == 0) {
        sys1(NR_CLOSE, (u64)p_child_live[0]);
        sys1(NR_CLOSE, (u64)p_child_exit[1]);
        sys1(NR_CLOSE, (u64)pipe_ready[0]);
        sys1(NR_CLOSE, (u64)pipe_ready[1]);
        sys1(NR_CLOSE, (u64)pipe_b_go[0]);
        sys1(NR_CLOSE, (u64)pipe_b_go[1]);

        /* 1. Single-thread identity AND membership: neither parent sibling exists in child. */
        i64 child_pid = sys0(NR_GETPID);
        i64 child_tid = sys0(NR_GETTID);
        i64 child_ppid = sys0(NR_GETPPID);
        if (child_pid <= 0 || child_tid != child_pid || child_pid == parent_pid
            || child_ppid != parent_pid)
        {
            die(101);
        }
        if (sys3(NR_TGKILL, (u64)child_pid, (u64)child_tid, 0) != 0
            || sys3(NR_TGKILL, (u64)child_pid, (u64)tid_a, 0) != -ESRCH
            || sys3(NR_TGKILL, (u64)child_pid, (u64)tid_b, 0) != -ESRCH)
        {
            die(102);
        }

        /* 2. Inherited lock/futex snapshot + private COW isolation. */
        if (__atomic_load_n(&inherited_lock, __ATOMIC_ACQUIRE) != 0x5a5a1234U
            || __atomic_load_n(&worker_a_ok, __ATOMIC_ACQUIRE) != 0U)
        {
            die(103);
        }
        if (sys4(NR_FUTEX, (u64)&inherited_lock, FUTEX_WAIT, 0x99999999UL, 0) != -EAGAIN) {
            die(104);
        }
        __atomic_store_n(&inherited_lock, 0xdead0001U, __ATOMIC_RELEASE);
        if (sys4(NR_FUTEX, (u64)&inherited_lock, FUTEX_WAKE, 1, 0) != 0) {
            die(105);
        }

        /* Stay alive while parent joins Worker B's raw SYS_exit(0). */
        char c = 'C';
        if (sys3(NR_WRITE, (u64)p_child_live[1], (u64)&c, 1) != 1) {
            die(106);
        }
        char e = 0;
        if (read_retry(p_child_exit[0], &e, 1) != 1 || e != 'E') {
            die(107);
        }
        if (*(volatile const u64 *)view != 0xc3a59e370f1e2d4bUL) {
            die(118);
        }
        write_str("FORK_CHILD\n", 11);
        die(37);
    }

    sys1(NR_CLOSE, (u64)p_child_live[1]);
    sys1(NR_CLOSE, (u64)p_child_exit[0]);

    /* Wait for forked child to confirm it is live. */
    char c_live = 0;
    if (read_retry(p_child_live[0], &c_live, 1) != 1 || c_live != 'C') {
        die(96);
    }

    /* Join Worker B's raw SYS_exit(0) while forked child and Worker A are both live. */
    for (;;) {
        u32 cur = __atomic_load_n(&worker_b_tid, __ATOMIC_ACQUIRE);
        if (cur == 0) {
            break;
        }
        i64 r = sys4(NR_FUTEX, (u64)&worker_b_tid, FUTEX_WAIT, cur, 0);
        if (r != 0 && r != -EAGAIN && r != -EINTR) {
            die(97);
        }
    }
    if (__atomic_load_n(&worker_b_exited, __ATOMIC_ACQUIRE) != 1U) {
        die(98);
    }

    if (sys2(NR_MUNMAP, (u64)view, 4096) != 0) {
        die(119);
    }
    /* Now let forked child exit 37 and reap it. */
    char e_go = 'E';
    if (sys3(NR_WRITE, (u64)p_child_exit[1], (u64)&e_go, 1) != 1) {
        die(99);
    }
    sys1(NR_CLOSE, (u64)p_child_live[0]);
    sys1(NR_CLOSE, (u64)p_child_exit[1]);

    u32 status = 0;
    i64 waited;
    do {
        waited = sys4(NR_WAIT4, (u64)pid, (u64)&status, 0, 0);
    } while (waited == -EINTR);
    if (waited != pid || (status & 0x7fU) != 0 || ((status >> 8) & 0xffU) != 37U) {
        die(100);
    }
    if (__atomic_load_n(&inherited_lock, __ATOMIC_ACQUIRE) != 0x5a5a1234U) {
        die(108);
    }

    /* Join Worker A deterministically: park in FUTEX_WAIT(&worker_a_tid, tid_a);
     * host observes ZoneParkedFutexWait in --stall-report before releasing stdin. */
    u32 futex_woken = 0;
    for (;;) {
        u32 cur = __atomic_load_n(&worker_a_tid, __ATOMIC_ACQUIRE);
        if (cur == 0) {
            break;
        }
        i64 r = sys4(NR_FUTEX, (u64)&worker_a_tid, FUTEX_WAIT, cur, 0);
        if (r == 0) {
            futex_woken = 1;
        } else if (r != -EAGAIN && r != -EINTR) {
            die(109);
        }
    }
    if (futex_woken != 1U || __atomic_load_n(&worker_a_ok, __ATOMIC_ACQUIRE) != 1U) {
        die(110);
    }
    write_str("FORK_THREAD_OK\n", 15);
    die(0);
}
