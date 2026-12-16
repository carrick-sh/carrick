/*
 * Two-live-process + live sibling thread soft AArch64 witness (#4102 L6a-2 PR 3).
 *
 * Protocol (100% deterministic via pipes + futex, zero sleeps):
 *   1. Root creates pipe_ready and pipe_go, spawns a live CLONE_THREAD sibling
 *      worker with CLONE_CHILD_CLEARTID.
 *   2. Worker signals readiness by writing 'W' to pipe_ready[1], then blocks
 *      in read(pipe_go[0], &ch, 1).
 *   3. Root reads 'W' from pipe_ready[0] (guaranteeing sibling worker is live),
 *      then forks a child process via clone(SIGCHLD, 0, 0, 0, 0).
 *   4. Forked child closes its inherited pipe fds, prints "FORK_CHILD\n", and
 *      exits 37 via exit_group(37) (must NOT disturb the parent's sibling!).
 *   5. Parent reaps child via wait4(pid, &status, 0, 0), verifies exit 37,
 *      writes 'G' to pipe_go[1] to wake sibling worker, joins worker via
 *      FUTEX_WAIT on worker_tid == 0, verifies worker_ok == 1, prints
 *      "FORK_THREAD_OK\n", and exits 0.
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
#define NR_CLONE 220
#define NR_WAIT4 260

#define SIGCHLD 17
#define CLONE_VM 0x00000100UL
#define CLONE_FS 0x00000200UL
#define CLONE_FILES 0x00000400UL
#define CLONE_SIGHAND 0x00000800UL
#define CLONE_THREAD 0x00010000UL
#define CLONE_CHILD_CLEARTID 0x00200000UL
#define CLONE_CHILD_SETTID 0x01000000UL

#define FUTEX_WAIT 0UL
#define EINTR 4
#define EAGAIN 11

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

static int pipe_ready[2];
static int pipe_go[2];
static volatile u32 worker_tid = 1;
static volatile u32 worker_ok = 0;
__attribute__((aligned(16))) static unsigned char worker_stack[32768];

static __attribute__((noreturn, used)) void worker_entry(void) {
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
                | CLONE_CHILD_CLEARTID | CLONE_CHILD_SETTID;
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
    i64 tid = spawn_worker();
    if (tid <= 0) {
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

    // Sibling thread is now live and blocked in pipe_go[0]; fork a child process.
    i64 pid = sys5(NR_CLONE, SIGCHLD, 0, 0, 0, 0);
    if (pid < 0) {
        die(94);
    }
    if (pid == 0) {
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
        die(96);
    }

    // Wake live sibling worker and join it via FUTEX_WAIT on clear_child_tid.
    char go = 'G';
    if (sys3(NR_WRITE, (u64)pipe_go[1], (u64)&go, 1) != 1) {
        die(97);
    }
    for (;;) {
        u32 cur = __atomic_load_n(&worker_tid, __ATOMIC_ACQUIRE);
        if (cur == 0) {
            break;
        }
        i64 r = sys4(NR_FUTEX, (u64)&worker_tid, FUTEX_WAIT, cur, 0);
        if (r < 0 && r != -EAGAIN && r != -EINTR) {
            die(98);
        }
    }
    if (__atomic_load_n(&worker_ok, __ATOMIC_ACQUIRE) != 1U) {
        die(99);
    }
    write_str("FORK_THREAD_OK\n", 15);
    die(0);
}
