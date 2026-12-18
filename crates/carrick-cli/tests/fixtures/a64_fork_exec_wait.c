/*
 * Two-live-process soft AArch64 fork + child execve + wait4 + SIGCHLD witness
 * (#4102 L6a-2 slice 3, addressing #4145 Round-2 P0-10).
 *
 * Verifies deterministically (ZERO sleeps, ZERO sched_yield):
 *   1. Installs SIGCHLD handler with SA_RESTORER and counts deliveries.
 *   2. Child 1 (exit-before-wait + exec): forks, keeps p_exit[1] open across
 *      execve("/vfork_exec_helper", [helper, parent_pid]), which exercises
 *      AARCH64_STAGE1_TABLES_ALIAS_BASE (mmap/mprotect/munmap/brk), isolated
 *      getpid() != parent_pid, CLOCK_REALTIME, and uname(), then prints
 *      "VFORK_EXEC_OK\n" and exits 55. Parent waits for EOF on p_exit[0],
 *      reaps 55, and checks sigchld_count == 1.
 *   3. Child 2 (host-observed wait-before-exit + exec): forks, signals readiness
 *      on p2_ready[1], and blocks reading 'G' from an in-zone relay pipe fed by a
 *      root sibling thread that reads the host's 'G' from stdin (fd 0). Parent
 *      checks wait4(pid2, WNOHANG) == 0 and parks in blocking wait4(pid2); host
 *      observes `ZoneParkedChildWait` in `--stall-report` before writing 'G',
 *      so Child 2 execs and exits 55 only after parent's wait4 is enrolled.
 *      Parent reaps 55, checks sigchld_count == 2, prints "PARENT_EXEC_OK\n", exits 0.
 */

typedef unsigned long u64;
typedef long i64;
typedef unsigned int u32;

#define NR_CLOSE 57
#define NR_PIPE2 59
#define NR_READ 63
#define NR_WRITE 64
#define NR_EXIT_GROUP 94
#define NR_RT_SIGACTION 134
#define NR_GETPID 172
#define NR_CLONE 220
#define NR_EXECVE 221
#define NR_WAIT4 260
#define SIGCHLD 17
#define SA_RESTORER 0x04000000UL
#define WNOHANG 1
#define EINTR 4

struct kernel_sigaction {
    u64 sa_handler;
    u64 sa_flags;
    u64 sa_restorer;
    u64 sa_mask;
};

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

static void format_u64(u64 v, char *out) {
    char tmp[32];
    u64 n = 0;
    if (v == 0) {
        out[0] = '0';
        out[1] = '\0';
        return;
    }
    while (v > 0) {
        tmp[n++] = (char)('0' + (v % 10));
        v /= 10;
    }
    for (u64 i = 0; i < n; i++) {
        out[i] = tmp[n - 1 - i];
    }
    out[n] = '\0';
}

/* Child 2's release gate. A forked child's blocking read of the CLI's stdin
 * is unrouted on soft A64 today (counted ENOSYS read, hosted run 49991533191;
 * follow-up issue), so a root sibling thread reads the host's 'G' from stdin
 * (a root member's host read is served) and relays it on an in-zone pipe
 * that Child 2 blocks on. The host still writes 'G' only after it observes the
 * root thread parked in wait4, so the wait-before-exit order is unchanged. */
#define NR_EXIT 93
#define RELAY_CLONE_FLAGS 0x50f00UL /* VM|FS|FILES|SIGHAND|THREAD|SYSVSEM */
static volatile int relay_wr = -1;
__attribute__((aligned(16), used)) static unsigned char relay_stack[65536];

static __attribute__((noreturn, used)) void relay_entry(void) {
    char g = 0;
    if (read_retry(0, &g, 1) != 1 || g != 'G') {
        die(122);
    }
    if (sys3(NR_WRITE, (u64)relay_wr, (u64)&g, 1) != 1) {
        die(123);
    }
    sys1(NR_EXIT, 0);
    for (;;) {
        __asm__ volatile("brk #0");
    }
}

static i64 spawn_relay_thread(void) {
    register u64 x0 __asm__("x0") = RELAY_CLONE_FLAGS;
    register u64 x1 __asm__("x1") = (u64)(relay_stack + sizeof(relay_stack));
    register u64 x2 __asm__("x2") = 0;
    register u64 x3 __asm__("x3") = 0;
    register u64 x4 __asm__("x4") = 0;
    register u64 x8 __asm__("x8") = NR_CLONE;
    __asm__ volatile(
        "svc #0\n"
        "cbnz x0, 1f\n"
        "mov x29, #0\n"
        "bl relay_entry\n"
        "brk #0\n"
        "1:\n"
        : "+r"(x0)
        : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x8)
        : "memory", "x30");
    return (i64)x0;
}

static volatile u32 sigchld_count = 0;

static void sigchld_handler(int sig) {
    if (sig == SIGCHLD) {
        u32 cur = __atomic_load_n(&sigchld_count, __ATOMIC_RELAXED);
        __atomic_store_n(&sigchld_count, cur + 1U, __ATOMIC_RELEASE);
    }
}

extern void sigchld_restorer(void);
__asm__(
    ".global sigchld_restorer\n"
    "sigchld_restorer:\n"
    "  mov x8, #139\n"
    "  svc #0\n"
    "  brk #0\n"
);

static char parent_pid_str[32];

static __attribute__((noreturn)) void exec_helper(void) {
    static const char path[] = "/vfork_exec_helper";
    const char *argv[3] = { path, parent_pid_str, (const char *)0 };
    const char *envp[1] = { (const char *)0 };
    sys3(NR_EXECVE, (u64)path, (u64)argv, (u64)envp);
    die(92);
}

void _start(void) {
    i64 parent_pid = sys0(NR_GETPID);
    if (parent_pid <= 0) {
        die(88);
    }
    format_u64((u64)parent_pid, parent_pid_str);

    struct kernel_sigaction act;
    act.sa_handler = (u64)&sigchld_handler;
    act.sa_flags = SA_RESTORER;
    act.sa_restorer = (u64)&sigchld_restorer;
    act.sa_mask = 0;
    if (sys4(NR_RT_SIGACTION, SIGCHLD, (u64)&act, 0, 8) != 0) {
        die(89);
    }

    /* --- Child 1: exit-before-wait + exec + SIGCHLD --- */
    int p_exit[2];
    if (sys2(NR_PIPE2, (u64)p_exit, 0) != 0) {
        die(91);
    }
    i64 pid1 = sys5(NR_CLONE, SIGCHLD, 0, 0, 0, 0);
    if (pid1 < 0) {
        die(93);
    }
    if (pid1 == 0) {
        sys1(NR_CLOSE, (u64)p_exit[0]);
        /* Keep p_exit[1] open across execve; kernel closes it when helper exits. */
        exec_helper();
    }
    sys1(NR_CLOSE, (u64)p_exit[1]);
    char eof = 0;
    if (read_retry(p_exit[0], &eof, 1) != 0) {
        die(94);
    }
    sys1(NR_CLOSE, (u64)p_exit[0]);

    u32 status1 = 0;
    i64 waited1;
    do {
        waited1 = sys4(NR_WAIT4, (u64)pid1, (u64)&status1, 0, 0);
    } while (waited1 == -EINTR);
    if (waited1 != pid1 || (status1 & 0x7fU) != 0 || ((status1 >> 8) & 0xffU) != 55U) {
        die(95);
    }
    sys0(NR_GETPID);
    if (__atomic_load_n(&sigchld_count, __ATOMIC_ACQUIRE) != 1U) {
        die(96);
    }

    /* --- Child 2: deterministic host-observed wait-before-exit + exec + SIGCHLD --- */
    int p2_ready[2];
    if (sys2(NR_PIPE2, (u64)p2_ready, 0) != 0) {
        die(97);
    }
    int relay[2];
    if (sys2(NR_PIPE2, (u64)relay, 0) != 0) {
        die(120);
    }
    relay_wr = relay[1];
    if (spawn_relay_thread() <= 0) {
        die(121);
    }
    i64 pid2 = sys5(NR_CLONE, SIGCHLD, 0, 0, 0, 0);
    if (pid2 < 0) {
        die(98);
    }
    if (pid2 == 0) {
        sys1(NR_CLOSE, (u64)p2_ready[0]);
        char r = '2';
        if (sys3(NR_WRITE, (u64)p2_ready[1], (u64)&r, 1) != 1) {
            die(99);
        }
        sys1(NR_CLOSE, (u64)p2_ready[1]);
        sys1(NR_CLOSE, (u64)relay[1]);
        /* Block until the root's relay thread forwards the host's 'G'. */
        char g = 0;
        if (read_retry(relay[0], &g, 1) != 1 || g != 'G') {
            die(100);
        }
        exec_helper();
    }
    sys1(NR_CLOSE, (u64)relay[0]);
    sys1(NR_CLOSE, (u64)p2_ready[1]);
    char r2 = 0;
    if (read_retry(p2_ready[0], &r2, 1) != 1 || r2 != '2') {
        die(101);
    }
    sys1(NR_CLOSE, (u64)p2_ready[0]);
    u32 status2 = 0;
    if (sys4(NR_WAIT4, (u64)pid2, (u64)&status2, WNOHANG, 0) != 0) {
        die(102);
    }

    i64 waited2;
    do {
        waited2 = sys4(NR_WAIT4, (u64)pid2, (u64)&status2, 0, 0);
    } while (waited2 == -EINTR);
    if (waited2 != pid2 || (status2 & 0x7fU) != 0 || ((status2 >> 8) & 0xffU) != 55U) {
        die(103);
    }
    sys0(NR_GETPID);
    if (__atomic_load_n(&sigchld_count, __ATOMIC_ACQUIRE) != 2U) {
        die(104);
    }

    write_str("PARENT_EXEC_OK\n", 15);
    die(0);
}
