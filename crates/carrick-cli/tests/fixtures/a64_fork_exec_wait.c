/*
 * Two-live-process soft AArch64 fork + child execve + wait4 + SIGCHLD witness (#4102, #4145 P0-9).
 *
 * Verifies deterministically (zero sleeps, pipe-synchronized):
 *   1. Installs a SIGCHLD handler via rt_sigaction(SIGCHLD) with SA_RESTORER
 *      and counts SIGCHLD deliveries.
 *   2. Child 1 (exit-before-wait + exec): forks, leaves p_exit[1] open across
 *      execve("/exec_helper"), helper prints "EXEC_HELPER\n" and exits 55;
 *      parent waits for EOF on p_exit[0] (guaranteeing exit before wait4),
 *      reaps exit 55 via wait4, and ensures SIGCHLD delivered (count == 1).
 *   3. Child 2 (wait-before-exit + exec): forks, blocks reading 'G' from
 *      p2_go[0], yields, then calls execve("/exec_helper"); parent writes 'G'
 *      and immediately parks in blocking wait4 before child 2 execs and exits
 *      55, then ensures second SIGCHLD delivered (count == 2).
 *   4. Prints "PARENT_EXEC_OK\n" and exits 0.
 */

typedef unsigned long u64;
typedef long i64;
typedef unsigned int u32;

#define NR_CLOSE 57
#define NR_PIPE2 59
#define NR_READ 63
#define NR_WRITE 64
#define NR_EXIT_GROUP 94
#define NR_SCHED_YIELD 124
#define NR_RT_SIGACTION 134
#define NR_RT_SIGRETURN 139
#define NR_GETPID 172
#define NR_CLONE 220
#define NR_EXECVE 221
#define NR_WAIT4 260
#define SIGCHLD 17
#define SA_RESTORER 0x04000000UL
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

static void exec_helper(void) {
    static const char path[] = "/exec_helper";
    const char *argv[2] = { path, (const char *)0 };
    const char *envp[1] = { (const char *)0 };
    sys3(NR_EXECVE, (u64)path, (u64)argv, (u64)envp);
    die(92);
}

void _start(void) {
    struct kernel_sigaction act;
    act.sa_handler = (u64)&sigchld_handler;
    act.sa_flags = SA_RESTORER;
    act.sa_restorer = (u64)&sigchld_restorer;
    act.sa_mask = 0;
    if (sys4(NR_RT_SIGACTION, SIGCHLD, (u64)&act, 0, 8) != 0) {
        die(89);
    }

    // --- Child 1: exit-before-wait + exec + SIGCHLD ---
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
        // Keep p_exit[1] open across execve("/exec_helper"); kernel closes it on helper exit.
        exec_helper();
    }
    sys1(NR_CLOSE, (u64)p_exit[1]);
    char eof = 0;
    i64 r;
    do {
        r = sys3(NR_READ, (u64)p_exit[0], (u64)&eof, 1);
    } while (r == -EINTR);
    if (r != 0) {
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
    // Cross one ring syscall boundary so any pending SIGCHLD is delivered before child 2.
    sys0(NR_GETPID);
    if (__atomic_load_n(&sigchld_count, __ATOMIC_ACQUIRE) != 1U) {
        die(96);
    }

    // --- Child 2: wait-before-exit + exec + SIGCHLD ---
    int p2_go[2];
    if (sys2(NR_PIPE2, (u64)p2_go, 0) != 0) {
        die(97);
    }
    i64 pid2 = sys5(NR_CLONE, SIGCHLD, 0, 0, 0, 0);
    if (pid2 < 0) {
        die(98);
    }
    if (pid2 == 0) {
        sys1(NR_CLOSE, (u64)p2_go[1]);
        char g = 0;
        do {
            r = sys3(NR_READ, (u64)p2_go[0], (u64)&g, 1);
        } while (r == -EINTR);
        if (r != 1 || g != 'G') {
            die(99);
        }
        sys1(NR_CLOSE, (u64)p2_go[0]);
        for (int i = 0; i < 8; i++) {
            sys0(NR_SCHED_YIELD);
        }
        exec_helper();
    }
    sys1(NR_CLOSE, (u64)p2_go[0]);
    char go = 'G';
    if (sys3(NR_WRITE, (u64)p2_go[1], (u64)&go, 1) != 1) {
        die(100);
    }
    sys1(NR_CLOSE, (u64)p2_go[1]);

    u32 status2 = 0;
    i64 waited2;
    do {
        waited2 = sys4(NR_WAIT4, (u64)pid2, (u64)&status2, 0, 0);
    } while (waited2 == -EINTR);
    if (waited2 != pid2 || (status2 & 0x7fU) != 0 || ((status2 >> 8) & 0xffU) != 55U) {
        die(101);
    }
    sys0(NR_GETPID);
    if (__atomic_load_n(&sigchld_count, __ATOMIC_ACQUIRE) != 2U) {
        die(102);
    }

    write_str("PARENT_EXEC_OK\n", 15);
    die(0);
}
