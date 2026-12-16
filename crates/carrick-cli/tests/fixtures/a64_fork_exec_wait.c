/*
 * Two-live-process soft AArch64 fork + child execve + wait4 witness (#4102 L6a-2 PR 3).
 *
 * Parent forks a child; child calls execve("/exec_helper", argv, envp) through
 * ServiceOperation::Exec + ops 11-12; /exec_helper prints "EXEC_HELPER\n" and
 * exits 55; parent waits via wait4 and prints "PARENT_EXEC_OK\n", exiting 0.
 */

typedef unsigned long u64;
typedef long i64;
typedef unsigned int u32;

#define NR_WRITE 64
#define NR_EXIT_GROUP 94
#define NR_CLONE 220
#define NR_EXECVE 221
#define NR_WAIT4 260
#define SIGCHLD 17
#define EINTR 4

static inline i64 sys1(u64 nr, u64 a0) {
    register u64 x8 __asm__("x8") = nr;
    register i64 x0 __asm__("x0") = (i64)a0;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8) : "memory");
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

void _start(void) {
    i64 pid = sys5(NR_CLONE, SIGCHLD, 0, 0, 0, 0);
    if (pid < 0) {
        die(91);
    }
    if (pid == 0) {
        static const char path[] = "/exec_helper";
        const char *argv[2] = { path, (const char *)0 };
        const char *envp[1] = { (const char *)0 };
        sys3(NR_EXECVE, (u64)path, (u64)argv, (u64)envp);
        die(92);
    }

    u32 status = 0;
    i64 waited;
    do {
        waited = sys4(NR_WAIT4, (u64)pid, (u64)&status, 0, 0);
    } while (waited == -EINTR);
    if (waited != pid) {
        die(94);
    }
    if ((status & 0x7fU) != 0 || ((status >> 8) & 0xffU) != 55U) {
        die(95);
    }
    write_str("PARENT_EXEC_OK\n", 15);
    die(0);
}
