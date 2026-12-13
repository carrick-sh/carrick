/* L4a W3: a host SIGTERM must reach the armed entry before this EL0 spin. */
typedef unsigned long u64;
typedef long i64;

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

static __attribute__((noreturn)) void exit_group(int code) {
    (void)sys1(94, (u64)code);
    __asm__ volatile("brk #0");
    __builtin_unreachable();
}

static __attribute__((noreturn)) void handler(int signal) {
    if (signal != 15) {
        exit_group(93);
    }
    (void)sys3(64, 1, (u64)"T\n", 2);
    exit_group(0);
}

static void restorer(void) {
    (void)sys1(139, 0); /* rt_sigreturn */
    exit_group(94);
}

struct kernel_sigaction {
    void (*handler)(int);
    u64 flags;
    void (*restorer)(void);
    u64 mask;
};

void _start(void) {
    static const struct kernel_sigaction action = {
        handler, 0x04000000UL, restorer, 0 /* SA_RESTORER */
    };
    if (sys4(134, 15, (u64)&action, 0, 8) != 0) {
        exit_group(91);
    }
    if (sys3(64, 1, (u64)"R\n", 2) != 2) {
        exit_group(92);
    }
    /* No guest crossing follows the readiness write until this bound ends. */
    for (volatile u64 remaining = 400000000UL; remaining != 0; --remaining) {
        __asm__ volatile("" ::: "memory");
    }
    exit_group(42);
}
