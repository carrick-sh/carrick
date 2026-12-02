/*
 * Production KVM + native Linux witness for HostObjectWriteCrossing restart.
 * Expects fd 10 to refer to a connected, buffer-full blocking stream socket:
 * - On native Linux: inherited on fd 10 by the test harness.
 * - On production KVM: admitted in CPL0 fd_map as HostObjectBinding::from_host_fd(3)
 *   aliasing the root host task's connected socket fd 3, so write(10, ...) emits
 *   HostObjectWriteCrossing::NUMBER.
 *
 * 1. Install a SIGTERM handler (with SA_RESTART by default, or without under
 *    -DNO_SA_RESTART) that writes "T\n" to stdout.
 * 2. Write "R\n" to stdout and issue a blocking write(10, payload_buf, 4096)
 *    filled with 'W'.
 * 3. Under SA_RESTART, expect write > 0, write "D\n", exit 0.
 *    Under -DNO_SA_RESTART, expect write == -EINTR (-4), write "E\n", exit 0.
 */

static long sc3(long n, long a1, long a2, long a3) {
    long ret;
    __asm__ volatile(
        "syscall"
        : "=a"(ret)
        : "a"(n), "D"(a1), "S"(a2), "d"(a3)
        : "rcx", "r11", "memory");
    return ret;
}

static long sc4(long n, long a1, long a2, long a3, long a4) {
    register long r10 __asm__("r10") = a4;
    long ret;
    __asm__ volatile(
        "syscall"
        : "=a"(ret)
        : "a"(n), "D"(a1), "S"(a2), "d"(a3), "r"(r10)
        : "rcx", "r11", "memory");
    return ret;
}

struct k_sigaction {
    void (*handler)(int);
    unsigned long flags;
    void (*restorer)(void);
    unsigned long mask;
};

static unsigned char payload_buf[4096];

void restorer(void);
__asm__(
    ".globl restorer\n"
    "restorer:\n"
    "  mov $15, %eax\n"
    "  syscall\n"
);

static void on_term(int sig) {
    (void)sig;
    sc3(1, 1, (long)"T\n", 2);
}

__attribute__((used)) static void start_c(void) {
    for (int i = 0; i < 4096; i++) {
        payload_buf[i] = 'W';
    }

#ifdef NO_SA_RESTART
    unsigned long flags = 0x04000000UL; /* SA_RESTORER */
#else
    unsigned long flags = 0x14000000UL; /* SA_RESTORER | SA_RESTART */
#endif
    struct k_sigaction action = {on_term, flags, restorer, 0};
    if (sc4(13, 15, (long)&action, 0, 8) != 0) {
        sc3(231, 61, 0, 0);
    }

    if (sc3(1, 1, (long)"R\n", 2) != 2) {
        sc3(231, 69, 0, 0);
    }

    long res = sc3(1, 10, (long)payload_buf, sizeof(payload_buf));
#ifdef NO_SA_RESTART
    if (res != -4) { /* -EINTR */
        sc3(231, (res < 0 && res > -128) ? (100 - res) : 72, 0, 0);
    }
    if (sc3(1, 1, (long)"E\n", 2) != 2) {
        sc3(231, 73, 0, 0);
    }
#else
    if (res <= 0) {
        sc3(231, (res < 0 && res > -128) ? (100 - res) : 71, 0, 0);
    }
    if (sc3(1, 1, (long)"D\n", 2) != 2) {
        sc3(231, 74, 0, 0);
    }
#endif
    sc3(231, 0, 0, 0);
}

__asm__(
    ".globl _start\n"
    "_start:\n"
    "  and $-16, %rsp\n"
    "  call start_c\n"
    "  hlt\n"
);
