/*
 * Minimal static x86_64 guest witness for physical idle-peer arm/probe:
 * 1. Warms stack and readiness crossing with non-blocking poll(fd=0, POLLIN, 0).
 * 2. Writes "R\n" to fd 1 (stdout), publishing CPL0's cross-CPU control poke.
 * 3. Blocks in poll(fd=0, POLLIN, timeout=-1), crossing to CarrierWaitService
 *    via CPL0's ReadinessCrossing on HostObjectBinding::STDIN.
 * 4. Verifies poll returned 1 with POLLIN set, writes "D\n" to fd 1, exits 0.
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

struct guest_pollfd {
    int fd;
    short events;
    short revents;
};

__attribute__((used)) static void start_c(void) {
    struct guest_pollfd pfd = {0, 1 /* POLLIN */, 0};
    if (sc3(7 /* SYS_poll */, (long)&pfd, 1, 0) != 0) {
        sc3(231, 60, 0, 0);
    }
    if (sc3(1, 1, (long)"R\n", 2) != 2) {
        sc3(231, 61, 0, 0);
    }
    long ready = sc3(7 /* SYS_poll */, (long)&pfd, 1, -1);
    if (ready != 1 || (pfd.revents & 1) == 0) {
        sc3(231, (ready < 0 && ready > -128) ? (100 - ready) : 62, 0, 0);
    }
    if (sc3(1, 1, (long)"D\n", 2) != 2) {
        sc3(231, 63, 0, 0);
    }
    sc3(231, 0, 0, 0);
}

__asm__(
    ".globl _start\n"
    "_start:\n"
    "  and $-16, %rsp\n"
    "  call start_c\n"
    "  hlt\n"
);
