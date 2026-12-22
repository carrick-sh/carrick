/*
 * #4386: a process exits while a relative forks. An exit changes the process
 * tree around it: its parent (which reaps it at once if it ignores SIGCHLD),
 * its children, and the process that adopts them. A fork by any of those
 * must not end the run, or change what the exit does.
 *
 * One case per build, chosen with -D:
 *
 *   AUTOREAP     the parent ignores SIGCHLD and forks again without waiting,
 *                so each child exits beside its parent's next fork. MIB
 *                megabytes of touched memory make each fork take longer.
 *   SUBSHELL     `( ( cmd; cmd; cmd ) & )`: the middle process exits while
 *                its own child forks three times.
 *   KILLED       as SUBSHELL, but the middle process dies of SIGKILL.
 *   FIRST_EXITS  the first process of the container exits while its
 *                CHILDREN children fork in a loop. They die with it
 *                (pid_namespaces(7)), or are left to the caller to end when
 *                it runs natively: they end on their own after a bound.
 *
 * Each prints `ok` and exits 0. Any other status names the check that
 * failed. No sleeps and no polling: rounds only repeat the overlap.
 *
 * Raw syscalls, no libc: the same source builds for aarch64 (soft CPU) and
 * x86_64 (KVM, and natively as the oracle). Written against the fork(2),
 * sigaction(2), wait4(2), pipe(2), kill(2), mmap(2) and pid_namespaces(7)
 * man pages only.
 */
typedef unsigned long u64;
typedef long i64;

#define SIGKILL 9
#define SIGCHLD 17
#define WNOHANG 1
#define PROT_READ_WRITE 3
#define MAP_PRIVATE_ANONYMOUS 0x22

#if defined(__aarch64__)
#define NR_CLOSE 57
#define NR_PIPE2 59
#define NR_READ 63
#define NR_WRITE 64
#define NR_EXIT_GROUP 94
#define NR_KILL 129
#define NR_RT_SIGACTION 134
#define NR_CLONE 220
#define NR_MMAP 222
#define NR_WAIT4 260
static i64 sc6(u64 nr, u64 a0, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5) {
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
static i64 sys_fork(void) { return sc6(NR_CLONE, SIGCHLD, 0, 0, 0, 0, 0); }
__asm__(".globl _start\n_start:\n\tbl start\n");
#elif defined(__x86_64__)
#define NR_READ 0
#define NR_WRITE 1
#define NR_CLOSE 3
#define NR_MMAP 9
#define NR_RT_SIGACTION 13
#define NR_FORK 57
#define NR_WAIT4 61
#define NR_KILL 62
#define NR_EXIT_GROUP 231
#define NR_PIPE2 293
static i64 sc6(u64 nr, u64 a0, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5) {
    register u64 r10 __asm__("r10") = a3;
    register u64 r8 __asm__("r8") = a4;
    register u64 r9 __asm__("r9") = a5;
    i64 ret;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(nr), "D"(a0), "S"(a1), "d"(a2), "r"(r10), "r"(r8), "r"(r9)
                     : "rcx", "r11", "memory");
    return ret;
}
static i64 sys_fork(void) { return sc6(NR_FORK, 0, 0, 0, 0, 0, 0); }
__asm__(".globl _start\n_start:\n\tcall start\n");
#else
#error "unsupported ISA"
#endif

__attribute__((noreturn)) static void leave(int status) {
    for (;;) sc6(NR_EXIT_GROUP, (u64)status, 0, 0, 0, 0, 0);
}
static i64 wait4(i64 pid, int *status, int options) {
    return sc6(NR_WAIT4, (u64)pid, (u64)status, (u64)options, 0, 0, 0);
}
__attribute__((unused)) static int open_pipe(int *ends) {
    return (int)sc6(NR_PIPE2, (u64)ends, 0, 0, 0, 0, 0);
}
__attribute__((unused)) static void close(int fd) { sc6(NR_CLOSE, (u64)fd, 0, 0, 0, 0, 0); }
/* Fork a child that exits at once, and reap it. */
__attribute__((unused)) static void fork_and_reap(void) {
    i64 child = sys_fork();
    if (child == 0) leave(0);
    if (child < 0) leave(20);
    if (wait4(child, 0, 0) != child) leave(21);
}

#if defined(AUTOREAP)
static void run(void) {
    struct {
        u64 handler, flags, rest[2];
    } ignore = {1 /* SIG_IGN */, 0, {0, 0}};
    if (sc6(NR_RT_SIGACTION, SIGCHLD, (u64)&ignore, 0, 8, 0, 0)) leave(30);
    u64 size = (u64)MIB << 20;
    volatile char *memory = (volatile char *)sc6(NR_MMAP, 0, size, PROT_READ_WRITE,
                                                 MAP_PRIVATE_ANONYMOUS, (u64)-1, 0);
    if ((i64)memory < 0) leave(31);
    for (u64 at = 0; at < size; at += 4096) memory[at] = 1;
    for (int i = 0; i < ROUNDS; i++) {
        i64 child = sys_fork();
        if (child == 0) leave(0);
        if (child < 0) leave(32);
        memory[((u64)i * 4096) % size] = 2;
    }
    /* Every child is gone, and none was left to reap: ECHILD. */
    if (wait4(-1, 0, 0) != -10) leave(33);
}
#elif defined(SUBSHELL)
static void run(void) {
    for (int i = 0; i < ROUNDS; i++) {
        i64 middle = sys_fork();
        if (middle < 0) leave(40);
        if (middle == 0) {
            i64 inner = sys_fork();
            if (inner < 0) leave(41);
            if (inner == 0)
                for (int k = 0; k < 3; k++) fork_and_reap();
            leave(inner == 0 ? 0 : 7);
        }
        int status = 0;
        if (wait4(middle, &status, 0) != middle) leave(42);
        if (status != 7 << 8) leave(43);
    }
}
#elif defined(KILLED)
static void run(void) {
    for (int i = 0; i < ROUNDS; i++) {
        int forking[2], never[2];
        char byte;
        if (open_pipe(forking) || open_pipe(never)) leave(50);
        i64 middle = sys_fork();
        if (middle < 0) leave(51);
        if (middle == 0) {
            i64 inner = sys_fork();
            if (inner < 0) leave(52);
            if (inner == 0) {
                sc6(NR_WRITE, (u64)forking[1], (u64) "x", 1, 0, 0, 0);
                for (int k = 0; k < 4; k++) fork_and_reap();
                leave(0);
            }
            sc6(NR_READ, (u64)never[0], (u64)&byte, 1, 0, 0, 0);
            leave(53);
        }
        if (sc6(NR_READ, (u64)forking[0], (u64)&byte, 1, 0, 0, 0) != 1) leave(54);
        if (sc6(NR_KILL, (u64)middle, SIGKILL, 0, 0, 0, 0)) leave(55);
        int status = 0;
        if (wait4(middle, &status, 0) != middle) leave(56);
        if (status != SIGKILL) leave(57);
        for (int end = 0; end < 2; end++) {
            close(forking[end]);
            close(never[end]);
        }
        while (wait4(-1, 0, WNOHANG) > 0) {}
    }
}
#elif defined(FIRST_EXITS)
static void run(void) {
    int ready[2];
    char byte;
    if (open_pipe(ready)) leave(60);
    for (int i = 0; i < CHILDREN; i++) {
        i64 child = sys_fork();
        if (child < 0) leave(61);
        if (child == 0) {
            /* The caller waits for stdout and stderr to close. */
            close(1);
            close(2);
            for (int k = 0; k < 100; k++) {
                fork_and_reap();
                if (k == 1) sc6(NR_WRITE, (u64)ready[1], (u64) "x", 1, 0, 0, 0);
            }
            leave(0);
        }
    }
    for (int i = 0; i < CHILDREN; i++)
        if (sc6(NR_READ, (u64)ready[0], (u64)&byte, 1, 0, 0, 0) != 1) leave(62);
}
#else
#error "choose a case"
#endif

__attribute__((noreturn, used)) void start(void) {
    run();
    if (sc6(NR_WRITE, 1, (u64) "ok\n", 3, 0, 0, 0) != 3) leave(9);
    leave(0);
}
