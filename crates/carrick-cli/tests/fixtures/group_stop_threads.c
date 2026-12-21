/*
 * Multi-threaded group stop, waitid/wait4, continue, and SIGKILL-while-stopped
 * witness (#3948 L7b.3b, #4261).
 *
 * Freestanding (no libc, no sleeps, no MAP_SHARED futex, no /proc): runs on
 * both x86_64 KVM and soft A64.
 */

typedef unsigned long u64;
typedef long i64;
typedef unsigned int u32;
typedef int i32;

#if defined(__x86_64__)
#define NR_READ 0L
#define NR_WRITE 1L
#define NR_CLOSE 3L
#define NR_MMAP 9L
#define NR_CLONE 56L
#define NR_EXECVE 59L
#define NR_EXIT 60L
#define NR_WAIT4 61L
#define NR_KILL 62L
#define NR_EXIT_GROUP 231L
#define NR_WAITID 247L
#define NR_PPOLL 271L
#define NR_PIPE2 293L

static inline i64 sc(i64 n, i64 a, i64 b, i64 c, i64 d, i64 e, i64 f) {
    register i64 r10 __asm__("r10") = d;
    register i64 r8 __asm__("r8") = e;
    register i64 r9 __asm__("r9") = f;
    i64 ret;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9)
                     : "rcx", "r11", "memory");
    return ret;
}

extern i64 thread_spawn(i64 flags, void *stack_top, void (*entry)(void));
__asm__(".globl thread_spawn\n"
        "thread_spawn:\n"
        " mov %rdx,%r12\n"
        " mov $56,%eax\n"
        " xor %edx,%edx\n"
        " xor %r10d,%r10d\n"
        " xor %r8d,%r8d\n"
        " syscall\n"
        " test %rax,%rax\n"
        " jnz 1f\n"
        " call *%r12\n"
        " mov $60,%eax\n"
        " xor %edi,%edi\n"
        " syscall\n"
        "1: ret\n");

static inline i64 fork_child(void) {
    return sc(NR_CLONE, 17, 0, 0, 0, 0, 0);
}

__asm__(".globl _start\n"
        "_start:\n"
        " mov (%rsp),%rdi\n"
        " lea 8(%rsp),%rsi\n"
        " and $-16,%rsp\n"
        " call c_main\n"
        " mov %eax,%edi\n"
        " mov $231,%eax\n"
        " syscall\n");
#elif defined(__aarch64__)
#define NR_CLOSE 57L
#define NR_PIPE2 59L
#define NR_READ 63L
#define NR_WRITE 64L
#define NR_PPOLL 73L
#define NR_EXIT 93L
#define NR_EXIT_GROUP 94L
#define NR_WAITID 95L
#define NR_KILL 129L
#define NR_CLONE 220L
#define NR_EXECVE 221L
#define NR_MMAP 222L
#define NR_WAIT4 260L

static inline i64 sc(i64 n, i64 a, i64 b, i64 c, i64 d, i64 e, i64 f) {
    register i64 x8 __asm__("x8") = n;
    register i64 x0 __asm__("x0") = a;
    register i64 x1 __asm__("x1") = b;
    register i64 x2 __asm__("x2") = c;
    register i64 x3 __asm__("x3") = d;
    register i64 x4 __asm__("x4") = e;
    register i64 x5 __asm__("x5") = f;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                     : "memory");
    return x0;
}

extern i64 thread_spawn(i64 flags, void *stack_top, void (*entry)(void));
__asm__(".globl thread_spawn\n"
        "thread_spawn:\n"
        " mov x19, x2\n"
        " mov x8, #220\n"
        " mov x2, #0\n"
        " mov x3, #0\n"
        " mov x4, #0\n"
        " svc #0\n"
        " cbnz x0, 1f\n"
        " blr x19\n"
        " mov x0, #0\n"
        " mov x8, #93\n"
        " svc #0\n"
        "1: ret\n");

static inline i64 fork_child(void) {
    return sc(NR_CLONE, 17, 0, 0, 0, 0, 0);
}

__asm__(".globl _start\n"
        "_start:\n"
        " ldr x0, [sp]\n"
        " add x1, sp, #8\n"
        " mov x29, #0\n"
        " mov x30, #0\n"
        " bl c_main\n"
        " mov x8, #94\n"
        " svc #0\n");
#else
#error "unsupported architecture"
#endif

#define SIGKILL 9
#define SIGCHLD 17
#define SIGCONT 18
#define SIGSTOP 19

#define WNOHANG 1
#define WUNTRACED 2
#define WSTOPPED 2
#define WCONTINUED 8
#define WNOWAIT 0x01000000

#define P_PID 1
#define CLD_STOPPED 5
#define CLD_CONTINUED 6

#define CLONE_THREAD_FLAGS 0x50f00L
#define PROT_RW 3L
#define MAP_PRIV_ANON 0x22L
#define POLLIN 1
#define ECHILD (-10L)
#define EINTR (-4L)

struct pollfd {
    i32 fd;
    short events;
    short revents;
};

struct timespec {
    i64 tv_sec;
    i64 tv_nsec;
};

/* Initialize to -1 so the RW PT_LOAD has in-file bytes (avoids GNU ld's
 * zero-filesz .bss segment with p_offset > file_size hitting carrick-mem). */
static int p_wready[2] = {-1, -1};
static int p_ready[2] = {-1, -1};
static int p_hold_main[2] = {-1, -1};
static int p_hold_worker[2] = {-1, -1};
static int p_done[2] = {-1, -1};

static i64 write_str_fd(int fd, const char *s) {
    i64 len = 0;
    while (s[len]) {
        len++;
    }
    i64 done = 0;
    while (done < len) {
        i64 r = sc(NR_WRITE, fd, (i64)(s + done), len - done, 0, 0, 0);
        if (r == EINTR) {
            continue;
        }
        if (r <= 0) {
            return r;
        }
        done += r;
    }
    return done;
}

static void die_msg(i32 code, const char *msg) {
    (void)write_str_fd(2, "GST_FAIL: ");
    (void)write_str_fd(2, msg);
    (void)write_str_fd(2, "\n");
    sc(NR_EXIT_GROUP, code, 0, 0, 0, 0, 0);
    for (;;) {
    }
}

static void die(i32 code) {
    sc(NR_EXIT_GROUP, code, 0, 0, 0, 0, 0);
    for (;;) {
    }
}

static i64 read_byte(int fd, unsigned char *out) {
    for (;;) {
        i64 r = sc(NR_READ, fd, (i64)out, 1, 0, 0, 0);
        if (r == EINTR) {
            continue;
        }
        return r;
    }
}

static i64 write_byte(int fd, unsigned char b) {
    for (;;) {
        i64 r = sc(NR_WRITE, fd, (i64)&b, 1, 0, 0, 0);
        if (r == EINTR) {
            continue;
        }
        return r;
    }
}

static i64 wait4_retry(i64 pid, i32 *status, i64 opts) {
    for (;;) {
        i64 r = sc(NR_WAIT4, pid, (i64)status, opts, 0, 0, 0);
        if (r == EINTR) {
            continue;
        }
        return r;
    }
}

static i64 waitid_retry(i64 pid, i32 *si, i64 opts) {
    for (;;) {
        i64 r = sc(NR_WAITID, P_PID, pid, (i64)si, opts, 0, 0);
        if (r == EINTR) {
            continue;
        }
        return r;
    }
}

static void zero_si(i32 si[32]) {
    for (int i = 0; i < 32; i++) {
        si[i] = 0;
    }
}

static i64 poll_readable_ms(int fd, i64 ms) {
    struct pollfd pfd;
    pfd.fd = fd;
    pfd.events = POLLIN;
    pfd.revents = 0;
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (ms % 1000) * 1000000L;
    for (;;) {
        i64 r = sc(NR_PPOLL, (i64)&pfd, 1, (i64)&ts, 0, 8, 0);
        if (r == EINTR) {
            continue;
        }
        return r;
    }
}

static int str_eq(const char *a, const char *b) {
    while (*a && *b) {
        if (*a != *b) {
            return 0;
        }
        a++;
        b++;
    }
    return *a == *b;
}

static void fmt_int(int val, char buf[16]) {
    char rev[16];
    int n = 0;
    if (val == 0) {
        buf[0] = '0';
        buf[1] = 0;
        return;
    }
    while (val > 0 && n < 15) {
        rev[n++] = (char)('0' + (val % 10));
        val /= 10;
    }
    for (int i = 0; i < n; i++) {
        buf[i] = rev[n - 1 - i];
    }
    buf[n] = 0;
}

static int parse_int(const char *s) {
    int val = 0;
    if (!*s) {
        return -1;
    }
    while (*s) {
        if (*s < '0' || *s > '9') {
            return -1;
        }
        val = val * 10 + (*s - '0');
        s++;
    }
    return val;
}

static void assert_single_stopped(i64 child, i32 si[32], const char *label) {
    zero_si(si);
    /* waitid with WSTOPPED | WNOWAIT (no WEXITED) peeks without consuming. */
    if (waitid_retry(child, si, WSTOPPED | WNOWAIT) != 0) die_msg(32, label);
    if (si[0] != SIGCHLD || si[2] != CLD_STOPPED || si[4] != (i32)child || si[6] != SIGSTOP) {
        die_msg(33, label);
    }
    i32 st = 0;
    if (wait4_retry(child, &st, WUNTRACED | WNOHANG) != child) die_msg(34, label);
    if (st != 0x137f) die_msg(35, label);
    if (wait4_retry(child, &st, WUNTRACED | WNOHANG) != 0) die_msg(36, label);
}

static void assert_single_continued(i64 child, i32 si[32], const char *label) {
    zero_si(si);
    /* waitid with WCONTINUED (no WEXITED) consumes the continue latch. */
    if (waitid_retry(child, si, WCONTINUED) != 0) die_msg(38, label);
    if (si[0] != SIGCHLD || si[2] != CLD_CONTINUED || si[4] != (i32)child || si[6] != SIGCONT) {
        die_msg(39, label);
    }
    i32 st = 0;
    if (wait4_retry(child, &st, WCONTINUED | WNOHANG) != 0) die_msg(40, label);
}

static void worker1_entry(void) {
    unsigned char b = 0;
    if (write_byte(p_wready[1], 'W') != 1) {
        die(21);
    }
    if (read_byte(p_hold_worker[0], &b) != 1 || b != '1') {
        die(22);
    }
    if (write_byte(p_done[1], 'w') != 1) {
        die(23);
    }
    sc(NR_EXIT, 0, 0, 0, 0, 0, 0);
    for (;;) {
    }
}

static void worker2_entry(void) {
    unsigned char b = 0;
    if (write_byte(p_wready[1], 'V') != 1) {
        die(24);
    }
    if (read_byte(p_hold_worker[0], &b) != 1 || b != '3') {
        die(25);
    }
    if (write_byte(p_done[1], 'v') != 1) {
        die(26);
    }
    sc(NR_EXIT, 0, 0, 0, 0, 0, 0);
    for (;;) {
    }
}

static void child_main(void) {
    /* Cycle 1: thread born after execve while group is Running. */
    i64 stack1 = sc(NR_MMAP, 0, 65536, PROT_RW, MAP_PRIV_ANON, -1, 0);
    if (stack1 < 0) {
        die(11);
    }
    void *top1 = (void *)((u64)stack1 + 65536UL - 16UL);
    i64 tid1 = thread_spawn(CLONE_THREAD_FLAGS, top1, worker1_entry);
    if (tid1 <= 0) {
        die(12);
    }
    unsigned char b = 0;
    if (read_byte(p_wready[0], &b) != 1 || b != 'W') {
        die(13);
    }
    if (write_byte(p_ready[1], 'M') != 1) {
        die(14);
    }
    if (read_byte(p_hold_main[0], &b) != 1 || b != '2') {
        die(15);
    }

    /* Cycle 2: thread born after the first stop/continue cycle while Running. */
    i64 stack2 = sc(NR_MMAP, 0, 65536, PROT_RW, MAP_PRIV_ANON, -1, 0);
    if (stack2 < 0) {
        die(18);
    }
    void *top2 = (void *)((u64)stack2 + 65536UL - 16UL);
    i64 tid2 = thread_spawn(CLONE_THREAD_FLAGS, top2, worker2_entry);
    if (tid2 <= 0) {
        die(19);
    }
    if (read_byte(p_wready[0], &b) != 1 || b != 'V') {
        die(20);
    }
    if (write_byte(p_ready[1], 'N') != 1) {
        die(27);
    }
    if (read_byte(p_hold_main[0], &b) != 1 || b != '4') {
        die(28);
    }
    if (write_byte(p_done[1], 'm') != 1) {
        die(16);
    }
    /* Wait here while parent stops the process again and sends SIGKILL. */
    (void)read_byte(p_hold_main[0], &b);
    die(17);
}

__attribute__((used)) i32 c_main(i64 argc, char **argv) {
    if (argc >= 2 && str_eq(argv[1], "exec-child")) {
        if (argc != 8) die(70);
        p_wready[0] = parse_int(argv[2]);
        p_wready[1] = parse_int(argv[3]);
        p_ready[1] = parse_int(argv[4]);
        p_hold_main[0] = parse_int(argv[5]);
        p_hold_worker[0] = parse_int(argv[6]);
        p_done[1] = parse_int(argv[7]);
        if (p_wready[0] < 0 || p_wready[1] < 0 || p_ready[1] < 0 ||
            p_hold_main[0] < 0 || p_hold_worker[0] < 0 || p_done[1] < 0) {
            die(71);
        }
        child_main();
    }

    if (argc < 1 || !argv[0]) die(72);
    if (sc(NR_PIPE2, (i64)p_wready, 0, 0, 0, 0, 0) != 0) die(1);
    if (sc(NR_PIPE2, (i64)p_ready, 0, 0, 0, 0, 0) != 0) die(2);
    if (sc(NR_PIPE2, (i64)p_hold_main, 0, 0, 0, 0, 0) != 0) die(3);
    if (sc(NR_PIPE2, (i64)p_hold_worker, 0, 0, 0, 0, 0) != 0) die(4);
    if (sc(NR_PIPE2, (i64)p_done, 0, 0, 0, 0, 0) != 0) die(5);

    char f0[16], f1[16], f2[16], f3[16], f4[16], f5[16];
    fmt_int(p_wready[0], f0);
    fmt_int(p_wready[1], f1);
    fmt_int(p_ready[1], f2);
    fmt_int(p_hold_main[0], f3);
    fmt_int(p_hold_worker[0], f4);
    fmt_int(p_done[1], f5);

    i64 child = fork_child();
    if (child < 0) die(6);
    if (child == 0) {
        char *child_argv[9];
        child_argv[0] = argv[0];
        child_argv[1] = "exec-child";
        child_argv[2] = f0;
        child_argv[3] = f1;
        child_argv[4] = f2;
        child_argv[5] = f3;
        child_argv[6] = f4;
        child_argv[7] = f5;
        child_argv[8] = 0;
        char *child_envp[1];
        child_envp[0] = 0;
        (void)sc(NR_EXECVE, (i64)argv[0], (i64)child_argv, (i64)child_envp, 0, 0, 0);
        die(73);
    }

    unsigned char b = 0;
    i32 si[32];
    i32 st = 0;

    /* Cycle 1: fork -> exec -> create worker1 -> SIGSTOP. */
    if (read_byte(p_ready[0], &b) != 1 || b != 'M') die_msg(30, "post-exec-ready");
    if (sc(NR_KILL, child, SIGSTOP, 0, 0, 0, 0) != 0) die_msg(31, "post-exec-sigstop");
    assert_single_stopped(child, si, "post-exec-single-stopped");

    /* Poke worker1 while stopped: it must make no progress until SIGCONT. */
    if (write_byte(p_hold_worker[1], '1') != 1) die_msg(41, "post-exec-poke-worker1");
    i64 pr1 = poll_readable_ms(p_done[0], 150);
    if (pr1 != 0) die_msg(60, "post-exec-late-thread-progressed-while-stopped");
    if (wait4_retry(child, &st, WUNTRACED | WNOHANG) != 0) die_msg(62, "post-exec-extra-cld-stopped");

    if (sc(NR_KILL, child, SIGCONT, 0, 0, 0, 0) != 0) die_msg(37, "post-exec-sigcont");
    assert_single_continued(child, si, "post-exec-single-continued");
    if (read_byte(p_done[0], &b) != 1 || b != 'w') die_msg(43, "post-exec-worker1-resumed");
    if (write_byte(p_hold_main[1], '2') != 1) die_msg(42, "post-exec-release-main");

    /* Cycle 2: worker2 created after first continue -> second SIGSTOP. */
    if (read_byte(p_ready[0], &b) != 1 || b != 'N') die_msg(64, "post-continue-ready");
    if (sc(NR_KILL, child, SIGSTOP, 0, 0, 0, 0) != 0) die_msg(65, "post-continue-sigstop");
    assert_single_stopped(child, si, "post-continue-single-stopped");

    /* Poke worker2 while stopped: it must make no progress until SIGCONT. */
    if (write_byte(p_hold_worker[1], '3') != 1) die_msg(66, "post-continue-poke-worker2");
    i64 pr2 = poll_readable_ms(p_done[0], 150);
    if (pr2 != 0) die_msg(61, "post-continue-late-thread-progressed-while-stopped");
    if (wait4_retry(child, &st, WUNTRACED | WNOHANG) != 0) die_msg(63, "post-continue-extra-cld-stopped");

    if (sc(NR_KILL, child, SIGCONT, 0, 0, 0, 0) != 0) die_msg(67, "post-continue-sigcont");
    assert_single_continued(child, si, "post-continue-single-continued");
    if (read_byte(p_done[0], &b) != 1 || b != 'v') die_msg(68, "post-continue-worker2-resumed");
    if (write_byte(p_hold_main[1], '4') != 1) die_msg(69, "post-continue-release-main");
    if (read_byte(p_done[0], &b) != 1 || b != 'm') die_msg(44, "post-continue-main-resumed");

    /* Edge 4: stop again, then SIGKILL retires the stopped group with no WCONTINUED. */
    if (sc(NR_KILL, child, SIGSTOP, 0, 0, 0, 0) != 0) die_msg(46, "edge4-sigstop");
    st = 0;
    if (wait4_retry(child, &st, WUNTRACED) != child || st != 0x137f) die_msg(47, "edge4-wait-stopped");
    if (sc(NR_KILL, child, SIGKILL, 0, 0, 0, 0) != 0) die_msg(48, "edge4-sigkill");
    /* waitid without WEXITED returns 0 (zeroed siginfo) if the child is still
     * dying, or -ECHILD if it already became a zombie; never CLD_CONTINUED.
     * wait4(WCONTINUED|WNOHANG) would implicitly reap a zombie on Linux. */
    zero_si(si);
    i64 wr = waitid_retry(child, si, WCONTINUED | WNOHANG);
    if (wr != 0 && wr != ECHILD) die_msg(49, "edge4-waitid-continued");
    if (wr == 0 && (si[0] != 0 || si[2] != 0 || si[4] != 0)) die_msg(53, "edge4-spurious-cld-continued");
    st = 0;
    if (wait4_retry(child, &st, 0) != child || st != SIGKILL) die_msg(50, "edge4-wait-sigkill");
    if (wait4_retry(child, &st, WCONTINUED | WNOHANG) != ECHILD) die_msg(51, "edge4-wait-echild");

    static const char ok[] = "GST_OK\n";
    if (sc(NR_WRITE, 1, (i64)ok, sizeof(ok) - 1, 0, 0, 0) != (i64)(sizeof(ok) - 1)) die(52);
    return 42;
}
