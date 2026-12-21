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
#define NR_EXIT 60L
#define NR_WAIT4 61L
#define NR_KILL 62L
#define NR_EXIT_GROUP 231L
#define NR_WAITID 247L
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
#elif defined(__aarch64__)
#define NR_CLOSE 57L
#define NR_PIPE2 59L
#define NR_READ 63L
#define NR_WRITE 64L
#define NR_EXIT 93L
#define NR_EXIT_GROUP 94L
#define NR_WAITID 95L
#define NR_KILL 129L
#define NR_CLONE 220L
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
#define ECHILD (-10L)
#define EINTR (-4L)

/* Initialize to -1 so the RW PT_LOAD has in-file bytes (avoids GNU ld's
 * zero-filesz .bss segment with p_offset > file_size hitting carrick-mem). */
static int p_wready[2] = {-1, -1};
static int p_ready[2] = {-1, -1};
static int p_hold_main[2] = {-1, -1};
static int p_hold_worker[2] = {-1, -1};
static int p_done[2] = {-1, -1};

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

static void worker_entry(void) {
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

static void child_main(void) {
    i64 stack = sc(NR_MMAP, 0, 65536, PROT_RW, MAP_PRIV_ANON, -1, 0);
    if (stack < 0) {
        die(11);
    }
    void *top = (void *)((u64)stack + 65536UL - 16UL);
    i64 tid = thread_spawn(CLONE_THREAD_FLAGS, top, worker_entry);
    if (tid <= 0) {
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
    if (write_byte(p_done[1], 'm') != 1) {
        die(16);
    }
    /* Wait here while parent stops the process again and sends SIGKILL. */
    (void)read_byte(p_hold_main[0], &b);
    die(17);
}

void _start(void) {
    if (sc(NR_PIPE2, (i64)p_wready, 0, 0, 0, 0, 0) != 0) die(1);
    if (sc(NR_PIPE2, (i64)p_ready, 0, 0, 0, 0, 0) != 0) die(2);
    if (sc(NR_PIPE2, (i64)p_hold_main, 0, 0, 0, 0, 0) != 0) die(3);
    if (sc(NR_PIPE2, (i64)p_hold_worker, 0, 0, 0, 0, 0) != 0) die(4);
    if (sc(NR_PIPE2, (i64)p_done, 0, 0, 0, 0, 0) != 0) die(5);

    i64 child = fork_child();
    if (child < 0) die(6);
    if (child == 0) {
        child_main();
    }

    unsigned char b = 0;
    if (read_byte(p_ready[0], &b) != 1 || b != 'M') die(30);

    if (sc(NR_KILL, child, SIGSTOP, 0, 0, 0, 0) != 0) die(31);

    i32 si[32];
    zero_si(si);
    /* waitid with WSTOPPED | WNOWAIT (no WEXITED) peeks without consuming. */
    if (waitid_retry(child, si, WSTOPPED | WNOWAIT) != 0) die(32);
    if (si[0] != SIGCHLD || si[2] != CLD_STOPPED || si[4] != (i32)child || si[6] != SIGSTOP) {
        die(33);
    }

    i32 st = 0;
    if (wait4_retry(child, &st, WUNTRACED | WNOHANG) != child) die(34);
    if (st != 0x137f) die(35);
    if (wait4_retry(child, &st, WUNTRACED | WNOHANG) != 0) die(36);

    if (sc(NR_KILL, child, SIGCONT, 0, 0, 0, 0) != 0) die(37);
    zero_si(si);
    /* waitid with WCONTINUED (no WEXITED) consumes the continue latch. */
    if (waitid_retry(child, si, WCONTINUED) != 0) die(38);
    if (si[0] != SIGCHLD || si[2] != CLD_CONTINUED || si[4] != (i32)child || si[6] != SIGCONT) {
        die(39);
    }
    if (wait4_retry(child, &st, WCONTINUED | WNOHANG) != 0) die(40);

    /* Both threads must resume and complete after group stop + continue. */
    if (write_byte(p_hold_worker[1], '1') != 1) die(41);
    if (write_byte(p_hold_main[1], '2') != 1) die(42);
    unsigned char d1 = 0, d2 = 0;
    if (read_byte(p_done[0], &d1) != 1) die(43);
    if (read_byte(p_done[0], &d2) != 1) die(44);
    if (!((d1 == 'w' && d2 == 'm') || (d1 == 'm' && d2 == 'w'))) die(45);

    /* Edge 4: stop again, then SIGKILL retires the stopped group with no WCONTINUED. */
    if (sc(NR_KILL, child, SIGSTOP, 0, 0, 0, 0) != 0) die(46);
    st = 0;
    if (wait4_retry(child, &st, WUNTRACED) != child || st != 0x137f) die(47);
    if (sc(NR_KILL, child, SIGKILL, 0, 0, 0, 0) != 0) die(48);
    /* waitid without WEXITED returns 0 (zeroed siginfo) if the child is still
     * dying, or -ECHILD if it already became a zombie; never CLD_CONTINUED.
     * wait4(WCONTINUED|WNOHANG) would implicitly reap a zombie on Linux. */
    zero_si(si);
    i64 wr = waitid_retry(child, si, WCONTINUED | WNOHANG);
    if (wr != 0 && wr != ECHILD) die(49);
    if (wr == 0 && (si[0] != 0 || si[2] != 0 || si[4] != 0)) die(53);
    st = 0;
    if (wait4_retry(child, &st, 0) != child || st != SIGKILL) die(50);
    if (wait4_retry(child, &st, WCONTINUED | WNOHANG) != ECHILD) die(51);

    static const char ok[] = "GST_OK\n";
    if (sc(NR_WRITE, 1, (i64)ok, sizeof(ok) - 1, 0, 0, 0) != (i64)(sizeof(ok) - 1)) die(52);
    die(42);
}
