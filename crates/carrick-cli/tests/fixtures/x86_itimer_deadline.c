// ITIMER_REAL comes due on time in every state (#3821, #2876): a member
// running user code, or blocked in `read`, `epoll_wait`, `futex` or `wait4`,
// takes SIGALRM at the due point, and the wait answers EINTR. Two live threads: the one blocked in `read` takes it
// while the other blocks SIGALRM in a futex wait.
//
// Each step prints one line, compared line for line with the native run.
// Timing is reduced to "on time": the handler ran no earlier than the due
// point and within BOUND_MS after it. Exit 7.
//
// No libc: threads are raw `clone` calls on a mapped stack.
static long sc(long n, long a, long b, long c, long d, long e, long f) {
    register long r10 __asm__("r10") = d;
    register long r8 __asm__("r8") = e;
    register long r9 __asm__("r9") = f;
    long ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9) : "rcx", "r11", "memory");
    return ret;
}

long thread_spawn(long flags, void *stack);
__asm__(".globl thread_spawn\n"
        "thread_spawn:\n"
        " mov $56,%eax\n"
        " xor %edx,%edx\n"
        " xor %r10d,%r10d\n"
        " xor %r8d,%r8d\n"
        " syscall\n"
        " test %rax,%rax\n"
        " jnz 1f\n"
        " pop %rdi\n"
        " pop %rax\n"
        " call *%rax\n"
        " mov $60,%eax\n"
        " xor %edi,%edi\n"
        " syscall\n"
        "1: ret\n");

void restorer(void);
__asm__(".globl restorer\nrestorer:\n mov $15,%eax\n syscall\n hlt\n");

#define SYS_read 0
#define SYS_write 1
#define SYS_close 3
#define SYS_mmap 9
#define SYS_rt_sigaction 13
#define SYS_rt_sigprocmask 14
#define SYS_setitimer 38
#define SYS_exit 60
#define SYS_wait4 61
#define SYS_kill 62
#define SYS_fork 57
#define SYS_gettid 186
#define SYS_futex 202
#define SYS_clock_gettime 228
#define SYS_exit_group 231
#define SYS_epoll_wait 232
#define SYS_epoll_ctl 233
#define SYS_epoll_create1 291
#define SYS_pipe2 293

#define SIGKILL 9
#define SIGALRM 14
#define EINTR 4
#define SA_RESTORER 0x04000000
#define CLONE_THREAD_FLAGS 0x50f00 /* VM | FS | FILES | SIGHAND | THREAD | SYSVSEM */

#define DUE_MS 100
#define BOUND_MS 200

struct kernel_sigaction {
    void *handler;
    unsigned long flags;
    void *restorer;
    unsigned long mask;
};
struct timeval { long sec, usec; };
struct itimerval { struct timeval interval, value; };

static volatile long alarms, alarm_tid, alarm_ns;

static long now_ns(void) {
    long ts[2];
    sc(SYS_clock_gettime, 1 /* CLOCK_MONOTONIC */, (long)ts, 0, 0, 0, 0);
    return ts[0] * 1000000000L + ts[1];
}

static void on_alarm(int sig) {
    (void)sig;
    alarms++;
    alarm_ns = now_ns();
    alarm_tid = sc(SYS_gettid, 0, 0, 0, 0, 0, 0);
}

static void put(const char *s) {
    long n = 0;
    while (s[n]) n++;
    sc(SYS_write, 1, (long)s, n, 0, 0, 0);
}
static void put_num(long v) {
    char buf[24];
    int i = 23;
    int neg = v < 0;
    buf[i] = 0;
    if (v < 0) v = -v;
    do {
        buf[--i] = '0' + v % 10;
        v /= 10;
    } while (v);
    if (neg) buf[--i] = '-';
    put(buf + i);
}
static void line(const char *name, long v) {
    put(name);
    put("=");
    put_num(v);
    put("\n");
}
static void finish(long code) { sc(SYS_exit_group, code, 0, 0, 0, 0, 0); }

static void handle(unsigned long flags) {
    struct kernel_sigaction act = {(void *)on_alarm, SA_RESTORER | flags, (void *)restorer, 0};
    if (sc(SYS_rt_sigaction, SIGALRM, (long)&act, 0, 8, 0, 0) != 0) finish(90);
}

static long armed_ns;
// Arm a one-shot ITIMER_REAL DUE_MS from now.
static void arm(void) {
    struct itimerval it = {{0, 0}, {0, DUE_MS * 1000}};
    alarms = 0;
    alarm_ns = 0;
    armed_ns = now_ns();
    if (sc(SYS_setitimer, 0, (long)&it, 0, 0, 0, 0) != 0) finish(91);
}
// One alarm, delivered no earlier than its due point and within BOUND_MS.
static void on_time(const char *name) {
    long late_ms = (alarm_ns - armed_ns) / 1000000 - DUE_MS;
    put(name);
    put("_alarms=");
    put_num(alarms);
    put("\n");
    put(name);
    put("_late_ms=");
    put_num(late_ms);
    put("\n");
    put(name);
    put("_on_time=");
    put_num(alarms == 1 && late_ms >= 0 && late_ms < BOUND_MS);
    put("\n");
}

static int pipe_fds(int fds[2]) { return sc(SYS_pipe2, (long)fds, 0, 0, 0, 0, 0) == 0; }

static volatile int thread_done;
static volatile long thread_ret = 1, thread_tid, thread_ready;
static int thread_pipe[2];
static void thread_main(long unused) {
    (void)unused;
    // The thread inherits the main thread's blocked SIGALRM: unblock it here.
    unsigned long unblock = 1UL << (SIGALRM - 1);
    sc(SYS_rt_sigprocmask, 1 /* SIG_UNBLOCK */, (long)&unblock, 0, 8, 0, 0);
    thread_tid = sc(SYS_gettid, 0, 0, 0, 0, 0, 0);
    thread_ready = 1;
    char c;
    thread_ret = sc(SYS_read, thread_pipe[0], (long)&c, 1, 0, 0, 0);
    thread_done = 1;
    sc(SYS_futex, (long)&thread_done, 1 /* FUTEX_WAKE */, 1, 0, 0, 0);
}

void start_c(long *sp) {
    (void)sp;
    int fds[2];
    char c;
    handle(0);

    // A member that only runs user code is preempted at the due point.
    arm();
    long spin_until = armed_ns + 3000000000L;
    while (!alarms && now_ns() < spin_until) {
    }
    on_time("busy");

    // `read` on a pipe nobody writes: EINTR after the handler.
    if (!pipe_fds(fds)) finish(92);
    arm();
    line("read_ret", sc(SYS_read, fds[0], (long)&c, 1, 0, 0, 0));
    on_time("read");

    // `epoll_wait` with no timeout on an empty pipe.
    long ep = sc(SYS_epoll_create1, 0, 0, 0, 0, 0, 0);
    struct { unsigned int events; unsigned long data; } __attribute__((packed)) ev = {1 /* EPOLLIN */, 0};
    if (ep < 0 || sc(SYS_epoll_ctl, ep, 1 /* ADD */, fds[0], (long)&ev, 0, 0) != 0) finish(93);
    arm();
    line("epoll_ret", sc(SYS_epoll_wait, ep, (long)&ev, 1, -1, 0, 0));
    on_time("epoll");

    // A futex wait with no timeout.
    static volatile int word;
    arm();
    line("futex_ret", sc(SYS_futex, (long)&word, 0 /* FUTEX_WAIT */, 0, 0, 0, 0));
    on_time("futex");

    // `wait4` on a child that blocks in a read: EINTR in the parent.
    long pid = sc(SYS_fork, 0, 0, 0, 0, 0, 0);
    if (pid == 0) {
        sc(SYS_read, fds[0], (long)&c, 1, 0, 0, 0);
        sc(SYS_exit, 3, 0, 0, 0, 0, 0);
    }
    int status = -1;
    arm();
    line("wait4_ret", sc(SYS_wait4, pid, (long)&status, 0, 0, 0, 0));
    on_time("wait4");
    sc(SYS_kill, pid, SIGKILL, 0, 0, 0, 0);
    line("wait4_reaped", sc(SYS_wait4, pid, (long)&status, 0, 0, 0, 0) == pid);

    // Two live threads: this one blocks SIGALRM and waits in a futex; the
    // other is blocked in `read` and takes the process-directed SIGALRM.
    if (!pipe_fds(thread_pipe)) finish(94);
    unsigned long block = 1UL << (SIGALRM - 1);
    sc(SYS_rt_sigprocmask, 0 /* SIG_BLOCK */, (long)&block, 0, 8, 0, 0);
    long stack = sc(SYS_mmap, 0, 65536, 3, 0x22, -1, 0);
    if (stack < 0) finish(95);
    long *top = (long *)(stack + 65536);
    *--top = (long)thread_main;
    *--top = 0;
    if (thread_spawn(CLONE_THREAD_FLAGS, top) <= 0) finish(96);
    while (!thread_ready) {
    }
    // The thread is about to block in its read; the alarm comes due there.
    arm();
    while (!thread_done) sc(SYS_futex, (long)&thread_done, 0, 0, 0, 0, 0);
    line("thread_read_ret", thread_ret);
    line("thread_took_it", alarm_tid == thread_tid);
    on_time("thread");
    finish(7);
}
__asm__(".globl _start\n_start:\n mov %rsp,%rdi\n and $-16,%rsp\n call start_c\n hlt\n");
