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
#define SYS_pause 34
#define SYS_nanosleep 35
#define SYS_alarm 37
#define SYS_setitimer 38
#define SYS_exit 60
#define SYS_wait4 61
#define SYS_kill 62
#define SYS_fork 57
#define SYS_gettid 186
#define SYS_futex 202
#define SYS_sched_setaffinity 203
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

    // Unblock SIGALRM on main and pin to CPU 0 so all following re-arm and
    // deadline-merge scenarios share one vCPU slot and hardware timer.
    sc(SYS_rt_sigprocmask, 1 /* SIG_UNBLOCK */, (long)&block, 0, 8, 0, 0);
    unsigned long cpu0 = 1;
    if (sc(SYS_sched_setaffinity, 0, sizeof(cpu0), (long)&cpu0, 0, 0, 0) != 0) finish(97);

    // P0 #1a: repeating ITIMER_REAL in a busy loop (tick 2 must re-arm).
    {
        struct itimerval it = {{0, 60 * 1000}, {0, 60 * 1000}};
        struct itimerval off = {{0, 0}, {0, 0}};
        alarms = 0;
        alarm_ns = 0;
        long t0 = now_ns();
        if (sc(SYS_setitimer, 0, (long)&it, 0, 0, 0, 0) != 0) finish(98);
        long cap = t0 + 1500000000L;
        while (alarms < 2 && now_ns() < cap) {
        }
        long t2 = alarm_ns;
        long got = alarms;
        sc(SYS_setitimer, 0, (long)&off, 0, 0, 0, 0);
        long late_ms = (t2 - t0) / 1000000 - 120;
        line("repeat_busy_reached", got >= 2);
        line("repeat_busy_on_time", got >= 2 && late_ms >= 0 && late_ms < BOUND_MS);
    }

    // P0 #1b: one-shot ITIMER_REAL + short nanosleep + busy loop. Waking from
    // idle must keep the armed alarm when queued() == 0.
    {
        arm();
        long ts[2] = {0, 15 * 1000000};
        sc(SYS_nanosleep, (long)ts, 0, 0, 0, 0, 0);
        long cap = armed_ns + 1500000000L;
        while (!alarms && now_ns() < cap) {
        }
        on_time("after_sleep");
    }

    // P0 #1c: repeating ITIMER_REAL where tick 1 fires via pause()
    // (fire_due_real_timer), followed by a busy loop for tick 2.
    {
        struct itimerval it = {{0, 60 * 1000}, {0, 60 * 1000}};
        struct itimerval off = {{0, 0}, {0, 0}};
        alarms = 0;
        alarm_ns = 0;
        long t0 = now_ns();
        if (sc(SYS_setitimer, 0, (long)&it, 0, 0, 0, 0) != 0) finish(99);
        long pret = sc(SYS_pause, 0, 0, 0, 0, 0, 0);
        long cap = t0 + 1500000000L;
        while (alarms < 2 && now_ns() < cap) {
        }
        long t2 = alarm_ns;
        long got = alarms;
        sc(SYS_setitimer, 0, (long)&off, 0, 0, 0, 0);
        long late_ms = (t2 - t0) / 1000000 - 120;
        line("pause_busy_ret", pret);
        line("pause_busy_reached", got >= 2);
        line("pause_busy_on_time", got >= 2 && late_ms >= 0 && late_ms < BOUND_MS);
    }

    // P0 #1d: two processes on CPU 0 with different ITIMER_REAL due points:
    // parent arms 150 ms, then child arms 50 ms and pauses. At 50 ms child's
    // expiry claims the zone word and disarms the timer; serve_process_alarms
    // must republish and re-arm parent's 150 ms deadline for parent's busy loop.
    {
        int spipe[2];
        if (!pipe_fds(spipe)) finish(100);
        long cpid = sc(SYS_fork, 0, 0, 0, 0, 0, 0);
        if (cpid == 0) {
            unsigned long ccpu0 = 1;
            sc(SYS_sched_setaffinity, 0, sizeof(ccpu0), (long)&ccpu0, 0, 0, 0);
            char b = 0;
            sc(SYS_read, spipe[0], (long)&b, 1, 0, 0, 0);
            struct itimerval cit = {{0, 0}, {0, 50 * 1000}};
            alarms = 0;
            if (sc(SYS_setitimer, 0, (long)&cit, 0, 0, 0, 0) != 0) sc(SYS_exit, 2, 0, 0, 0, 0, 0);
            sc(SYS_pause, 0, 0, 0, 0, 0, 0);
            sc(SYS_exit, alarms == 1 ? 0 : 1, 0, 0, 0, 0, 0);
        }
        struct itimerval pit = {{0, 0}, {0, 150 * 1000}};
        alarms = 0;
        alarm_ns = 0;
        long pt0 = now_ns();
        if (sc(SYS_setitimer, 0, (long)&pit, 0, 0, 0, 0) != 0) finish(101);
        char b = 'g';
        sc(SYS_write, spipe[1], (long)&b, 1, 0, 0, 0);
        long pcap = pt0 + 1500000000L;
        while (!alarms && now_ns() < pcap) {
        }
        long pt1 = alarm_ns;
        long pgot = alarms;
        int cstat = -1;
        sc(SYS_wait4, cpid, (long)&cstat, 0, 0, 0, 0);
        sc(SYS_close, spipe[0], 0, 0, 0, 0, 0);
        sc(SYS_close, spipe[1], 0, 0, 0, 0, 0);
        long plate = (pt1 - pt0) / 1000000 - 150;
        line("two_proc_child_ok", cstat == 0);
        line("two_proc_parent_alarms", pgot);
        line("two_proc_parent_on_time", pgot == 1 && plate >= 0 && plate < BOUND_MS);
    }

    // P0 #2a-1: Forked child (whose nanosleep parks in ring on SlotTimer(0))
    // sleeps 100 ms on CPU 0; parent then calls alarm(10) on CPU 0 and polls a
    // non-blocking pipe with queued()==0 so idle never restores the timer.
    // alarm(10) must merge to the earlier 100 ms timed park deadline.
    {
        int p_start[2], p_done[2];
        if (!pipe_fds(p_start) || sc(SYS_pipe2, (long)p_done, 0x800 /* O_NONBLOCK */, 0, 0, 0, 0) != 0)
            finish(102);
        long cpid = sc(SYS_fork, 0, 0, 0, 0, 0, 0);
        if (cpid == 0) {
            unsigned long ccpu0 = 1;
            sc(SYS_sched_setaffinity, 0, sizeof(ccpu0), (long)&ccpu0, 0, 0, 0);
            long ts[2] = {0, 100 * 1000000};
            long ct0 = now_ns();
            char b = 's';
            sc(SYS_write, p_start[1], (long)&b, 1, 0, 0, 0);
            sc(SYS_nanosleep, (long)ts, 0, 0, 0, 0, 0);
            long elapsed_ms = (now_ns() - ct0) / 1000000;
            sc(SYS_write, p_done[1], (long)&b, 1, 0, 0, 0);
            int on_time = elapsed_ms >= 100 && elapsed_ms < 100 + BOUND_MS;
            sc(SYS_exit, on_time ? 0 : 2, 0, 0, 0, 0, 0);
        }
        char b = 0;
        sc(SYS_read, p_start[0], (long)&b, 1, 0, 0, 0);
        long yield_ts[2] = {0, 20 * 1000000};
        sc(SYS_nanosleep, (long)yield_ts, 0, 0, 0, 0, 0);
        sc(SYS_alarm, 10, 0, 0, 0, 0, 0);
        long cap = now_ns() + 1500000000L;
        int got = 0;
        while (now_ns() < cap) {
            if (sc(SYS_read, p_done[0], (long)&b, 1, 0, 0, 0) == 1) {
                got = 1;
                break;
            }
        }
        sc(SYS_alarm, 0, 0, 0, 0, 0, 0);
        if (!got) sc(SYS_kill, cpid, SIGKILL, 0, 0, 0, 0);
        int cstat = -1;
        sc(SYS_wait4, cpid, (long)&cstat, 0, 0, 0, 0);
        sc(SYS_close, p_start[0], 0, 0, 0, 0, 0);
        sc(SYS_close, p_start[1], 0, 0, 0, 0, 0);
        sc(SYS_close, p_done[0], 0, 0, 0, 0, 0);
        sc(SYS_close, p_done[1], 0, 0, 0, 0, 0);
        line("sleep_merge_done", got);
        line("sleep_merge_on_time", got && cstat == 0);
    }

    // P0 #2a-2: Two processes on CPU 0 with different ITIMER_REAL due points:
    // Process A arms 100 ms and blocks in pipe read (no slot timer of its own);
    // Process B then calls alarm(10) and polls a non-blocking pipe with
    // queued()==0. Process B's later alarm(10) must not overwrite Process A's
    // earlier 100 ms deadline.
    {
        int p_start[2], p_done[2];
        if (!pipe_fds(p_start) || sc(SYS_pipe2, (long)p_done, 0x800 /* O_NONBLOCK */, 0, 0, 0, 0) != 0)
            finish(103);
        long cpid = sc(SYS_fork, 0, 0, 0, 0, 0, 0);
        if (cpid == 0) {
            unsigned long ccpu0 = 1;
            sc(SYS_sched_setaffinity, 0, sizeof(ccpu0), (long)&ccpu0, 0, 0, 0);
            char b = 0;
            sc(SYS_read, p_start[0], (long)&b, 1, 0, 0, 0);
            long yield_ts[2] = {0, 20 * 1000000};
            sc(SYS_nanosleep, (long)yield_ts, 0, 0, 0, 0, 0);
            sc(SYS_alarm, 10, 0, 0, 0, 0, 0);
            long cap = now_ns() + 1500000000L;
            int got = 0;
            while (now_ns() < cap) {
                if (sc(SYS_read, p_done[0], (long)&b, 1, 0, 0, 0) == 1) {
                    got = 1;
                    break;
                }
            }
            sc(SYS_alarm, 0, 0, 0, 0, 0, 0);
            sc(SYS_exit, got ? 0 : 1, 0, 0, 0, 0, 0);
        }
        struct itimerval it = {{0, 0}, {0, 100 * 1000}};
        alarms = 0;
        alarm_ns = 0;
        long t0 = now_ns();
        if (sc(SYS_setitimer, 0, (long)&it, 0, 0, 0, 0) != 0) finish(104);
        char b = 's';
        sc(SYS_write, p_start[1], (long)&b, 1, 0, 0, 0);
        long rret = sc(SYS_read, fds[0], (long)&c, 1, 0, 0, 0);
        sc(SYS_write, p_done[1], (long)&b, 1, 0, 0, 0);
        int cstat = -1;
        sc(SYS_wait4, cpid, (long)&cstat, 0, 0, 0, 0);
        sc(SYS_close, p_start[0], 0, 0, 0, 0, 0);
        sc(SYS_close, p_start[1], 0, 0, 0, 0, 0);
        sc(SYS_close, p_done[0], 0, 0, 0, 0, 0);
        sc(SYS_close, p_done[1], 0, 0, 0, 0, 0);
        long late_ms = (alarm_ns - t0) / 1000000 - 100;
        line("itimer_merge_ret", rret);
        line("itimer_merge_done", cstat == 0 && alarms == 1);
        line("itimer_merge_on_time",
             cstat == 0 && alarms == 1 && late_ms >= 0 && late_ms < BOUND_MS);
    }

    // P0 #2b: Process A arms ITIMER_REAL(100ms) on CPU 0 and spins; Process B
    // (separate process, no itimer of its own) parks in nanosleep(3s) on CPU 0
    // (arm_park_timer), returning CPU 0 to spinning Process A with queued()==0.
    // arm_park_timer must read hardware_deadline and never clobber 100 ms with 3 s.
    {
        int p_ready[2], p_go[2];
        if (!pipe_fds(p_ready) || !pipe_fds(p_go)) finish(105);
        long cpid = sc(SYS_fork, 0, 0, 0, 0, 0, 0);
        if (cpid == 0) {
            unsigned long ccpu0 = 1;
            sc(SYS_sched_setaffinity, 0, sizeof(ccpu0), (long)&ccpu0, 0, 0, 0);
            char b = 'r';
            sc(SYS_write, p_ready[1], (long)&b, 1, 0, 0, 0);
            sc(SYS_read, p_go[0], (long)&b, 1, 0, 0, 0);
            long ts[2] = {3, 0};
            sc(SYS_nanosleep, (long)ts, 0, 0, 0, 0, 0);
            sc(SYS_exit, 0, 0, 0, 0, 0, 0);
        }
        char b = 0;
        sc(SYS_read, p_ready[0], (long)&b, 1, 0, 0, 0);
        struct itimerval it = {{0, 0}, {0, 100 * 1000}};
        alarms = 0;
        alarm_ns = 0;
        long t0 = now_ns();
        if (sc(SYS_setitimer, 0, (long)&it, 0, 0, 0, 0) != 0) finish(106);
        b = 'g';
        sc(SYS_write, p_go[1], (long)&b, 1, 0, 0, 0);
        long cap = t0 + 1500000000L;
        while (!alarms && now_ns() < cap) {
        }
        long late_ms = (alarm_ns - t0) / 1000000 - 100;
        sc(SYS_kill, cpid, SIGKILL, 0, 0, 0, 0);
        int cstat = -1;
        sc(SYS_wait4, cpid, (long)&cstat, 0, 0, 0, 0);
        sc(SYS_close, p_ready[0], 0, 0, 0, 0, 0);
        sc(SYS_close, p_ready[1], 0, 0, 0, 0, 0);
        sc(SYS_close, p_go[0], 0, 0, 0, 0, 0);
        sc(SYS_close, p_go[1], 0, 0, 0, 0, 0);
        line("park_merge_alarms", alarms);
        line("park_merge_on_time", alarms == 1 && late_ms >= 0 && late_ms < BOUND_MS);
    }
    finish(7);
}
__asm__(".globl _start\n_start:\n mov %rsp,%rdi\n and $-16,%rsp\n call start_c\n hlt\n");
