// The interval-timer family in ring (#2876): `alarm`, `setitimer` and
// `getitimer` (ITIMER_REAL) and `pause`, on the run root, a fork child, an
// exec image and two live threads. Raw syscalls only, so libc substitutes
// nothing: x86 `alarm` (37) and `pause` (34) are legacy numbers.
//
// Each step prints one line, compared line for line with the native run.
// Coarse values only (whole seconds, "positive"), so timing noise cannot
// change a line. Exit 7.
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

#define SYS_write 1
#define SYS_mmap 9
#define SYS_rt_sigaction 13
#define SYS_rt_sigprocmask 14
#define SYS_pause 34
#define SYS_nanosleep 35
#define SYS_getitimer 36
#define SYS_alarm 37
#define SYS_setitimer 38
#define SYS_execve 59
#define SYS_exit 60
#define SYS_wait4 61
#define SYS_fork 57
#define SYS_gettid 186
#define SYS_futex 202
#define SYS_exit_group 231

#define SIGALRM 14
#define EINTR 4
#define CLONE_THREAD_FLAGS 0x50f00 /* VM | FS | FILES | SIGHAND | THREAD | SYSVSEM */

struct kernel_sigaction {
    void *handler;
    unsigned long flags;
    void *restorer;
    unsigned long mask;
};
struct timeval { long sec, usec; };
struct itimerval { struct timeval interval, value; };

static volatile long alarms, alarm_tid;

static void on_alarm(int sig) {
    (void)sig;
    alarms++;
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

static long set_real(long value_us, long interval_us, struct itimerval *old) {
    struct itimerval it = {{interval_us / 1000000, interval_us % 1000000},
                           {value_us / 1000000, value_us % 1000000}};
    return sc(SYS_setitimer, 0, (long)&it, (long)old, 0, 0, 0);
}

static void sleep_ms(long ms) {
    long ts[2] = {ms / 1000, (ms % 1000) * 1000000};
    while (sc(SYS_nanosleep, (long)ts, (long)ts, 0, 0, 0, 0) == -EINTR) {
    }
}

// The exec image: ITIMER_REAL survives execve (setitimer(2)).
static void exec_image(void) {
    struct itimerval cur;
    long r = sc(SYS_getitimer, 0, (long)&cur, 0, 0, 0, 0);
    line("exec_getitimer", r);
    line("exec_kept_sec", cur.value.sec >= 90);
    line("exec_kept_pos", cur.value.sec > 0 || cur.value.usec > 0);
    line("exec_interval_us", cur.interval.usec);
    line("exec_alarm_cancel", sc(SYS_alarm, 0, 0, 0, 0, 0, 0) >= 90);
    finish(7);
}

static volatile int thread_done;
static volatile long thread_ret = 1, thread_ready;

static void thread_main(long unused) {
    (void)unused;
    // The thread inherits the main thread's blocked SIGALRM: unblock it here.
    unsigned long unblock = 1UL << (SIGALRM - 1);
    sc(SYS_rt_sigprocmask, 1 /* SIG_UNBLOCK */, (long)&unblock, 0, 8, 0, 0);
    thread_ready = 1;
    thread_ret = sc(SYS_pause, 0, 0, 0, 0, 0, 0);
    thread_done = 1;
    sc(SYS_futex, (long)&thread_done, 1 /* FUTEX_WAKE */, 1, 0, 0, 0);
}

void start_c(long *sp) {
    long argc = sp[0];
    char **argv = (char **)(sp + 1);
    char **envp = argv + argc + 1;
    if (argc > 1) exec_image();

    struct kernel_sigaction act = {(void *)on_alarm, 0x04000000 /* SA_RESTORER */, (void *)restorer, 0};
    if (sc(SYS_rt_sigaction, SIGALRM, (long)&act, 0, 8, 0, 0) != 0) finish(90);

    // alarm: nothing armed, then the remaining seconds rounded to nearest
    // with a floor of 1 for any non-zero remainder (alarm(2)).
    line("alarm_first", sc(SYS_alarm, 5, 0, 0, 0, 0, 0));
    line("alarm_remaining", sc(SYS_alarm, 3, 0, 0, 0, 0, 0));
    line("alarm_cancel", sc(SYS_alarm, 0, 0, 0, 0, 0, 0));
    line("alarm_after_cancel", sc(SYS_alarm, 0, 0, 0, 0, 0, 0));

    // Rounding boundaries with >=100 ms margin from .500 s so jitter cannot flip a line.
    set_real(5200000, 0, 0);
    line("alarm_round_5200ms", sc(SYS_alarm, 0, 0, 0, 0, 0, 0));
    set_real(5400000, 0, 0);
    line("alarm_round_5400ms", sc(SYS_alarm, 0, 0, 0, 0, 0, 0));
    set_real(5600000, 0, 0);
    line("alarm_round_5600ms", sc(SYS_alarm, 0, 0, 0, 0, 0, 0));
    set_real(1400000, 0, 0);
    line("alarm_round_1400ms", sc(SYS_alarm, 0, 0, 0, 0, 0, 0));

    // A cancelled alarm never fires.
    set_real(200000, 0, 0);
    line("cancel_ret", sc(SYS_alarm, 0, 0, 0, 0, 0, 0));
    sleep_ms(300);
    line("cancel_alarms", alarms);

    // getitimer: remaining value and the exact interval; old value on swap.
    struct itimerval cur, old;
    // 100.5 s: whole seconds stay exact under any scheduling delay < 0.5 s.
    line("set_ret", set_real(100500000, 300000, 0));
    line("get_ret", sc(SYS_getitimer, 0, (long)&cur, 0, 0, 0, 0));
    line("get_sec", cur.value.sec);
    line("get_usec_pos", cur.value.usec > 0);
    line("get_interval_sec", cur.interval.sec);
    line("get_interval_usec", cur.interval.usec);
    line("swap_ret", set_real(0, 0, &old));
    line("swap_old_sec", old.value.sec);
    line("swap_old_interval_usec", old.interval.usec);
    sc(SYS_getitimer, 0, (long)&cur, 0, 0, 0, 0);
    line("disarmed_sec", cur.value.sec);
    line("disarmed_usec", cur.value.usec);
    line("bad_which", sc(SYS_getitimer, 3, (long)&cur, 0, 0, 0, 0));
    struct itimerval bad = {{0, 0}, {0, 1000000}};
    line("bad_usec", sc(SYS_setitimer, 0, (long)&bad, 0, 0, 0, 0));

    // alarm then pause: pause returns EINTR after the handler ran.
    alarms = 0;
    set_real(30000, 0, 0);
    line("pause_ret", sc(SYS_pause, 0, 0, 0, 0, 0, 0));
    line("pause_alarms", alarms);
    sc(SYS_getitimer, 0, (long)&cur, 0, 0, 0, 0);
    line("oneshot_disarmed", cur.value.sec + cur.value.usec);

    // Interval ticks: three pauses, three expiries.
    alarms = 0;
    set_real(10000, 10000, 0);
    long eintr = 0;
    for (int i = 0; i < 3; i++) eintr += sc(SYS_pause, 0, 0, 0, 0, 0, 0) == -EINTR;
    set_real(0, 0, 0);
    line("interval_eintr", eintr);
    // A slow CPU may see a fourth period before the disarm, as Linux would.
    line("interval_alarms_at_least_3", alarms >= 3);

    // Fork: the child starts with no timer; the parent keeps its own.
    set_real(100000000, 0, 0);
    long pid = sc(SYS_fork, 0, 0, 0, 0, 0, 0);
    if (pid == 0) {
        sc(SYS_getitimer, 0, (long)&cur, 0, 0, 0, 0);
        sc(SYS_exit, cur.value.sec == 0 && cur.value.usec == 0 ? 0 : 1, 0, 0, 0, 0, 0);
    }
    int status = -1;
    sc(SYS_wait4, pid, (long)&status, 0, 0, 0, 0);
    line("fork_child_cleared", status == 0);
    sc(SYS_getitimer, 0, (long)&cur, 0, 0, 0, 0);
    line("fork_parent_kept", cur.value.sec >= 90);
    set_real(0, 0, 0);

    // Two live threads: the main thread blocks SIGALRM, so the expiry goes
    // to the other thread, whose pause returns EINTR after its handler.
    unsigned long block = 1UL << (SIGALRM - 1);
    sc(SYS_rt_sigprocmask, 0 /* SIG_BLOCK */, (long)&block, 0, 8, 0, 0);
    long main_tid = sc(SYS_gettid, 0, 0, 0, 0, 0, 0);
    long *stack = (long *)sc(SYS_mmap, 0, 65536, 3, 0x22, -1, 0);
    long *top = stack + 65536 / 8;
    *--top = (long)thread_main;
    *--top = 0;
    alarms = 0;
    alarm_tid = 0;
    if (thread_spawn(CLONE_THREAD_FLAGS, top) < 0) finish(91);
    while (!thread_ready) {
    }
    sleep_ms(20);
    // Armed after the thread is already in pause. The main thread then waits
    // in a futex with no timeout, a wait the itimer does not cover: only the
    // arm's own wake of the paused thread lets the thread see the timer.
    set_real(30000, 0, 0);
    while (!thread_done) sc(SYS_futex, (long)&thread_done, 0 /* FUTEX_WAIT */, 0, 0, 0, 0);
    line("thread_pause_ret", thread_ret);
    line("thread_alarms", alarms);
    line("thread_took_it", alarm_tid != 0 && alarm_tid != main_tid);
    unsigned long unblock = block;
    sc(SYS_rt_sigprocmask, 1 /* SIG_UNBLOCK */, (long)&unblock, 0, 8, 0, 0);

    // exec keeps the timer.
    set_real(100000000, 250000, 0);
    char *args[] = {argv[0], "exec", 0};
    sc(SYS_execve, (long)argv[0], (long)args, (long)envp, 0, 0, 0);
    finish(92);
}

__asm__(".globl _start\n_start:\n mov %rsp,%rdi\n and $-16,%rsp\n call start_c\n hlt\n");
