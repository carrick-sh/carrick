// #3981 / PR #4273 review P0 (x86 KVM end-to-end): a leaver thread unblocks
// SIGALRM, arms ITIMER_REAL, and raw-exits before expiry while a sibling sleeps
// interruptibly in futex_wait with SIGALRM unblocked. The sibling must wake
// with -EINTR, run its SIGALRM handler, and let the group carry on cleanly.
// Raw syscalls only (no libc).
//
// Expected native Linux oracle: stdout "A\n", exit 0.
// Failure exits:
//   90 rt_sigaction failed
//   91 rt_sigprocmask failed
//   92 clone failed
//   93 setitimer failed
//   94 sleeper futex_wait returned unexpected error or timed out without SIGALRM
//   95 handler did not run on the sibling thread
static long sc(long n, long a, long b, long c, long d, long e, long f) {
    register long r10 __asm__("r10") = d;
    register long r8 __asm__("r8") = e;
    register long r9 __asm__("r9") = f;
    long ret;
    __asm__ volatile(
        "syscall"
        : "=a"(ret)
        : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9)
        : "rcx", "r11", "memory");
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
#define SYS_nanosleep 35
#define SYS_setitimer 38
#define SYS_exit 60
#define SYS_gettid 186
#define SYS_futex 202
#define SYS_exit_group 231

#define SIGALRM 14
#define EINTR 4
#define FUTEX_WAIT 0
#define FUTEX_WAKE 1
#define CLONE_THREAD_FLAGS 0x50f00 /* VM | FS | FILES | SIGHAND | THREAD | SYSVSEM */

struct kernel_sigaction {
    void *handler;
    unsigned long flags;
    void *restorer;
    unsigned long mask;
};
struct timeval { long sec, usec; };
struct itimerval { struct timeval interval, value; };

static volatile long alarms;
static volatile long alarm_tid;
static volatile long sleeper_tid;
static volatile int sleeper_ready;
static volatile int done;
static int wait_word;

static void finish(long code) {
    sc(SYS_exit_group, code, 0, 0, 0, 0, 0);
    __builtin_unreachable();
}

static void on_alarm(int sig) {
    (void)sig;
    alarm_tid = sc(SYS_gettid, 0, 0, 0, 0, 0, 0);
    alarms++;
}

static void sleep_ms(long ms) {
    long ts[2] = {ms / 1000, (ms % 1000) * 1000000};
    while (sc(SYS_nanosleep, (long)ts, (long)ts, 0, 0, 0, 0) == -EINTR) {
    }
}

static void sleeper_main(long unused) {
    (void)unused;
    sleeper_tid = sc(SYS_gettid, 0, 0, 0, 0, 0, 0);
    unsigned long unblock = 1UL << (SIGALRM - 1);
    if (sc(SYS_rt_sigprocmask, 1 /* SIG_UNBLOCK */, (long)&unblock, 0, 8, 0, 0) != 0) {
        finish(91);
    }
    __atomic_store_n(&sleeper_ready, 1, __ATOMIC_RELEASE);
    sc(SYS_futex, (long)&sleeper_ready, FUTEX_WAKE, 1, 0, 0, 0);

    long deadline[2] = {5, 0};
    long r = sc(SYS_futex, (long)&wait_word, FUTEX_WAIT, 0, (long)deadline, 0, 0);
    struct itimerval off = {{0, 0}, {0, 0}};
    sc(SYS_setitimer, 0, (long)&off, 0, 0, 0, 0);
    if (r != -EINTR || __atomic_load_n(&alarms, __ATOMIC_ACQUIRE) < 1) {
        finish(94);
    }
    if (__atomic_load_n(&alarm_tid, __ATOMIC_ACQUIRE) != sleeper_tid) {
        finish(95);
    }
    __atomic_store_n(&done, 1, __ATOMIC_RELEASE);
    sc(SYS_futex, (long)&done, FUTEX_WAKE, 1, 0, 0, 0);
}

static void leaver_main(long unused) {
    (void)unused;
    unsigned long unblock = 1UL << (SIGALRM - 1);
    if (sc(SYS_rt_sigprocmask, 1 /* SIG_UNBLOCK */, (long)&unblock, 0, 8, 0, 0) != 0) {
        finish(91);
    }
    // 20 ms initial + 20 ms repeat so the sleeper still observes SIGALRM even
    // if extreme scheduling delay fires the first tick before raw exit returns.
    struct itimerval it = {{0, 20000}, {0, 20000}};
    if (sc(SYS_setitimer, 0, (long)&it, 0, 0, 0, 0) != 0) {
        finish(93);
    }
    sc(SYS_exit, 0, 0, 0, 0, 0, 0);
    __builtin_unreachable();
}

static void spawn(void (*entry)(long)) {
    long *stack = (long *)sc(SYS_mmap, 0, 65536, 3, 0x22, -1, 0);
    if ((long)stack < 0) {
        finish(92);
    }
    long *top = stack + 65536 / 8;
    *--top = (long)entry;
    *--top = 0;
    if (thread_spawn(CLONE_THREAD_FLAGS, top) < 0) {
        finish(92);
    }
}

void start_c(long *sp) {
    (void)sp;
    struct kernel_sigaction act = {
        (void *)on_alarm,
        0x04000000 /* SA_RESTORER */,
        (void *)restorer,
        0,
    };
    if (sc(SYS_rt_sigaction, SIGALRM, (long)&act, 0, 8, 0, 0) != 0) {
        finish(90);
    }
    // Main thread blocks SIGALRM so delivery belongs to the unblocked siblings.
    unsigned long block = 1UL << (SIGALRM - 1);
    if (sc(SYS_rt_sigprocmask, 0 /* SIG_BLOCK */, (long)&block, 0, 8, 0, 0) != 0) {
        finish(91);
    }
    spawn(sleeper_main);
    while (__atomic_load_n(&sleeper_ready, __ATOMIC_ACQUIRE) == 0) {
        sc(SYS_futex, (long)&sleeper_ready, FUTEX_WAIT, 0, 0, 0, 0);
    }
    sleep_ms(10);
    spawn(leaver_main);
    long deadline[2] = {6, 0};
    while (__atomic_load_n(&done, __ATOMIC_ACQUIRE) == 0) {
        long r = sc(SYS_futex, (long)&done, FUTEX_WAIT, 0, (long)deadline, 0, 0);
        if (r != 0 && r != -11 /* EAGAIN */ && r != -EINTR) {
            finish(94);
        }
    }
    static const char msg[2] = "A\n";
    sc(SYS_write, 1, (long)msg, 2, 0, 0, 0);
    finish(0);
}

__asm__(".globl _start\n"
        "_start:\n"
        " mov %rsp, %rdi\n"
        " and $-16, %rsp\n"
        " call start_c\n"
        " hlt\n");
