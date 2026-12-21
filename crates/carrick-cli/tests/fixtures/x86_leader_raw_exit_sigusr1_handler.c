// #3981 acceptance witness (x86): a non-last thread-group leader raw-exits
// while a process-directed SIGUSR1 is pending; the surviving worker thread's
// SIGUSR1 handler runs and finishes the group. Raw syscalls only (no libc).
//
// Expected native Linux oracle: stdout "H\n", exit 7.
// Failure exits:
//   90 rt_sigaction failed
//   91 rt_sigprocmask failed
//   92 clone failed
//   93 getpid/gettid/kill failed
//   94 worker futex_wait did not see EINTR or handler did not run
//   95 handler ran on the wrong thread (leader instead of worker)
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
#define SYS_getpid 39
#define SYS_exit 60
#define SYS_kill 62
#define SYS_gettid 186
#define SYS_futex 202
#define SYS_exit_group 231

#define SIGUSR1 10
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

static volatile long leader_tid;
static volatile long handler_calls;
static volatile long handler_tid;
static volatile int worker_ready;
static int wait_word;

static void finish(long code) {
    sc(SYS_exit_group, code, 0, 0, 0, 0, 0);
    __builtin_unreachable();
}

static void on_usr1(int sig) {
    (void)sig;
    handler_tid = sc(SYS_gettid, 0, 0, 0, 0, 0, 0);
    handler_calls++;
}

static void sleep_ms(long ms) {
    long ts[2] = {ms / 1000, (ms % 1000) * 1000000};
    while (sc(SYS_nanosleep, (long)ts, (long)ts, 0, 0, 0, 0) == -EINTR) {
    }
}

static void worker_main(long unused) {
    (void)unused;
    unsigned long unblock = 1UL << (SIGUSR1 - 1);
    if (sc(SYS_rt_sigprocmask, 1 /* SIG_UNBLOCK */, (long)&unblock, 0, 8, 0, 0) != 0) {
        finish(91);
    }
    __atomic_store_n(&worker_ready, 1, __ATOMIC_RELEASE);
    sc(SYS_futex, (long)&worker_ready, FUTEX_WAKE, 1, 0, 0, 0);

    long deadline[2] = {5, 0};
    while (__atomic_load_n(&handler_calls, __ATOMIC_ACQUIRE) == 0) {
        long r = sc(SYS_futex, (long)&wait_word, FUTEX_WAIT, 0, (long)deadline, 0, 0);
        if (r != 0 && r != -EINTR) {
            finish(94);
        }
    }
    if (__atomic_load_n(&handler_tid, __ATOMIC_ACQUIRE) == leader_tid) {
        finish(95);
    }
    static const char msg[2] = "H\n";
    sc(SYS_write, 1, (long)msg, 2, 0, 0, 0);
    finish(7);
}

void start_c(long *sp) {
    (void)sp;
    struct kernel_sigaction act = {
        (void *)on_usr1,
        0x04000000 /* SA_RESTORER */,
        (void *)restorer,
        0,
    };
    if (sc(SYS_rt_sigaction, SIGUSR1, (long)&act, 0, 8, 0, 0) != 0) {
        finish(90);
    }
    unsigned long block = 1UL << (SIGUSR1 - 1);
    if (sc(SYS_rt_sigprocmask, 0 /* SIG_BLOCK */, (long)&block, 0, 8, 0, 0) != 0) {
        finish(91);
    }
    long pid = sc(SYS_getpid, 0, 0, 0, 0, 0, 0);
    leader_tid = sc(SYS_gettid, 0, 0, 0, 0, 0, 0);
    if (pid <= 0 || leader_tid <= 0) {
        finish(93);
    }

    long *stack = (long *)sc(SYS_mmap, 0, 65536, 3, 0x22, -1, 0);
    if ((long)stack < 0) {
        finish(92);
    }
    long *top = stack + 65536 / 8;
    *--top = (long)worker_main;
    *--top = 0;
    if (thread_spawn(CLONE_THREAD_FLAGS, top) < 0) {
        finish(92);
    }
    while (__atomic_load_n(&worker_ready, __ATOMIC_ACQUIRE) == 0) {
        sc(SYS_futex, (long)&worker_ready, FUTEX_WAIT, 0, 0, 0, 0);
    }
    // Give the worker time to enter futex_wait before the leader queues SIGUSR1 and exits.
    sleep_ms(10);
    if (sc(SYS_kill, pid, SIGUSR1, 0, 0, 0, 0) != 0) {
        finish(93);
    }
    // Raw exit of the non-last thread-group leader: retires as zombie while
    // SIGUSR1 is pending for the worker.
    sc(SYS_exit, 0, 0, 0, 0, 0, 0);
    __builtin_unreachable();
}

__asm__(".globl _start\n"
        "_start:\n"
        " mov %rsp, %rdi\n"
        " and $-16, %rsp\n"
        " call start_c\n"
        " hlt\n");
