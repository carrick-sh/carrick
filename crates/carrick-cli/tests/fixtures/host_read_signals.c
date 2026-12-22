/*
 * A signal another thread sends in ring ends the root's blocked host read
 * (#4350). One source for both ISAs, compared with a native run.
 *
 * The root blocks in read(0) on a pipe nobody writes and is the only thread
 * that takes signals; the worker blocks them all. Every step waits on a futex
 * the handler wakes, so a signal that never reaches the root hangs its step:
 *
 *   thread     tgkill(root, SIGUSR1), SA_RESTART: the handler runs, the read
 *              restarts.
 *   process    kill(getpid(), SIGUSR1).
 *   job        SIGCHLD of the root's child stopping, then continuing.
 *   held       SIGUSR2, which the root blocks, and SIGWINCH, ignored by
 *              default, end nothing; the next SIGUSR1 still arrives.
 *   child      SIGCHLD of the child's exit.
 *   interrupt  tgkill(root, SIGTERM), no SA_RESTART: the read returns EINTR,
 *              which it must not do before this step.
 *
 * thread, process and job repeat ROUNDS times: the next signal leaves while
 * the root goes back into the read, so rounds also meet the wait as it is
 * being enrolled. The root then exits 0. Exits 20..49 name the failed check.
 * No sleeps, no polling, no sched_yield.
 */

typedef unsigned long u64;
typedef long i64;
typedef unsigned int u32;

#if defined(__x86_64__)
enum {
    NR_READ = 0, NR_WRITE = 1, NR_SIGACTION = 13, NR_SIGPROCMASK = 14,
    NR_GETPID = 39, NR_CLONE = 56, NR_EXIT_GROUP = 231, NR_WAIT4 = 61, NR_KILL = 62,
    NR_FUTEX = 202, NR_TGKILL = 234
};
static inline i64 sys(u64 nr, u64 a0, u64 a1, u64 a2, u64 a3) {
    i64 ret;
    register u64 r10 __asm__("r10") = a3;
    register u64 r8 __asm__("r8") = 0;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(nr), "D"(a0), "S"(a1), "d"(a2), "r"(r10), "r"(r8)
                     : "rcx", "r11", "memory");
    return ret;
}
__asm__(".global restorer\nrestorer:\n mov $15, %eax\n syscall\n ud2\n");
#elif defined(__aarch64__)
enum {
    NR_READ = 63, NR_WRITE = 64, NR_SIGACTION = 134, NR_SIGPROCMASK = 135,
    NR_GETPID = 172, NR_CLONE = 220, NR_EXIT_GROUP = 94, NR_WAIT4 = 260, NR_KILL = 129,
    NR_FUTEX = 98, NR_TGKILL = 131
};
static inline i64 sys(u64 nr, u64 a0, u64 a1, u64 a2, u64 a3) {
    register u64 x8 __asm__("x8") = nr;
    register i64 x0 __asm__("x0") = (i64)a0;
    register u64 x1 __asm__("x1") = a1;
    register u64 x2 __asm__("x2") = a2;
    register u64 x3 __asm__("x3") = a3;
    register u64 x4 __asm__("x4") = 0;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x8)
                     : "memory");
    return x0;
}
__asm__(".global restorer\nrestorer:\n mov x8, #139\n svc #0\n brk #0\n");
#endif
extern void restorer(void);

#define ROUNDS 32
#define THREAD_FLAGS 0x50f00UL /* VM, FS, FILES, SIGHAND, THREAD, SYSVSEM */
#define FUTEX_WAIT_PRIVATE 128
#define FUTEX_WAKE_PRIVATE 129
#define EINTR 4
#define EAGAIN 11
#define SIGKILL 9
#define SIGUSR1 10
#define SIGUSR2 12
#define SIGTERM 15
#define SIGCHLD 17
#define SIGCONT 18
#define SIGSTOP 19
#define SIGWINCH 28
#define BIT(signal) (1UL << ((signal) - 1))
#define SIG_BLOCK 0
#define SIG_UNBLOCK 1
#define SA_RESTORER 0x04000000UL
#define SA_RESTART 0x10000000UL

static volatile u32 handled[32]; /* by signal number; a futex word each */
static volatile u32 interrupting;
static volatile u32 returned;
static i64 root;
static i64 child;
__attribute__((aligned(16))) static unsigned char worker_stack[32768];

static __attribute__((noreturn)) void die(u64 code) {
    for (;;) {
        sys(NR_EXIT_GROUP, code, 0, 0, 0);
    }
}

static void say(const char *text) {
    u64 len = 0;
    while (text[len]) {
        len++;
    }
    sys(NR_WRITE, 1, (u64)text, len, 0);
}

static void on_signal(int signal) {
    /* Only the root runs handlers. */
    __atomic_store_n(&handled[signal], handled[signal] + 1, __ATOMIC_RELEASE);
    sys(NR_FUTEX, (u64)&handled[signal], FUTEX_WAKE_PRIVATE, 1, 0);
}

static void handled_reaches(int signal, u32 count) {
    for (;;) {
        u32 now = __atomic_load_n(&handled[signal], __ATOMIC_ACQUIRE);
        if (now == count) {
            return;
        }
        if (now > count) {
            die(20);
        }
        i64 r = sys(NR_FUTEX, (u64)&handled[signal], FUTEX_WAIT_PRIVATE, now, 0);
        if (r != 0 && r != -EAGAIN && r != -EINTR) {
            die(21);
        }
    }
}

static void handle(int signal, u64 flags) {
    struct {
        u64 handler, flags, restorer, mask;
    } act = {(u64)&on_signal, flags | SA_RESTORER, (u64)&restorer, 0};
    if (sys(NR_SIGACTION, (u64)signal, (u64)&act, 0, 8) != 0) {
        die(22);
    }
}

static void mask(u64 how, u64 set) {
    if (sys(NR_SIGPROCMASK, how, (u64)&set, 0, 8) != 0) {
        die(23);
    }
}

static void send(u64 nr, u64 a0, u64 a1, u64 a2) {
    if (sys(nr, a0, a1, a2, 0) != 0) {
        die(26);
    }
}

static __attribute__((noreturn, used)) void worker_entry(void) {
    u32 usr1 = 0;
    u32 chld = 0;
    for (int round = 0; round < ROUNDS; round++) {
        send(NR_TGKILL, (u64)root, (u64)root, SIGUSR1);
        handled_reaches(SIGUSR1, ++usr1);
    }
    say("thread\n");

    for (int round = 0; round < ROUNDS; round++) {
        send(NR_KILL, (u64)root, SIGUSR1, 0);
        handled_reaches(SIGUSR1, ++usr1);
    }
    say("process\n");

    for (int round = 0; round < ROUNDS; round++) {
        send(NR_KILL, (u64)child, SIGSTOP, 0);
        handled_reaches(SIGCHLD, ++chld);
        send(NR_KILL, (u64)child, SIGCONT, 0);
        handled_reaches(SIGCHLD, ++chld);
    }
    say("job\n");

    send(NR_TGKILL, (u64)root, (u64)root, SIGUSR2);
    send(NR_TGKILL, (u64)root, (u64)root, SIGWINCH);
    send(NR_TGKILL, (u64)root, (u64)root, SIGUSR1);
    handled_reaches(SIGUSR1, ++usr1);
    say("held\n");

    send(NR_KILL, (u64)child, SIGKILL, 0);
    handled_reaches(SIGCHLD, ++chld);
    say("child\n");

    /* A signal the root takes on its way into the read interrupts nothing, so
     * send until the read has returned. */
    __atomic_store_n(&interrupting, 1, __ATOMIC_RELEASE);
    for (u32 term = 1; !__atomic_load_n(&returned, __ATOMIC_ACQUIRE); term++) {
        send(NR_TGKILL, (u64)root, (u64)root, SIGTERM);
        handled_reaches(SIGTERM, term);
    }
    /* The root ends the group. */
    static volatile u32 never;
    for (;;) {
        sys(NR_FUTEX, (u64)&never, FUTEX_WAIT_PRIVATE, 0, 0);
    }
}

static i64 spawn_worker(void) {
    u64 top = (u64)(worker_stack + sizeof(worker_stack));
    i64 tid;
#if defined(__x86_64__)
    __asm__ volatile("syscall\n"
                     "test %%eax, %%eax\n"
                     "jnz 1f\n"
                     "xor %%ebp, %%ebp\n"
                     "call worker_entry\n"
                     "1:\n"
                     : "=a"(tid)
                     : "a"((u64)NR_CLONE), "D"(THREAD_FLAGS), "S"(top), "d"(0UL)
                     : "rcx", "r11", "r8", "r10", "memory");
#else
    register u64 x0 __asm__("x0") = THREAD_FLAGS;
    register u64 x1 __asm__("x1") = top;
    register u64 x2 __asm__("x2") = 0;
    register u64 x3 __asm__("x3") = 0;
    register u64 x4 __asm__("x4") = 0;
    register u64 x8 __asm__("x8") = NR_CLONE;
    __asm__ volatile("svc #0\n"
                     "cbnz x0, 1f\n"
                     "mov x29, #0\n"
                     "bl worker_entry\n"
                     "1:\n"
                     : "+r"(x0)
                     : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x8)
                     : "memory", "x30");
    tid = (i64)x0;
#endif
    return tid;
}

static __attribute__((noreturn, used)) void main_thread(void) {
    root = sys(NR_GETPID, 0, 0, 0, 0);
    child = sys(NR_CLONE, SIGCHLD, 0, 0, 0);
    if (child == 0) {
        static volatile u32 never;
        for (;;) {
            sys(NR_FUTEX, (u64)&never, FUTEX_WAIT_PRIVATE, 0, 0);
        }
    }
    if (child < 0) {
        die(27);
    }
    handle(SIGUSR1, SA_RESTART);
    handle(SIGCHLD, SA_RESTART);
    handle(SIGTERM, 0);
    /* The worker is born blocking what only the root may take. */
    u64 roots = BIT(SIGUSR1) | BIT(SIGCHLD) | BIT(SIGTERM);
    mask(SIG_BLOCK, roots | BIT(SIGUSR2));
    if (spawn_worker() <= 0) {
        die(28);
    }
    mask(SIG_UNBLOCK, roots);

    char byte;
    i64 got = sys(NR_READ, 0, (u64)&byte, 1, 0);
    if (got != -EINTR) {
        die(29);
    }
    if (!__atomic_load_n(&interrupting, __ATOMIC_ACQUIRE)) {
        die(30); /* a restartable, blocked or ignored signal ended the read */
    }
    __atomic_store_n(&returned, 1, __ATOMIC_RELEASE);
    if (handled[SIGTERM] == 0 || handled[SIGUSR1] != 2 * ROUNDS + 1 ||
        handled[SIGCHLD] != 2 * ROUNDS + 1) {
        die(31);
    }
    int status = 0;
    if (sys(NR_WAIT4, (u64)child, (u64)&status, 0, 0) != child || status != SIGKILL) {
        die(32);
    }
    say("interrupt\n");
    die(0);
}

#if defined(__x86_64__)
__asm__(".global _start\n_start:\n xor %ebp, %ebp\n and $-16, %rsp\n call main_thread\n");
#else
__asm__(".global _start\n_start:\n mov x29, #0\n bl main_thread\n");
#endif
