/*
 * A signal another thread sends in ring ends the root's blocked host read
 * (#4350). One source for both ISAs, compared with a native run.
 *
 * First the root and a sibling thread both wait on stdin for ever, and both
 * can take SIGALRM. The sibling waits in ppoll, the root in ppoll and then in
 * epoll_pwait. Each kill(getpid(), SIGALRM) runs one handler and ends that one
 * thread's wait:
 *
 *   poll, epoll                  the root takes every one of ROUNDS signals;
 *   poll-blocked, epoll-blocked  the root blocks SIGALRM: the sibling does.
 *
 * The other thread's wait never returns: a wait that ends without a handler
 * would show as EINTR.
 *
 * Then the root blocks in read(0) on a pipe nobody writes and is the only
 * thread that takes signals: the sibling and the worker block them all. Every
 * step waits on a futex the handler wakes, so a signal that never reaches the
 * root hangs its step:
 *
 *   thread     tgkill(root, SIGUSR1), SA_RESTART: the handler runs, the read
 *              restarts.
 *   process    kill(getpid(), SIGUSR1).
 *   job        SIGCHLD of the root's child stopping, then continuing. The
 *              child waits in ppoll on stdin all the while.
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
    NR_FUTEX = 202, NR_TGKILL = 234, NR_PPOLL = 271, NR_EPOLL_CREATE1 = 291,
    NR_EPOLL_CTL = 233, NR_EPOLL_PWAIT = 281, NR_EXIT = 60, NR_DUP = 32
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
    NR_FUTEX = 98, NR_TGKILL = 131, NR_PPOLL = 73, NR_EPOLL_CREATE1 = 20,
    NR_EPOLL_CTL = 21, NR_EPOLL_PWAIT = 22, NR_EXIT = 93, NR_DUP = 23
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

#define ROUNDS 4
#define SHARED_STEPS 4
#define THREAD_FLAGS 0x50f00UL /* VM, FS, FILES, SIGHAND, THREAD, SYSVSEM */
#define FUTEX_WAIT_PRIVATE 128
#define FUTEX_WAKE_PRIVATE 129
#define EINTR 4
#define EAGAIN 11
#define SIGKILL 9
#define SIGUSR1 10
#define SIGUSR2 12
#define SIGALRM 14
#define SIGTERM 15
#define SIGCHLD 17
#define SIGCONT 18
#define SIGSTOP 19
#define SIGVTALRM 26
#define SIGWINCH 28
#define BIT(signal) (1UL << ((signal) - 1))
#define SIG_BLOCK 0
#define SIG_UNBLOCK 1
#define SA_RESTORER 0x04000000UL
#define SA_RESTART 0x10000000UL
#define SA_NODEFER 0x40000000UL

static volatile u32 handled[32]; /* by signal number; a futex word each */
static volatile u32 interrupting;
static volatile u32 returned;
static i64 root;
static i64 child;
static i64 sibling;
static int epoll;
/* Room for ROUNDS nested SIGALRM frames. */
__attribute__((aligned(16))) static unsigned char worker_stack[ROUNDS * 16384];
__attribute__((aligned(16))) static unsigned char sibling_stack[ROUNDS * 16384];

/* The shared-wait steps, for the root (0) and the sibling (1). Linux lets a
 * thread that is returning from a handler, or was just born, take a signal
 * meant for another. So a step's first signal leaves only when both threads
 * are `ready`: past every earlier handler, with only waits ahead. */
enum { ROOT, SIBLING };
static volatile u32 step;         /* the last step to begin; a futex word */
static volatile u32 ready[2];     /* the last step each has begun; futex words */
static volatile u32 ending;       /* the last step to end */
static volatile u32 left[2];      /* the last step each thread has left */
static volatile u32 taken[2];     /* SIGALRM handlers each has run */
static volatile u32 ran[2];       /* handlers each has run */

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
    u64 frame = (u64)__builtin_frame_address(0);
    int who = frame - (u64)sibling_stack < sizeof(sibling_stack) ? SIBLING : ROOT;
    ran[who]++;
    if (signal == SIGALRM) {
        taken[who]++;
    }
    /* One signal at a time, so one handler at a time. */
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

struct pollfd {
    int fd;
    short events, revents;
};

static void publish(volatile u32 *word, u32 now) {
    __atomic_store_n(word, now, __ATOMIC_SEQ_CST);
    sys(NR_FUTEX, (u64)word, FUTEX_WAKE_PRIVATE, 2, 0);
}

static void await(volatile u32 *word, u32 now) {
    u32 seen;
    while ((seen = __atomic_load_n(word, __ATOMIC_SEQ_CST)) < now) {
        sys(NR_FUTEX, (u64)word, FUTEX_WAIT_PRIVATE, seen, 0);
    }
}

/* Wait on stdin until the step ends. Only a handler this thread ran may end a
 * wait. */
static void shared_step(int who, u32 now) {
    await(&step, now);
    publish(&ready[who], now);
    while (__atomic_load_n(&ending, __ATOMIC_SEQ_CST) < now) {
        u32 before = ran[who];
        i64 got;
        if (now > 2 && who == ROOT) {
            u32 event[4];
            got = sys(NR_EPOLL_PWAIT, (u64)epoll, (u64)event, 1, (u64)-1);
        } else {
            struct pollfd input = {0, 1, 0};
            got = sys(NR_PPOLL, (u64)&input, 1, 0, 0);
        }
        if (got != -EINTR) {
            die(33);
        }
        if (ran[who] == before) {
            die(34);
        }
    }
}

/* Send ROUNDS signals to the process while both threads wait: `taker` takes
 * them all. Then end the step. */
static void run_shared_step(u32 now, int taker, const char *name) {
    static u32 alarms, leaves;
    publish(&step, now);
    await(&ready[ROOT], now);
    await(&ready[SIBLING], now);
    u32 took = taken[taker];
    for (int round = 0; round < ROUNDS; round++) {
        send(NR_KILL, (u64)root, SIGALRM, 0);
        handled_reaches(SIGALRM, ++alarms);
    }
    if (taken[taker] != took + ROUNDS) {
        die(35);
    }
    __atomic_store_n(&ending, now, __ATOMIC_SEQ_CST);
    /* A signal taken on the way into a wait ends none, so send until each
     * thread has left the step. */
    for (int who = ROOT; who <= SIBLING; who++) {
        i64 tid = who == ROOT ? root : sibling;
        while (__atomic_load_n(&left[who], __ATOMIC_SEQ_CST) != now) {
            send(NR_TGKILL, (u64)root, (u64)tid, SIGVTALRM);
            handled_reaches(SIGVTALRM, ++leaves);
            i64 rest[2] = {0, 60000000};
            while (sys(NR_PPOLL, 0, 0, (u64)rest, 0) == -EINTR) {
            }
        }
    }
    say(name);
}

static __attribute__((noreturn)) void sibling_entry(void) {
    for (u32 now = 1; now <= SHARED_STEPS; now++) {
        shared_step(SIBLING, now);
        __atomic_store_n(&left[SIBLING], now, __ATOMIC_SEQ_CST);
    }
    /* The worker may still have a SIGVTALRM on its way. */
    await(&step, SHARED_STEPS + 1);
    mask(SIG_BLOCK, ~0UL);
    publish(&ready[SIBLING], SHARED_STEPS + 1);
    for (;;) {
        sys(NR_EXIT, 0, 0, 0, 0);
    }
}

static __attribute__((noreturn)) void worker_entry(void) {
    /* Every signal here is sent by this thread, and none is for it. */
    mask(SIG_BLOCK, ~0UL);
    run_shared_step(1, ROOT, "poll\n");
    run_shared_step(2, SIBLING, "poll-blocked\n");
    run_shared_step(3, ROOT, "epoll\n");
    run_shared_step(4, SIBLING, "epoll-blocked\n");
    publish(&step, SHARED_STEPS + 1);
    await(&ready[SIBLING], SHARED_STEPS + 1);

    u32 usr1 = 0;
    u32 chld = 0;
    u32 term = 0;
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
    while (!__atomic_load_n(&returned, __ATOMIC_ACQUIRE)) {
        send(NR_TGKILL, (u64)root, (u64)root, SIGTERM);
        handled_reaches(SIGTERM, ++term);
    }
    /* The root ends the group. */
    static volatile u32 never;
    for (;;) {
        sys(NR_FUTEX, (u64)&never, FUTEX_WAIT_PRIVATE, 0, 0);
    }
}

/* Both threads start here; each knows itself by its stack. */
static __attribute__((noreturn, used)) void thread_entry(void) {
    if ((u64)__builtin_frame_address(0) - (u64)sibling_stack < sizeof(sibling_stack)) {
        sibling_entry();
    }
    worker_entry();
}

static i64 spawn(unsigned char *stack) {
    u64 top = (u64)(stack + sizeof(worker_stack));
    i64 tid;
#if defined(__x86_64__)
    __asm__ volatile("syscall\n"
                     "test %%eax, %%eax\n"
                     "jnz 1f\n"
                     "xor %%ebp, %%ebp\n"
                     "call thread_entry\n"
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
                     "bl thread_entry\n"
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
        /* A stop and a continue run no handler: this wait never returns. */
        struct pollfd input = {0, 1, 0};
        sys(NR_PPOLL, (u64)&input, 1, 0, 0);
        die(37);
    }
    if (child < 0) {
        die(27);
    }
    handle(SIGUSR1, SA_RESTART);
    handle(SIGCHLD, SA_RESTART);
    /* The next SIGALRM may leave while this one's handler still runs: the
     * same thread must be able to take it, nested. */
    handle(SIGALRM, SA_RESTART | SA_NODEFER);
    handle(SIGVTALRM, SA_RESTART);
    handle(SIGTERM, 0);
    epoll = (int)sys(NR_EPOLL_CREATE1, 0, 0, 0, 0);
    u32 input[4] = {1, 0, 0, 0};
    /* Of a duplicate: Carrick's ARM64 host half refuses fd 0 itself. */
    i64 copy = sys(NR_DUP, 0, 0, 0, 0);
    if (epoll < 0 || copy < 0 ||
        sys(NR_EPOLL_CTL, (u64)epoll, 1, (u64)copy, (u64)input) != 0) {
        die(36);
    }
    sibling = spawn(sibling_stack);
    if (sibling <= 0) {
        die(28);
    }
    mask(SIG_BLOCK, BIT(SIGUSR2));
    if (spawn(worker_stack) <= 0) {
        die(28);
    }

    for (u32 now = 1; now <= SHARED_STEPS; now++) {
        shared_step(ROOT, now);
        /* The sibling is the only one who can take SIGALRM in steps 2 and 4. */
        mask(now % 2 ? SIG_BLOCK : SIG_UNBLOCK, BIT(SIGALRM));
        __atomic_store_n(&left[ROOT], now, __ATOMIC_SEQ_CST);
    }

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
