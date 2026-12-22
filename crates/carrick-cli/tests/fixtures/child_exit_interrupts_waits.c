/*
 * A child's exit interrupts its parent's pipe read and futex wait, as any
 * signal does (#4362). One source for both ISAs, compared with a native run.
 *
 * Each case runs in its own forked process and prints its name when it
 * passes; `root` then repeats the first one in the run's root, whose waits the
 * host holds on ARM64. A wait nobody interrupts hangs its case. Exit
 * statuses 18..53 name the failed check.
 *
 *   read-eintr     SIGCHLD handler, no SA_RESTART: read(2) returns EINTR.
 *   read-restart   SA_RESTART: the read restarts and takes the byte that the
 *                  second child's handler writes.
 *   futex-eintr    as read-eintr, for FUTEX_WAIT.
 *   futex-restart  SA_RESTART: the wait restarts and finds the word changed.
 *   race           ROUNDS children exit at once, so their exits also meet the
 *                  parent on its way into the read. No read is lost.
 *   default        SIGCHLD at SIG_DFL, SIG_IGN, or blocked with a handler:
 *   ignored        the exit ends neither wait. A second thread first waits
 *   blocked        for the child, so the signal was sent, and only then ends
 *                  the parent's waits itself.
 *   one            two threads read and both can take SIGCHLD: the handler
 *                  runs once and at most one read is interrupted.
 *   handed-on      the main thread blocks SIGCHLD a little later in each
 *                  round, before, while or after the child exits, and waits
 *                  for the handler. A signal it was to take but blocked first
 *                  goes to the second thread. None is lost.
 *   awaited        the main thread blocks SIGCHLD and waits for it in
 *                  sigtimedwait, while the second thread, in a read, could run
 *                  its handler. Linux gives the signal to the waiter.
 *   futex-timed-sibling
 *                  a thread waits 300 ms on a word nobody changes while
 *                  TIMED_EXITS children exit at least 100 ms apart and the
 *                  main thread, in a read, runs their handler. Linux gives
 *                  the main thread the signal, so no handler runs in the
 *                  waiting thread and its wait ends with ETIMEDOUT at its
 *                  first deadline: before the last exit. stderr gets the
 *                  result, the time, the handler runs so far, and how many of
 *                  them (`own`) were in the waiting thread.
 *   timed-stop-*   a child waits 300 ms while its parent stops and continues
 *                  it at least 100 ms apart. No handler runs, so the wait
 *                  goes on with the time it had left: it ends before
 *                  STOP_ROUNDS rounds, not after the last one. A ppoll that
 *                  cannot write its time left (ppoll-const) gets 10 s and
 *                  returns EINTR at the first stop and continue.
 *   timed-stop-eintr
 *                  the timed waits Linux does not restart: epoll_wait,
 *                  sigtimedwait and, on x86, semtimedop each return EINTR at
 *                  the stop and continue.
 *
 * A handler that finds the parent short of its wait has another child exit, so
 * no case depends on when a child exits. The children's sleeps only let the
 * parent reach its wait on the first try.
 */

typedef unsigned long u64;
typedef long i64;
typedef unsigned int u32;

#if defined(__x86_64__)
enum {
    NR_READ = 0, NR_WRITE = 1, NR_CLOSE = 3, NR_SIGACTION = 13, NR_SIGPROCMASK = 14,
    NR_NANOSLEEP = 35, NR_CLONE = 56, NR_EXIT = 60, NR_WAIT4 = 61,
    NR_FUTEX = 202, NR_CLOCK_GETTIME = 228, NR_EXIT_GROUP = 231,
    NR_PIPE2 = 293, NR_KILL = 62, NR_PPOLL = 271, NR_PSELECT6 = 270,
    NR_POLL = 7, NR_SEMGET = 64, NR_SEMCTL = 66, NR_SIGTIMEDWAIT = 128,
    NR_SEMTIMEDOP = 220, NR_EPOLL_PWAIT = 281, NR_EPOLL_CREATE1 = 291
};
static inline i64 sys6(u64 nr, u64 a0, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5) {
    i64 ret;
    register u64 r10 __asm__("r10") = a3;
    register u64 r8 __asm__("r8") = a4;
    register u64 r9 __asm__("r9") = a5;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(nr), "D"(a0), "S"(a1), "d"(a2), "r"(r10), "r"(r8),
                       "r"(r9)
                     : "rcx", "r11", "memory");
    return ret;
}
__asm__(".global restorer\nrestorer:\n mov $15, %eax\n syscall\n ud2\n");
#elif defined(__aarch64__)
enum {
    NR_READ = 63, NR_WRITE = 64, NR_CLOSE = 57, NR_SIGACTION = 134, NR_SIGPROCMASK = 135,
    NR_NANOSLEEP = 101, NR_CLONE = 220, NR_EXIT = 93, NR_WAIT4 = 260,
    NR_FUTEX = 98, NR_CLOCK_GETTIME = 113, NR_EXIT_GROUP = 94,
    NR_PIPE2 = 59, NR_KILL = 129, NR_PPOLL = 73, NR_PSELECT6 = 72,
    NR_SEMGET = 190, NR_SEMCTL = 191, NR_SIGTIMEDWAIT = 137, NR_SEMTIMEDOP = 192,
    NR_EPOLL_PWAIT = 22, NR_EPOLL_CREATE1 = 20
};
static inline i64 sys6(u64 nr, u64 a0, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5) {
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
__asm__(".global restorer\nrestorer:\n mov x8, #139\n svc #0\n brk #0\n");
#endif
extern void restorer(void);
static inline i64 sys(u64 nr, u64 a0, u64 a1, u64 a2, u64 a3) {
    return sys6(nr, a0, a1, a2, a3, 0, 0);
}

#define ROUNDS 32
#define TIMED_EXITS 10
#define BATCHES 4 /* processes `handed-on` and `awaited` each run in */
#define HANDED_ON_ROUNDS 16
#define AWAITED_ROUNDS 2
#define AWAITED_SPARE 12
#define STOP_ROUNDS 10
#define THREAD_FLAGS 0x50f00UL /* VM, FS, FILES, SIGHAND, THREAD, SYSVSEM */
#define FUTEX_WAIT_PRIVATE 128
#define FUTEX_WAKE_PRIVATE 129
#define EINTR 4
#define ECHILD 10
#define EAGAIN 11
#define ETIMEDOUT 110
#define CLOCK_MONOTONIC 1
#define SIGCHLD 17
#define SIGCONT 18
#define SIGSTOP 19
#define WUNTRACED 2
#define SIG_BLOCK 0
#define SIG_UNBLOCK 1
#define SIG_DFL 0UL
#define SIG_IGN 1UL
#define SA_RESTORER 0x04000000UL
#define SA_RESTART 0x10000000UL

static volatile u32 handled;
static volatile u32 finished;   /* the handler forks no further child */
static volatile u32 stop_after; /* handler run that ends the wait itself */
static volatile u32 word;
static volatile u32 other_result;
static volatile u32 other_done;
static int in[2], other[2];
static i64 child;
__attribute__((aligned(16))) static unsigned char thread_stack[32768];

static __attribute__((noreturn)) void die(u64 code) {
    for (;;) {
        sys(NR_EXIT_GROUP, code, 0, 0, 0);
    }
}
static void check(int ok, u64 code) {
    if (!ok) {
        die(code);
    }
}
static void say(const char *text) {
    u64 len = 0;
    while (text[len]) {
        len++;
    }
    sys(NR_WRITE, 1, (u64)text, len, 0);
}
static void put(int fd) { check(sys(NR_WRITE, (u64)fd, (u64) "x", 1, 0) == 1, 20); }
static i64 get(int fd) {
    char byte;
    return sys(NR_READ, (u64)fd, (u64)&byte, 1, 0);
}
static void spawn_child(u64 sleep_ns) {
    i64 pid = sys(NR_CLONE, SIGCHLD, 0, 0, 0);
    if (pid == 0) {
        u64 time[2] = {0, sleep_ns};
        if (sleep_ns) {
            sys(NR_NANOSLEEP, (u64)time, 0, 0, 0);
        }
        die(0);
    }
    check(pid > 0, 21);
    child = pid;
}
/* Children for the cases whose second thread is alive when they exit. All are
 * forked before that thread starts, because a fork beside a live thread can
 * hang on Carrick's soft ARM64 CPU for a reason of its own (#4380). Each
 * sleeps the milliseconds in the byte it reads, then exits. */
static int cue[2];
static void prepare_children(u32 count) {
    check(sys(NR_PIPE2, (u64)cue, 0, 0, 0) == 0, 18);
    while (count--) {
        i64 pid = sys(NR_CLONE, SIGCHLD, 0, 0, 0);
        if (pid == 0) {
            unsigned char ms;
            sys(NR_CLOSE, (u64)cue[1], 0, 0, 0);
            if (sys(NR_READ, (u64)cue[0], (u64)&ms, 1, 0) == 1 && ms) {
                u64 time[2] = {0, ms * 1000000UL};
                sys(NR_NANOSLEEP, (u64)time, 0, 0, 0);
            }
            die(0);
        }
        check(pid > 0, 21);
    }
}
static void let_child_exit(unsigned char after_ms) {
    check(sys(NR_WRITE, (u64)cue[1], (u64)&after_ms, 1, 0) == 1, 20);
}
static void on_child(int signal) {
    (void)signal;
    u32 run = ++handled; /* one child at a time, so one handler at a time */
    if (run == stop_after) {
        __atomic_store_n(&word, 1, __ATOMIC_SEQ_CST);
        put(in[1]);
    } else if (stop_after ? run < stop_after : !finished) {
        /* Up to half a second: a slow machine reaches its wait too. */
        spawn_child(2000000UL << (run < 8 ? run : 8));
    }
}
static void handle(u64 handler, u64 flags) {
    struct {
        u64 handler, flags, restorer, mask;
    } act = {handler, flags | SA_RESTORER, (u64)&restorer, 0};
    check(sys(NR_SIGACTION, SIGCHLD, (u64)&act, 0, 8) == 0, 22);
}
static void mask(u64 how) {
    u64 set = 1UL << (SIGCHLD - 1);
    check(sys(NR_SIGPROCMASK, how, (u64)&set, 0, 8) == 0, 23);
}
static i64 wait_word(void) {
    return sys(NR_FUTEX, (u64)&word, FUTEX_WAIT_PRIVATE, 0, 0);
}
/* Ends the prepared children nobody asked to exit, with no handler run. */
static void end_children(void) {
    handle(SIG_DFL, 0);
    sys(NR_CLOSE, (u64)cue[1], 0, 0, 0);
}
static void reap(void) {
    for (;;) {
        i64 pid = sys(NR_WAIT4, (u64)-1, 0, 0, 0);
        if (pid == -ECHILD) {
            return;
        }
        check(pid > 0 || pid == -EINTR, 24);
    }
}

static void read_eintr(void) {
    handle((u64)&on_child, 0);
    spawn_child(2000000);
    i64 got = get(in[0]);
    finished = 1;
    check(got == -EINTR && handled > 0, 25);
}
static void read_restart(void) {
    stop_after = 2;
    handle((u64)&on_child, SA_RESTART);
    spawn_child(2000000);
    check(get(in[0]) == 1 && handled == 2, 26);
}
static void futex_eintr(void) {
    handle((u64)&on_child, 0);
    spawn_child(2000000);
    i64 got = wait_word();
    finished = 1;
    check(got == -EINTR && handled > 0, 27);
}
static void futex_restart(void) {
    stop_after = 2;
    handle((u64)&on_child, SA_RESTART);
    spawn_child(2000000);
    check(wait_word() == -EAGAIN && handled == 2, 28);
}
static void race(void) {
    handle((u64)&on_child, SA_RESTART);
    for (u32 round = 1; round <= ROUNDS; round++) {
        stop_after = round;
        spawn_child(0);
        check(get(in[0]) == 1 && handled == round, 29);
        reap();
    }
}

static u64 now_ms(void) {
    u64 time[2];
    check(sys(NR_CLOCK_GETTIME, CLOCK_MONOTONIC, (u64)time, 0, 0) == 0, 40);
    return time[0] * 1000 + time[1] / 1000000;
}
static void note(const char *label, u64 value) {
    char text[32];
    u32 at = sizeof(text);
    do {
        text[--at] = (char)('0' + value % 10);
        value /= 10;
    } while (value);
    u64 len = 0;
    while (label[len]) {
        len++;
    }
    sys(NR_WRITE, 2, (u64)label, len, 0);
    sys(NR_WRITE, 2, (u64)(text + at), sizeof(text) - at, 0);
}
static volatile u32 handled_by_waiter;
static void timed_wait(void) {
    u64 limit[2] = {0, 300000000};
    u64 start = now_ms();
    i64 got = sys(NR_FUTEX, (u64)&word, FUTEX_WAIT_PRIVATE, 0, (u64)limit);
    u32 exits = handled;
    u64 took = now_ms() - start;
    finished = 1;
    note("futex-timed-sibling errno=", (u64)-got);
    note(" ms=", took);
    note(" exits=", exits);
    note(" own=", handled_by_waiter);
    sys(NR_WRITE, 2, (u64) "\n", 1, 0);
    check(got == -ETIMEDOUT && took >= 299 && exits < TIMED_EXITS, 40);
    put(in[1]);
}

/* The second thread of the quiet cases, `one`, `handed-on` and
 * `futex-timed-sibling`. */
static volatile u32 reader;
static volatile u32 timed;
static __attribute__((noreturn, used)) void thread_entry(void) {
    if (timed) {
        timed_wait();
    } else if (reader) {
        i64 got = get(other[0]);
        while (got == -EINTR) {
            other_result++;
            got = get(other[0]);
        }
        check(got == 1, 30);
    } else {
        /* The child is a zombie, or already gone if SIGCHLD is ignored: its
         * exit signal has been sent. */
        i64 pid = sys(NR_WAIT4, (u64)child, 0, 0, 0);
        check(pid == child || pid == -ECHILD, 31);
        put(in[1]);
        /* The parent goes from the read to the futex. */
        check(get(other[0]) == 1, 32);
        __atomic_store_n(&word, 1, __ATOMIC_SEQ_CST);
        sys(NR_FUTEX, (u64)&word, FUTEX_WAKE_PRIVATE, 1, 0);
    }
    __atomic_store_n(&other_done, 1, __ATOMIC_SEQ_CST);
    sys(NR_FUTEX, (u64)&other_done, FUTEX_WAKE_PRIVATE, 1, 0);
    for (;;) {
        sys(NR_EXIT, 0, 0, 0, 0);
    }
}
static void spawn_thread(void) {
    u64 top = (u64)(thread_stack + sizeof(thread_stack));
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
    check(tid > 0, 33);
}
static void join_thread(void) {
    while (!__atomic_load_n(&other_done, __ATOMIC_SEQ_CST)) {
        sys(NR_FUTEX, (u64)&other_done, FUTEX_WAIT_PRIVATE, 0, 0);
    }
}

static void quiet(void) {
    spawn_child(2000000);
    spawn_thread();
    check(get(in[0]) == 1, 34);
    put(other[1]);
    i64 got = wait_word();
    check(got == 0 || got == -EAGAIN, 35);
    join_thread();
    check(handled == 0, 36);
}
static void quiet_default(void) { quiet(); }
static void quiet_ignored(void) {
    handle(SIG_IGN, 0);
    quiet();
}
static void quiet_blocked(void) {
    stop_after = 1;
    handle((u64)&on_child, 0);
    mask(SIG_BLOCK);
    quiet();
    mask(SIG_UNBLOCK);
    check(handled == 1, 37);
}
static void on_child_release(int signal) {
    (void)signal;
    ++handled;
    put(in[1]);
    put(other[1]);
}
static void one(void) {
    reader = 1;
    handle((u64)&on_child_release, 0);
    prepare_children(1);
    spawn_thread();
    let_child_exit(2);
    u32 interrupted = 0;
    i64 got = get(in[0]);
    while (got == -EINTR) {
        interrupted++;
        got = get(in[0]);
    }
    check(got == 1, 38);
    join_thread();
    check(handled == 1 && interrupted + other_result <= 1, 39);
}
static void on_child_wake(int signal) {
    (void)signal;
    __atomic_fetch_add(&handled, 1, __ATOMIC_SEQ_CST);
    sys(NR_FUTEX, (u64)&handled, FUTEX_WAKE_PRIVATE, 1, 0);
}
static u32 batch;
static void handed_on(void) {
    reader = 1;
    handle((u64)&on_child_wake, SA_RESTART);
    prepare_children(HANDED_ON_ROUNDS);
    spawn_thread();
    for (u32 round = 1; round <= HANDED_ON_ROUNDS; round++) {
        u32 delay = (batch * HANDED_ON_ROUNDS + round) * 1000;
        let_child_exit(0);
        for (volatile u32 spin = 0; spin < delay; spin++) {
        }
        mask(SIG_BLOCK);
        u32 seen;
        while ((seen = __atomic_load_n(&handled, __ATOMIC_SEQ_CST)) < round) {
            sys(NR_FUTEX, (u64)&handled, FUTEX_WAIT_PRIVATE, seen, 0);
        }
        mask(SIG_UNBLOCK);
    }
    put(other[1]);
    join_thread();
}
static volatile u32 early;
static void on_child_early(int signal) {
    (void)signal;
    /* The child was early, or the waiter was passed over. */
    check(++early <= AWAITED_SPARE, 52);
    let_child_exit(1 << (early < 7 ? early : 7));
}
static void awaited(void) {
    reader = 1;
    handle((u64)&on_child_early, SA_RESTART);
    prepare_children(AWAITED_ROUNDS + AWAITED_SPARE);
    spawn_thread();
    mask(SIG_BLOCK);
    for (u32 round = 0; round < AWAITED_ROUNDS; round++) {
        u64 set = 1UL << (SIGCHLD - 1), limit[2] = {20, 0};
        let_child_exit(1);
        i64 got;
        /* The second thread, back from its handler, may be quicker to a signal
         * that woke the waiter. Its handler then has another child exit. */
        while ((got = sys(NR_SIGTIMEDWAIT, (u64)&set, 0, (u64)limit, 8)) == -EINTR) {
        }
        check(got == SIGCHLD, 53);
    }
    end_children();
    put(other[1]);
    join_thread();
}
static void on_child_timed(int signal) {
    (void)signal;
    u64 frame = (u64)__builtin_frame_address(0);
    if (frame - (u64)thread_stack < sizeof(thread_stack)) {
        handled_by_waiter++;
    }
    if (++handled < TIMED_EXITS && !finished) {
        let_child_exit(100);
    }
}
static void futex_timed_sibling(void) {
    timed = 1;
    handle((u64)&on_child_timed, SA_RESTART);
    prepare_children(TIMED_EXITS);
    spawn_thread();
    let_child_exit(100);
    check(get(in[0]) == 1, 38);
    end_children();
    join_thread();
}

/* A stop and a continue wake the wait, and no handler runs. */
static i64 futex_300ms(void) {
    u64 limit[2] = {0, 300000000};
    return sys(NR_FUTEX, (u64)&word, FUTEX_WAIT_PRIVATE, 0, (u64)limit) + ETIMEDOUT;
}
static i64 nanosleep_300ms(void) {
    u64 time[2] = {0, 300000000};
    return sys(NR_NANOSLEEP, (u64)time, 0, 0, 0);
}
struct pollfd {
    int fd;
    short events, revents;
};
static i64 ppoll_300ms(void) {
    u64 limit[2] = {0, 300000000};
    struct pollfd quiet_pipe = {in[0], 1, 0};
    return sys(NR_PPOLL, (u64)&quiet_pipe, 1, (u64)limit, 0);
}
static i64 ppoll_const(void) {
    static const u64 limit[2] = {10, 0};
    struct pollfd quiet_pipe = {in[0], 1, 0};
    return sys(NR_PPOLL, (u64)&quiet_pipe, 1, (u64)limit, 0) + EINTR;
}
static i64 pselect6_300ms(void) {
    u64 limit[2] = {0, 300000000};
    u64 quiet_pipe = 1UL << in[0];
    return sys6(NR_PSELECT6, (u64)in[0] + 1, (u64)&quiet_pipe, 0, 0, (u64)limit, 0);
}
#if defined(__x86_64__)
static i64 poll_300ms(void) {
    struct pollfd quiet_pipe = {in[0], 1, 0};
    return sys(NR_POLL, (u64)&quiet_pipe, 1, 300, 0);
}
#endif
/* Each of these gets 10 s, and must end with EINTR long before that. */
static i64 interrupted_waits(void) {
    u64 limit[2] = {10, 0};
    unsigned char event[16];
    i64 epoll = sys(NR_EPOLL_CREATE1, 0, 0, 0, 0);
    check(epoll >= 0, 47);
    check(sys6(NR_EPOLL_PWAIT, (u64)epoll, (u64)event, 1, 10000, 0, 8) == -EINTR, 48);

    u64 usr1 = 1UL << (10 - 1);
    check(sys(NR_SIGTIMEDWAIT, (u64)&usr1, 0, (u64)limit, 8) == -EINTR, 49);

#if defined(__x86_64__) /* ARM64 has no semget yet (#1091). */
    struct {
        unsigned short number;
        short change, flags;
    } take = {0, -1, 0};
    i64 semaphore = sys(NR_SEMGET, 0, 1, 0600, 0);
    check(semaphore >= 0, 50);
    i64 got = sys(NR_SEMTIMEDOP, (u64)semaphore, (u64)&take, 1, (u64)limit);
    sys(NR_SEMCTL, (u64)semaphore, 0, 0, 0);
    check(got == -EINTR, 51);
#endif
    return 0;
}
static void timed_stop(const char *label, i64 (*wait)(void), u64 at_least) {
    i64 pid = sys(NR_CLONE, SIGCHLD, 0, 0, 0);
    if (pid == 0) {
        put(other[1]);
        u64 start = now_ms();
        i64 got = wait();
        check(got == 0, 41);
        check(now_ms() - start >= at_least, 42);
        die(0);
    }
    check(pid > 0, 21);
    check(get(other[0]) == 1, 43);
    u32 rounds = 0;
    for (;;) {
        u64 time[2] = {0, 100000000};
        int status = 0;
        sys(NR_NANOSLEEP, (u64)time, 0, 0, 0);
        check(sys(NR_KILL, (u64)pid, SIGSTOP, 0, 0) == 0, 44);
        check(sys(NR_WAIT4, (u64)pid, (u64)&status, WUNTRACED, 0) == pid, 45);
        if ((status & 0xff) != 0x7f) {
            check(status == 0, (u64)(status >> 8) & 0xff);
            break;
        }
        rounds++;
        check(sys(NR_KILL, (u64)pid, SIGCONT, 0, 0) == 0, 44);
        check(rounds < STOP_ROUNDS, 46);
    }
    note(label, rounds);
    sys(NR_WRITE, 2, (u64) "\n", 1, 0);
}
static void stop_futex(void) { timed_stop("timed-stop-futex rounds=", futex_300ms, 299); }
static void stop_nanosleep(void) {
    timed_stop("timed-stop-nanosleep rounds=", nanosleep_300ms, 299);
}
static void stop_ppoll(void) { timed_stop("timed-stop-ppoll rounds=", ppoll_300ms, 299); }
static void stop_ppoll_const(void) {
    timed_stop("timed-stop-ppoll-const rounds=", ppoll_const, 0);
}
static void stop_pselect6(void) {
    timed_stop("timed-stop-pselect6 rounds=", pselect6_300ms, 299);
}
#if defined(__x86_64__)
static void stop_poll(void) { timed_stop("timed-stop-poll rounds=", poll_300ms, 299); }
#endif

static void stop_eintr(void) {
    timed_stop("timed-stop-eintr rounds=", interrupted_waits, 0);
}

static void open_pipes(void) {
    check(sys(NR_PIPE2, (u64)in, 0, 0, 0) == 0, 18);
    check(sys(NR_PIPE2, (u64)other, 0, 0, 0) == 0, 18);
}
static void run(const char *name, void (*body)(void)) {
    i64 pid = sys(NR_CLONE, SIGCHLD, 0, 0, 0);
    if (pid == 0) {
        open_pipes();
        body();
        reap();
        die(0);
    }
    check(pid > 0, 21);
    int status = 0;
    check(sys(NR_WAIT4, (u64)pid, (u64)&status, 0, 0) == pid, 24);
    if (status) {
        die((u64)(status >> 8) & 0xff ? (u64)(status >> 8) & 0xff : 19);
    }
    say(name);
}

static void run_batches(const char *name, void (*body)(void)) {
    for (batch = 0; batch < BATCHES; batch++) {
        run(batch + 1 == BATCHES ? name : "", body);
    }
}

static __attribute__((noreturn, used)) void main_thread(void) {
    run("read-eintr\n", read_eintr);
    run("read-restart\n", read_restart);
    run("futex-eintr\n", futex_eintr);
    run("futex-restart\n", futex_restart);
    run("race\n", race);
    run("default\n", quiet_default);
    run("ignored\n", quiet_ignored);
    run("blocked\n", quiet_blocked);
    run("one\n", one);
    run_batches("handed-on\n", handed_on);
    run_batches("awaited\n", awaited);
    run("futex-timed-sibling\n", futex_timed_sibling);
    run("timed-stop-futex\n", stop_futex);
    run("timed-stop-nanosleep\n", stop_nanosleep);
    run("timed-stop-ppoll\n", stop_ppoll);
    run("timed-stop-ppoll-const\n", stop_ppoll_const);
    run("timed-stop-pselect6\n", stop_pselect6);
    run("timed-stop-eintr\n", stop_eintr);
#if defined(__x86_64__)
    run("timed-stop-poll\n", stop_poll);
#endif
    open_pipes();
    read_eintr();
    reap();
    say("root\n");
    die(0);
}

#if defined(__x86_64__)
__asm__(".global _start\n_start:\n xor %ebp, %ebp\n and $-16, %rsp\n call main_thread\n");
#else
__asm__(".global _start\n_start:\n mov x29, #0\n bl main_thread\n");
#endif
