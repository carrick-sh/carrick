/*
 * Static AArch64 witnesses that the soft A64 run root stays on its
 * registered ring record while it waits beside a live worker (#4225, #3948
 * L6b). One source, four binaries; the mode is the binary's own name:
 *
 *   /root_resident_wait       Two live threads ping-pong 16 turns on one
 *                             futex word: the root parks each turn while
 *                             the worker runs. The root then joins the
 *                             worker on its cleared tid word, prints
 *                             RESIDENT_WAIT_OK and exits 0.
 *
 *   /root_resident_exit       The root parks on the worker's tid word; the
 *                             worker, a non-last thread, makes some calls
 *                             and leaves by raw exit(2). CLONE_CHILD_CLEARTID
 *                             wakes the root, which prints RESIDENT_EXIT_OK
 *                             and exits 0.
 *
 *   /root_resident_exit_group The root parks on a word nobody wakes; the
 *                             running worker calls exit_group(7). The
 *                             process exits 7.
 *
 *   /root_resident_stop       The root parks in a pipe read while a forked
 *                             child sends the process SIGSTOP, then SIGCONT,
 *                             then writes the pipe; the worker stays parked
 *                             on a futex word throughout. The root then
 *                             releases and joins the worker, reaps the child
 *                             (status 0), prints RESIDENT_STOP_OK and
 *                             exits 0.
 *
 * Exits 20..59 name the failed check. No sleeps, no sched_yield.
 */

typedef unsigned long u64;
typedef long i64;
typedef unsigned int u32;

#define NR_PIPE2 59
#define NR_READ 63
#define NR_WRITE 64
#define NR_EXIT 93
#define NR_EXIT_GROUP 94
#define NR_FUTEX 98
#define NR_KILL 129
#define NR_GETPID 172
#define NR_GETPPID 173
#define NR_CLONE 220
#define NR_WAIT4 260

#define CLONE_VM 0x00000100UL
#define CLONE_FS 0x00000200UL
#define CLONE_FILES 0x00000400UL
#define CLONE_SIGHAND 0x00000800UL
#define CLONE_THREAD 0x00010000UL
#define CLONE_SYSVSEM 0x00040000UL
#define CLONE_CHILD_CLEARTID 0x00200000UL
#define CLONE_CHILD_SETTID 0x01000000UL
#define SIGCHLD 17UL
#define SIGCONT 18UL
#define SIGSTOP 19UL

#define FUTEX_WAIT 0UL
#define FUTEX_WAKE 1UL
#define EINTR 4
#define EAGAIN 11

#define TURNS 16

static inline i64 sys1(u64 nr, u64 a0) {
    register u64 x8 __asm__("x8") = nr;
    register i64 x0 __asm__("x0") = (i64)a0;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8) : "memory");
    return x0;
}

static inline i64 sys2(u64 nr, u64 a0, u64 a1) {
    register u64 x8 __asm__("x8") = nr;
    register i64 x0 __asm__("x0") = (i64)a0;
    register u64 x1 __asm__("x1") = a1;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x8) : "memory");
    return x0;
}

static inline i64 sys3(u64 nr, u64 a0, u64 a1, u64 a2) {
    register u64 x8 __asm__("x8") = nr;
    register i64 x0 __asm__("x0") = (i64)a0;
    register u64 x1 __asm__("x1") = a1;
    register u64 x2 __asm__("x2") = a2;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x8) : "memory");
    return x0;
}

static inline i64 sys4(u64 nr, u64 a0, u64 a1, u64 a2, u64 a3) {
    register u64 x8 __asm__("x8") = nr;
    register i64 x0 __asm__("x0") = (i64)a0;
    register u64 x1 __asm__("x1") = a1;
    register u64 x2 __asm__("x2") = a2;
    register u64 x3 __asm__("x3") = a3;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x3), "r"(x8) : "memory");
    return x0;
}

static __attribute__((noreturn)) void die(u64 code) {
    sys1(NR_EXIT_GROUP, code);
    for (;;) {
        __asm__ volatile("brk #0");
    }
}

static u64 str_len(const char *s) {
    u64 n = 0;
    while (s[n]) {
        n++;
    }
    return n;
}

static void say(const char *text) {
    sys3(NR_WRITE, 1, (u64)text, str_len(text));
}

static const char *base_name(const char *path) {
    const char *base = path;
    for (const char *p = path; *p; p++) {
        if (*p == '/') {
            base = p + 1;
        }
    }
    return base;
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

/* Park while `*word == value`; a wake, EAGAIN or EINTR re-reads it. */
static void wait_while(volatile u32 *word, u32 value) {
    while (__atomic_load_n(word, __ATOMIC_ACQUIRE) == value) {
        i64 r = sys4(NR_FUTEX, (u64)word, FUTEX_WAIT, value, 0);
        if (r != 0 && r != -EAGAIN && r != -EINTR) {
            die(20);
        }
    }
}

static void store_and_wake(volatile u32 *word, u32 value) {
    __atomic_store_n(word, value, __ATOMIC_RELEASE);
    if (sys3(NR_FUTEX, (u64)word, FUTEX_WAKE, 1) < 0) {
        die(21);
    }
}

static volatile u32 worker_tid = 1;
static volatile u32 turn = 0;
static volatile u32 done = 0;
static volatile u32 never_woken = 0;
static volatile u32 released = 0;
static volatile u32 mode = 0;
static int child_pipe[2];
__attribute__((aligned(16))) static unsigned char worker_stack[32768];

enum { MODE_WAIT = 1, MODE_EXIT = 2, MODE_EXIT_GROUP = 3, MODE_STOP = 4 };

/* A few calls, so the worker runs while the root is parked. */
static void run_a_little(void) {
    for (int i = 0; i < 64; i++) {
        if (sys1(NR_GETPID, 0) <= 0) {
            die(22);
        }
    }
}

static __attribute__((noreturn, used)) void worker_entry(void) {
    u32 m = __atomic_load_n(&mode, __ATOMIC_ACQUIRE);
    if (m == MODE_WAIT) {
        for (;;) {
            wait_while(&turn, 0);
            if (__atomic_load_n(&done, __ATOMIC_ACQUIRE)) {
                break;
            }
            store_and_wake(&turn, 0);
        }
    } else if (m == MODE_EXIT) {
        run_a_little();
    } else if (m == MODE_EXIT_GROUP) {
        run_a_little();
        sys1(NR_EXIT_GROUP, 7);
    } else if (m == MODE_STOP) {
        wait_while(&released, 0);
    }
    sys1(NR_EXIT, 0);
    for (;;) {
        __asm__ volatile("brk #0");
    }
}

static i64 spawn_worker(void) {
    u64 flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD
                | CLONE_SYSVSEM | CLONE_CHILD_SETTID | CLONE_CHILD_CLEARTID;
    u64 stack_top = (u64)(worker_stack + sizeof(worker_stack));
    register u64 x0 __asm__("x0") = flags;
    register u64 x1 __asm__("x1") = stack_top;
    register u64 x2 __asm__("x2") = 0;
    register u64 x3 __asm__("x3") = 0;
    register u64 x4 __asm__("x4") = (u64)&worker_tid;
    register u64 x8 __asm__("x8") = NR_CLONE;
    __asm__ volatile(
        "svc #0\n"
        "cbnz x0, 1f\n"
        "mov x29, #0\n"
        "bl worker_entry\n"
        "brk #0\n"
        "1:\n"
        : "+r"(x0)
        : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x8)
        : "memory", "x30");
    return (i64)x0;
}

/* Park until the worker's CLONE_CHILD_CLEARTID store and wake. */
static void join_worker(void) {
    for (;;) {
        u32 tid = __atomic_load_n(&worker_tid, __ATOMIC_ACQUIRE);
        if (tid == 0) {
            return;
        }
        i64 r = sys4(NR_FUTEX, (u64)&worker_tid, FUTEX_WAIT, tid, 0);
        if (r != 0 && r != -EAGAIN && r != -EINTR) {
            die(24);
        }
    }
}

/* The forked child: stop and continue its parent's group, then tell it.
 * It leaves by exit_group, as libc's _exit does. */
static __attribute__((noreturn)) void stopper(void) {
    i64 parent = sys1(NR_GETPPID, 0);
    if (parent <= 0 || sys2(NR_KILL, (u64)parent, SIGSTOP) != 0) {
        sys1(NR_EXIT_GROUP, 30);
    }
    if (sys2(NR_KILL, (u64)parent, SIGCONT) != 0) {
        sys1(NR_EXIT_GROUP, 31);
    }
    char c = 'C';
    if (sys3(NR_WRITE, (u64)child_pipe[1], (u64)&c, 1) != 1) {
        sys1(NR_EXIT_GROUP, 32);
    }
    sys1(NR_EXIT_GROUP, 0);
    for (;;) {
        __asm__ volatile("brk #0");
    }
}

static int run(const char *name) {
    u32 m = str_eq(name, "root_resident_wait")         ? MODE_WAIT
            : str_eq(name, "root_resident_exit")       ? MODE_EXIT
            : str_eq(name, "root_resident_exit_group") ? MODE_EXIT_GROUP
            : str_eq(name, "root_resident_stop")       ? MODE_STOP
                                                       : 0;
    if (m == 0) {
        die(40);
    }
    if (m == MODE_STOP && sys2(NR_PIPE2, (u64)child_pipe, 0) != 0) {
        die(41);
    }
    __atomic_store_n(&mode, m, __ATOMIC_RELEASE);
    if (spawn_worker() <= 0) {
        die(42);
    }
    if (m == MODE_WAIT) {
        for (int i = 0; i < TURNS; i++) {
            store_and_wake(&turn, 1);
            wait_while(&turn, 1);
        }
        __atomic_store_n(&done, 1, __ATOMIC_RELEASE);
        store_and_wake(&turn, 1);
        join_worker();
        say("RESIDENT_WAIT_OK\n");
        return 0;
    }
    if (m == MODE_EXIT) {
        join_worker();
        if (sys1(NR_GETPID, 0) <= 0) {
            die(43);
        }
        say("RESIDENT_EXIT_OK\n");
        return 0;
    }
    if (m == MODE_EXIT_GROUP) {
        wait_while(&never_woken, 0);
        die(44);
    }
    i64 child = sys4(NR_CLONE, SIGCHLD, 0, 0, 0);
    if (child == 0) {
        stopper();
    }
    if (child < 0) {
        die(45);
    }
    char c = 0;
    i64 got;
    do {
        got = sys3(NR_READ, (u64)child_pipe[0], (u64)&c, 1);
    } while (got == -EINTR);
    if (got != 1 || c != 'C') {
        die(23);
    }
    store_and_wake(&released, 1);
    join_worker();
    int status = -1;
    i64 r;
    do {
        r = sys4(NR_WAIT4, (u64)child, (u64)&status, 0, 0);
    } while (r == -EINTR);
    if (r != child || status != 0) {
        die(46);
    }
    say("RESIDENT_STOP_OK\n");
    return 0;
}

__attribute__((used)) static void start_c(u64 *sp) {
    char **argv = (char **)(sp + 1);
    die((u64)run(base_name(argv[0])));
}

__asm__(
    ".global _start\n"
    "_start:\n"
    "mov x0, sp\n"
    "bl start_c\n"
    "brk #0\n");
