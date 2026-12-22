/*
 * Static AArch64 witnesses that the soft A64 run root stays on its
 * registered ring record beside a live worker (#4225, #3948 L7b.4). One
 * source, nine binaries; the mode is the binary's own name:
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
 *   /root_resident_read_exit  The root blocks in a host read of a stdin
 *                             nobody writes, off its seat. The worker reads
 *                             /proc/self/task/<root>/syscall until it names
 *                             that read, then calls exit_group(9). The
 *                             process exits 9.
 *
 *   /root_resident_read       The root blocks in a host read of stdin beside
 *                             a parked worker until the harness writes one
 *                             byte. Its first act after the read is a store
 *                             to an untouched page, before any other call; it
 *                             then plays 4 turns with the worker, joins it,
 *                             prints RESIDENT_READ_OK and exits 0.
 *
 *   /root_resident_leader_exit The root leaves by raw exit(2) while the
 *                             worker lives. The worker, a non-leader,
 *                             prints RESIDENT_LEADER_EXIT_OK and calls
 *                             exit_group(11). The process exits 11.
 *
 *   /root_resident_stop       The root stops a forked child, waits for its
 *                             stop, continues it, waits for that, and reaps
 *                             it. It then plays 4 turns with the worker,
 *                             joins it, prints RESIDENT_STOP_OK and exits 0.
 *
 *   /root_resident_stop_kill  The same, but the root kills the stopped child
 *                             and reaps it by signal 9. It prints
 *                             RESIDENT_STOP_KILL_OK.
 *
 *   /root_resident_read_stop  The root blocks in a host read of stdin with an
 *                             SA_RESTART handler for SIGCHLD. The worker sees
 *                             that read, stops the root's child, sees the
 *                             read again once the handler has run, continues
 *                             the child and sees the read a third time. It
 *                             prints C, upon which the harness writes the
 *                             byte. The root prints RESIDENT_READ_STOP_OK and
 *                             exits 0.
 *
 * The stopped group is never the root's own: a run root is PID 1, and Linux
 * drops a SIGSTOP or SIGKILL a member of its PID namespace sends it
 * (pid_namespaces(7)).
 *
 * Exits 20..69 name the failed check. No sleeps, no sched_yield.
 */

typedef unsigned long u64;
typedef long i64;
typedef unsigned int u32;

#define NR_READ 63
#define NR_PIPE2 59
#define NR_WRITE 64
#define NR_EXIT 93
#define NR_EXIT_GROUP 94
#define NR_FUTEX 98
#define NR_KILL 129
#define NR_RT_SIGACTION 134
#define NR_RT_SIGPROCMASK 135
#define NR_GETPID 172
#define NR_CLONE 220
#define NR_MMAP 222
#define NR_WAIT4 260

#define CLONE_VM 0x00000100UL
#define CLONE_FS 0x00000200UL
#define CLONE_FILES 0x00000400UL
#define CLONE_SIGHAND 0x00000800UL
#define CLONE_THREAD 0x00010000UL
#define CLONE_SYSVSEM 0x00040000UL
#define CLONE_CHILD_CLEARTID 0x00200000UL
#define CLONE_CHILD_SETTID 0x01000000UL

#define FUTEX_WAIT 0UL
#define FUTEX_WAKE 1UL
#define EINTR 4
#define EAGAIN 11

#define SIGKILL 9
#define SIGCHLD 17
#define SIGCONT 18
#define SIGSTOP 19
#define SIGCHLD_BIT (1UL << (SIGCHLD - 1))
#define SIG_BLOCK 0
#define SIG_UNBLOCK 1
#define SA_SIGINFO 0x00000004UL
#define SA_RESTORER 0x04000000UL
#define SA_RESTART 0x10000000UL
#define CLD_STOPPED 5
#define CLD_CONTINUED 6

#define WUNTRACED 2
#define WCONTINUED 8
#define STATUS_STOPPED ((SIGSTOP << 8) | 0x7f)
#define STATUS_CONTINUED 0xffff

#define TURNS 16

static inline i64 sys1(u64 nr, u64 a0) {
    register u64 x8 __asm__("x8") = nr;
    register i64 x0 __asm__("x0") = (i64)a0;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8) : "memory");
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

#include "a64_observe_root_read.h"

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
static volatile u32 child_stops = 0;
static volatile u32 child_continues = 0;
static int child_pipe[2];
static volatile i64 child = 0;
__attribute__((aligned(16))) static unsigned char worker_stack[32768];

enum {
    MODE_WAIT = 1,
    MODE_EXIT = 2,
    MODE_EXIT_GROUP = 3,
    MODE_READ_EXIT = 4,
    MODE_READ = 5,
    MODE_LEADER_EXIT = 6,
    MODE_STOP = 7,
    MODE_STOP_KILL = 8,
    MODE_READ_STOP = 9
};

/* A few calls, so the worker runs while the root is parked. */
static void run_a_little(void) {
    for (int i = 0; i < 64; i++) {
        if (sys1(NR_GETPID, 0) <= 0) {
            die(22);
        }
    }
}

static void signal_child(u64 signal) {
    if (sys3(NR_KILL, (u64)child, signal, 0) != 0) {
        die(50);
    }
}

/* The next change of the root's child is `want`. */
static void wait_for_child(u64 options, int want) {
    int status = -1;
    if (sys4(NR_WAIT4, (u64)child, (u64)&status, options, 0) != child) {
        die(51);
    }
    if (status != want) {
        die(52);
    }
}

/* A child that waits in a pipe read until release_child(). */
static void fork_child(void) {
    if (sys3(NR_PIPE2, (u64)child_pipe, 0, 0) != 0) {
        die(53);
    }
    i64 pid = sys6(NR_CLONE, SIGCHLD, 0, 0, 0, 0, 0);
    if (pid == 0) {
        char c = 0;
        i64 got = sys3(NR_READ, (u64)child_pipe[0], (u64)&c, 1);
        die(got == 1 && c == 'G' ? 0 : 54);
    }
    if (pid < 0) {
        die(55);
    }
    child = pid;
}

static void release_child(void) {
    char c = 'G';
    if (sys3(NR_WRITE, (u64)child_pipe[1], (u64)&c, 1) != 1) {
        die(56);
    }
}

struct kernel_sigaction {
    u64 sa_handler;
    u64 sa_flags;
    u64 sa_restorer;
    u64 sa_mask;
};

extern void sigchld_restorer(void);
__asm__(
    ".global sigchld_restorer\n"
    "sigchld_restorer:\n"
    "mov x8, #139\n"
    "svc #0\n"
    "brk #0\n");

static void on_sigchld(int signal, const int *info, void *context) {
    (void)context;
    int code = info[2]; /* si_code */
    if (signal != SIGCHLD) {
        die(57);
    }
    if (code == CLD_STOPPED) {
        store_and_wake(&child_stops, child_stops + 1);
    } else if (code == CLD_CONTINUED) {
        store_and_wake(&child_continues, child_continues + 1);
    }
}

static void mask_sigchld(u64 how) {
    u64 set = SIGCHLD_BIT;
    if (sys4(NR_RT_SIGPROCMASK, how, (u64)&set, 0, 8) != 0) {
        die(58);
    }
}

/* SIGCHLD runs on_sigchld on the root alone: the worker is born blocking it,
 * and the root unblocks it once the worker exists. */
static void handle_sigchld(void) {
    struct kernel_sigaction act;
    act.sa_handler = (u64)&on_sigchld;
    act.sa_flags = SA_SIGINFO | SA_RESTART | SA_RESTORER;
    act.sa_restorer = (u64)&sigchld_restorer;
    act.sa_mask = 0;
    if (sys4(NR_RT_SIGACTION, SIGCHLD, (u64)&act, 0, 8) != 0) {
        die(59);
    }
    mask_sigchld(SIG_BLOCK);
}

static void see_the_roots_host_read(void) {
    int unseen = observe_root_in_host_read();
    if (unseen != 0) {
        die(24 + (u64)unseen);
    }
}

static __attribute__((noreturn, used)) void worker_entry(void) {
    u32 m = __atomic_load_n(&mode, __ATOMIC_ACQUIRE);
    if (m == MODE_WAIT || m == MODE_READ || m == MODE_STOP || m == MODE_STOP_KILL) {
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
    } else if (m == MODE_READ_EXIT) {
        see_the_roots_host_read();
        sys1(NR_EXIT_GROUP, 9);
    } else if (m == MODE_READ_STOP) {
        see_the_roots_host_read();
        signal_child(SIGSTOP);
        wait_while(&child_stops, 0);
        see_the_roots_host_read();
        signal_child(SIGCONT);
        wait_while(&child_continues, 0);
        see_the_roots_host_read();
        say("C\n");
    } else if (m == MODE_LEADER_EXIT) {
        wait_while(&released, 0);
        run_a_little();
        say("RESIDENT_LEADER_EXIT_OK\n");
        sys1(NR_EXIT_GROUP, 11);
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
            die(28);
        }
    }
}

/* Play `turns` turns of the futex ping-pong, then let the worker go. */
static void play_and_join(int turns) {
    for (int i = 0; i < turns; i++) {
        store_and_wake(&turn, 1);
        wait_while(&turn, 1);
    }
    __atomic_store_n(&done, 1, __ATOMIC_RELEASE);
    store_and_wake(&turn, 1);
    join_worker();
}

static int run(const char *name) {
    u32 m = str_eq(name, "root_resident_wait")         ? MODE_WAIT
            : str_eq(name, "root_resident_exit")       ? MODE_EXIT
            : str_eq(name, "root_resident_exit_group") ? MODE_EXIT_GROUP
            : str_eq(name, "root_resident_read_exit")  ? MODE_READ_EXIT
            : str_eq(name, "root_resident_read")       ? MODE_READ
            : str_eq(name, "root_resident_leader_exit") ? MODE_LEADER_EXIT
            : str_eq(name, "root_resident_stop")        ? MODE_STOP
            : str_eq(name, "root_resident_stop_kill")   ? MODE_STOP_KILL
            : str_eq(name, "root_resident_read_stop")   ? MODE_READ_STOP
                                                        : 0;
    if (m == 0) {
        die(40);
    }
    volatile unsigned char *fresh = 0;
    if (m == MODE_READ) {
        /* PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, never touched
         * before the read returns. */
        i64 page = sys6(NR_MMAP, 0, 4096, 3, 0x22, (u64)-1, 0);
        if (page <= 0) {
            die(41);
        }
        fresh = (volatile unsigned char *)page;
    }
    if ((m == MODE_READ || m == MODE_READ_EXIT || m == MODE_READ_STOP) &&
        open_host_input() != 0) {
        die(47);
    }
    if (m == MODE_STOP || m == MODE_STOP_KILL || m == MODE_READ_STOP) {
        fork_child();
    }
    if (m == MODE_READ_STOP) {
        handle_sigchld();
    }
    __atomic_store_n(&mode, m, __ATOMIC_RELEASE);
    if (spawn_worker() <= 0) {
        die(42);
    }
    if (m == MODE_WAIT) {
        play_and_join(TURNS);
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
    if (m == MODE_STOP || m == MODE_STOP_KILL) {
        signal_child(SIGSTOP);
        wait_for_child(WUNTRACED, STATUS_STOPPED);
        if (m == MODE_STOP) {
            signal_child(SIGCONT);
            wait_for_child(WCONTINUED, STATUS_CONTINUED);
            release_child();
            wait_for_child(0, 0);
        } else {
            signal_child(SIGKILL);
            wait_for_child(0, SIGKILL);
        }
        play_and_join(4);
        say(m == MODE_STOP ? "RESIDENT_STOP_OK\n" : "RESIDENT_STOP_KILL_OK\n");
        return 0;
    }
    if (m == MODE_EXIT_GROUP) {
        wait_while(&never_woken, 0);
        die(44);
    }
    if (m == MODE_LEADER_EXIT) {
        store_and_wake(&released, 1);
        sys1(NR_EXIT, 0);
        die(45);
    }
    char c = 0;
    if (m == MODE_READ_EXIT) {
        (void)sys3(NR_READ, HOST_INPUT, (u64)&c, 1);
        die(46);
    }
    if (m == MODE_READ_STOP) {
        mask_sigchld(SIG_UNBLOCK);
        /* Never EINTR: SA_RESTART restarts a read (signal(7)). */
        if (sys3(NR_READ, HOST_INPUT, (u64)&c, 1) != 1 || c != 'R') {
            die(48);
        }
        if (child_stops != 1 || child_continues != 1) {
            die(49);
        }
        release_child();
        wait_for_child(0, 0);
        join_worker();
        say("RESIDENT_READ_STOP_OK\n");
        return 0;
    }
    i64 got = sys3(NR_READ, HOST_INPUT, (u64)&c, 1);
    *fresh = (unsigned char)c;
    if (got != 1 || *fresh != 'R') {
        die(23);
    }
    play_and_join(4);
    say("RESIDENT_READ_OK\n");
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
