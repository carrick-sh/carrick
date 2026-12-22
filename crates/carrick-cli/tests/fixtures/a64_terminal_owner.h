/*
 * Shared body of the #3988 (L2a) terminal-owner witnesses. Each fixture
 * defines TERMINAL_OWNER_MODE and includes this file; no timing sleeps.
 *
 * MODE 1 (sigkill): root blocks in `read(pipe)` into an untouched anonymous
 *   mmap page (the #3902 owner-wait origin). The worker waits for one byte
 *   from the real stdin pipe. The host witness writes it only after the
 *   run's report observes the root's enrolled object wait, then the worker calls
 *   `kill(getpid(), SIGKILL)`. Linux: the process dies by signal 9.
 * MODE 2 (exit_group): the same setup; the worker calls `exit_group(42)`.
 *   Linux: exit status 42.
 * MODE 3 (last member): root publishes its tid word (`set_tid_address`),
 *   spawns the worker and leaves by raw `exit(5)`. The worker joins root on
 *   the cleared word, so it is the last live member, then calls
 *   `exit_group(77)`. Linux: exit status 77 (never root's 5, never 0).
 * MODE 4 (negative witness): root parks on a futex, never a pipe read.
 *   The same worker must not be released by a report of that unrelated wait.
 * MODE 5 (sigkill beside a host read): root blocks in a host read of a stdin
 *   the harness holds open and never writes, off its seat. The worker first
 *   sees that read in `/proc/self/task/<root>/syscall`, then calls
 *   `kill(getpid(), SIGKILL)`. Linux: the process dies by signal 9.
 *
 * Failure codes (never an expected status): 91 pipe2, 92 clone, 94 mmap,
 * 95 the blocked read returned, 96 join failed, 97 release EOF,
 * 98 the terminal call returned, 99 wrong release byte, 100+errno read error,
 * 80 dup, 81..83 the worker could not observe the root's read.
 */

typedef unsigned long u64;
typedef long i64;
typedef unsigned int u32;

struct timespec {
    i64 tv_sec;
    i64 tv_nsec;
};

static inline i64 sys0(u64 nr) {
    register u64 x8 __asm__("x8") = nr;
    register i64 x0 __asm__("x0");
    __asm__ volatile("svc #0" : "=r"(x0) : "r"(x8) : "memory");
    return x0;
}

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

static __attribute__((noreturn)) void exit_group(int code) {
    sys1(94, (u64)code);
    __asm__ volatile("brk #0");
    __builtin_unreachable();
}

static __attribute__((noreturn)) void exit_thread(int code) {
    sys1(93, (u64)code);
    __asm__ volatile("brk #0");
    __builtin_unreachable();
}

static char *mmap_untouched_page(void) {
    /* mmap(NULL, 4096, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0) */
    i64 addr = sys6(222, 0, 4096, 3, 0x22, (u64)-1L, 0);
    if (addr < 0 && addr >= -4095) {
        return (char *)0;
    }
    return (char *)addr;
}

static int force_host_crossing(void) {
    char *page = mmap_untouched_page();
    if (!page) {
        return -1;
    }
    if (sys2(215, (u64)page, 4096) != 0) {
        return -1;
    }
    return 0;
}

static int join_tid(volatile u32 *tidword) {
    struct timespec join_timeout = { 20, 0 };
    for (;;) {
        u32 cur = __atomic_load_n(tidword, __ATOMIC_ACQUIRE);
        if (cur == 0) {
            return 0;
        }
        i64 r = sys4(98, (u64)tidword, 0, cur, (u64)&join_timeout);
        if (r != 0 && r != -11) {
            return -1;
        }
    }
}

static __attribute__((noinline)) i64 read_into_page(int fd, char *buf, u64 len) {
    return sys3(63, (u64)fd, (u64)buf, len);
}

#if TERMINAL_OWNER_MODE == 5
#include "a64_observe_root_read.h"
#endif

static int pipe_a[2];
static volatile u32 root_tidword = 1;
static volatile u32 worker_tidword = 1;
static volatile u32 wrong_wait_word = 0;
static unsigned char worker_stack[16384] __attribute__((aligned(16)));

static __attribute__((noreturn, used)) void worker_entry(void) {
#if TERMINAL_OWNER_MODE == 1 || TERMINAL_OWNER_MODE == 4
    char release = 0;
    i64 received = read_into_page(0, &release, 1);
    if (received < 0) {
        exit_group((int)(100 - received));
    }
    if (received != 1) {
        exit_group(97);
    }
    if (release != 'K') {
        exit_group(99);
    }
    if (sys3(64, 1, (u64)&release, 1) != 1) {
        exit_group(97);
    }
    /* kill(getpid(), SIGKILL) */
    sys2(129, (u64)sys0(172), 9);
    exit_group(98);
#elif TERMINAL_OWNER_MODE == 2
    if (force_host_crossing() != 0) {
        exit_group(94);
    }
    exit_group(42);
#elif TERMINAL_OWNER_MODE == 3
    if (join_tid(&root_tidword) != 0) {
        exit_group(96);
    }
    exit_group(77);
#elif TERMINAL_OWNER_MODE == 5
    int unseen = observe_root_in_host_read();
    if (unseen != 0) {
        exit_group(80 + unseen);
    }
    /* kill(getpid(), SIGKILL) */
    sys2(129, (u64)sys0(172), 9);
    exit_group(98);
#else
#error "TERMINAL_OWNER_MODE must be 1..5"
#endif
}

static i64 spawn_worker(void) {
    u64 flags = 0x250f00UL; /* CLONE_VM|FS|FILES|SIGHAND|THREAD|SYSVSEM|CHILD_CLEARTID */
    u64 stack_top = (u64)(worker_stack + sizeof(worker_stack));
    register u64 x0 __asm__("x0") = flags;
    register u64 x1 __asm__("x1") = stack_top;
    register u64 x2 __asm__("x2") = 0;
    register u64 x3 __asm__("x3") = 0;
    register u64 x4 __asm__("x4") = (u64)&worker_tidword;
    register u64 x8 __asm__("x8") = 220; /* clone */
    __asm__ volatile(
        "svc #0\n"
        "cbnz x0, 1f\n"
        "bl worker_entry\n"
        "1:\n"
        : "+r"(x0)
        : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x8)
        : "memory", "x30"
    );
    return (i64)x0;
}

void _start(void) {
#if TERMINAL_OWNER_MODE == 1 || TERMINAL_OWNER_MODE == 2
    if (sys2(59, (u64)pipe_a, 0) != 0) {
        exit_group(91);
    }
    char *buf = mmap_untouched_page();
    if (!buf) {
        exit_group(94);
    }
    if (spawn_worker() < 0) {
        exit_group(92);
    }
    /* Nobody ever writes pipe_a: only the group's terminal ends this read. */
    (void)read_into_page(pipe_a[0], buf, 2);
    exit_group(95);
#elif TERMINAL_OWNER_MODE == 3
    /* set_tid_address: root's raw exit clears and wakes root_tidword. */
    (void)sys1(96, (u64)&root_tidword);
    if (spawn_worker() < 0) {
        exit_group(92);
    }
    exit_thread(5);
#elif TERMINAL_OWNER_MODE == 4
    if (spawn_worker() < 0) {
        exit_group(92);
    }
    /* FUTEX_WAIT on zero: this park must not impersonate the root pipe read. */
    (void)sys4(98, (u64)&wrong_wait_word, 0, 0, 0);
    exit_group(95);
#elif TERMINAL_OWNER_MODE == 5
    char unwritten = 0;
    if (open_host_input() != 0) {
        exit_group(80);
    }
    if (spawn_worker() < 0) {
        exit_group(92);
    }
    /* Nobody ever writes stdin: only the group's terminal ends this read. */
    (void)read_into_page(HOST_INPUT, &unwritten, 1);
    exit_group(95);
#endif
}
