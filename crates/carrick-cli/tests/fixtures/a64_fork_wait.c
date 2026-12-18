/*
 * Two-live-process soft AArch64 two-page two-way COW + wait4 ordering + SIGCHLD witness
 * (#4102 L6a-2 slice 3, addressing #4145 Round-2 P0-10).
 *
 * Verifies deterministically (ZERO sleeps, ZERO sched_yield):
 *   1. Two separate 4 KiB-aligned COW pages while BOTH parent and child 1 are alive:
 *      - `child_first_cow_page`: Child 1 writes first; parent verifies isolation.
 *      - `parent_first_cow_page`: UNTOUCHED by Child 1 when parent writes first while
 *        Child 1 is still alive; Child 1 THEN reads `parent_first_cow_page` and proves
 *        it still holds the original pre-fork sentinel (catching any missing parent-side
 *        COW barrier on a still-shared page), then mutates it privately.
 *   2. Exit-before-wait ordering (Child 1):
 *      - Child 1 leaves p_exit[1] open; parent reads p_exit[0] to EOF (0) BEFORE entering
 *        wait4(pid1), guaranteeing Child 1 already reached exit teardown before wait4.
 *      - Checks WIFEXITED && WEXITSTATUS == 42 and SIGCHLD count == 1.
 *   3. Wait-before-exit ordering (Child 2, host-observed ZoneParkedChildWait):
 *      - Child 2 signals readiness on p2_ready[1] and blocks reading 'G' from an in-zone
 *        relay pipe, fed by a root sibling thread that reads the host's 'G' from stdin.
 *      - Parent verifies wait4(pid2, WNOHANG) == 0, then immediately parks in blocking
 *        wait4(pid2, 0). The host test observes `ZoneParkedChildWait` in `--stall-report`
 *        before writing 'G' to stdin, so Child 2 cannot exit until parent's wait4 is
 *        actually enrolled in the kernel wait channel.
 *      - Child 2 verifies inherited mutated pages, prints "CHILD2_OK\n", exits 43.
 *      - Parent reaps 43, checks SIGCHLD count == 2, prints "PARENT_OK\n", exits 0.
 */

typedef unsigned long u64;
typedef long i64;
typedef unsigned int u32;

#define NR_CLOSE 57
#define NR_PIPE2 59
#define NR_READ 63
#define NR_WRITE 64
#define NR_EXIT_GROUP 94
#define NR_RT_SIGACTION 134
#define NR_GETPID 172
#define NR_CLONE 220
#define NR_WAIT4 260
#define SIGCHLD 17
#define SA_RESTORER 0x04000000UL
#define WNOHANG 1
#define EINTR 4

struct kernel_sigaction {
    u64 sa_handler;
    u64 sa_flags;
    u64 sa_restorer;
    u64 sa_mask;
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

static inline i64 sys5(u64 nr, u64 a0, u64 a1, u64 a2, u64 a3, u64 a4) {
    register u64 x8 __asm__("x8") = nr;
    register i64 x0 __asm__("x0") = (i64)a0;
    register u64 x1 __asm__("x1") = a1;
    register u64 x2 __asm__("x2") = a2;
    register u64 x3 __asm__("x3") = a3;
    register u64 x4 __asm__("x4") = a4;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x8)
                     : "memory");
    return x0;
}

static __attribute__((noreturn)) void die(u64 code) {
    sys1(NR_EXIT_GROUP, code);
    for (;;) {
        __asm__ volatile("brk #0");
    }
}

static void write_str(const char *s, u64 len) {
    if (sys3(NR_WRITE, 1, (u64)s, len) != (i64)len) {
        die(90);
    }
}

static i64 read_retry(int fd, char *buf, u64 len) {
    i64 r;
    do {
        r = sys3(NR_READ, (u64)fd, (u64)buf, len);
    } while (r == -EINTR);
    return r;
}

/* Child 2's release gate. A forked child's blocking read of the CLI's stdin
 * is unrouted on soft A64 today (counted ENOSYS read, hosted run 49991533191;
 * follow-up issue), so a root sibling thread reads the host's 'G' from stdin
 * (a root member's host read is served) and relays it on an in-zone pipe
 * that Child 2 blocks on. The host still writes 'G' only after it observes the
 * root thread parked in wait4, so the wait-before-exit order is unchanged. */
#define NR_EXIT 93
#define RELAY_CLONE_FLAGS 0x50f00UL /* VM|FS|FILES|SIGHAND|THREAD|SYSVSEM */
static volatile int relay_wr = -1;
__attribute__((aligned(16), used)) static unsigned char relay_stack[65536];

static __attribute__((noreturn, used)) void relay_entry(void) {
    char g = 0;
    if (read_retry(0, &g, 1) != 1 || g != 'G') {
        die(122);
    }
    if (sys3(NR_WRITE, (u64)relay_wr, (u64)&g, 1) != 1) {
        die(123);
    }
    sys1(NR_EXIT, 0);
    for (;;) {
        __asm__ volatile("brk #0");
    }
}

static i64 spawn_relay_thread(void) {
    register u64 x0 __asm__("x0") = RELAY_CLONE_FLAGS;
    register u64 x1 __asm__("x1") = (u64)(relay_stack + sizeof(relay_stack));
    register u64 x2 __asm__("x2") = 0;
    register u64 x3 __asm__("x3") = 0;
    register u64 x4 __asm__("x4") = 0;
    register u64 x8 __asm__("x8") = NR_CLONE;
    __asm__ volatile(
        "svc #0\n"
        "cbnz x0, 1f\n"
        "mov x29, #0\n"
        "bl relay_entry\n"
        "brk #0\n"
        "1:\n"
        : "+r"(x0)
        : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x8)
        : "memory", "x30");
    return (i64)x0;
}

static volatile u32 sigchld_count = 0;

static void sigchld_handler(int sig) {
    if (sig == SIGCHLD) {
        u32 cur = __atomic_load_n(&sigchld_count, __ATOMIC_RELAXED);
        __atomic_store_n(&sigchld_count, cur + 1U, __ATOMIC_RELEASE);
    }
}

extern void sigchld_restorer(void);
__asm__(
    ".global sigchld_restorer\n"
    "sigchld_restorer:\n"
    "  mov x8, #139\n"
    "  svc #0\n"
    "  brk #0\n"
);

__attribute__((aligned(4096))) static volatile u64 child_first_cow_page[512] = {
    0x1122334455667788UL,
    0x99aabbccddeeff00UL,
};

__attribute__((aligned(4096))) static volatile u64 parent_first_cow_page[512] = {
    0x2468ace013579bdfUL,
    0xfedcba9876543210UL,
};

void _start(void) {
    struct kernel_sigaction act;
    act.sa_handler = (u64)&sigchld_handler;
    act.sa_flags = SA_RESTORER;
    act.sa_restorer = (u64)&sigchld_restorer;
    act.sa_mask = 0;
    if (sys4(NR_RT_SIGACTION, SIGCHLD, (u64)&act, 0, 8) != 0) {
        die(88);
    }

    volatile u64 stack_word = 0xfeedfacecafebeefUL;
    int p_to_parent[2];
    int p_to_child[2];
    int p_exit[2];
    if (sys2(NR_PIPE2, (u64)p_to_parent, 0) != 0
        || sys2(NR_PIPE2, (u64)p_to_child, 0) != 0
        || sys2(NR_PIPE2, (u64)p_exit, 0) != 0)
    {
        die(89);
    }

    /* --- Child 1: two-page two-way live COW + exit-before-wait --- */
    i64 pid1 = sys5(NR_CLONE, SIGCHLD, 0, 0, 0, 0);
    if (pid1 < 0) {
        die(91);
    }
    if (pid1 == 0) {
        sys1(NR_CLOSE, (u64)p_to_parent[0]);
        sys1(NR_CLOSE, (u64)p_to_child[1]);
        sys1(NR_CLOSE, (u64)p_exit[0]);

        /* Verify initial values on child_first_cow_page and stack_word; leave
         * parent_first_cow_page completely UNWRITTEN until parent writes first! */
        if (child_first_cow_page[0] != 0x1122334455667788UL
            || child_first_cow_page[1] != 0x99aabbccddeeff00UL
            || parent_first_cow_page[0] != 0x2468ace013579bdfUL
            || parent_first_cow_page[1] != 0xfedcba9876543210UL
            || stack_word != 0xfeedfacecafebeefUL)
        {
            die(92);
        }
        child_first_cow_page[0] = 0xdeadbeef12345678UL;
        stack_word = 0x5555666677778888UL;
        if (child_first_cow_page[0] != 0xdeadbeef12345678UL
            || stack_word != 0x5555666677778888UL)
        {
            die(93);
        }

        char ch = 'C';
        if (sys3(NR_WRITE, (u64)p_to_parent[1], (u64)&ch, 1) != 1) {
            die(94);
        }
        char ack = 0;
        if (read_retry(p_to_child[0], &ack, 1) != 1 || ack != 'P') {
            die(95);
        }
        /* Parent just wrote parent_first_cow_page (still shared!) + child_first_cow_page
         * + stack_word while we were alive. Verify ZERO writes leaked into child 1. */
        if (parent_first_cow_page[0] != 0x2468ace013579bdfUL
            || parent_first_cow_page[1] != 0xfedcba9876543210UL
            || child_first_cow_page[0] != 0xdeadbeef12345678UL
            || child_first_cow_page[1] != 0x99aabbccddeeff00UL
            || stack_word != 0x5555666677778888UL)
        {
            die(96);
        }
        /* Child can also detach and write parent_first_cow_page after parent wrote it. */
        parent_first_cow_page[0] = 0x0badc0de55aa33ccUL;
        if (parent_first_cow_page[0] != 0x0badc0de55aa33ccUL) {
            die(97);
        }
        write_str("CHILD_COW\n", 10);
        /* Leave p_exit[1] open so exit_group teardown closes it and delivers EOF. */
        die(42);
    }

    sys1(NR_CLOSE, (u64)p_to_parent[1]);
    sys1(NR_CLOSE, (u64)p_to_child[0]);
    sys1(NR_CLOSE, (u64)p_exit[1]);

    char c_done = 0;
    if (read_retry(p_to_parent[0], &c_done, 1) != 1 || c_done != 'C') {
        die(98);
    }
    if (child_first_cow_page[0] != 0x1122334455667788UL
        || child_first_cow_page[1] != 0x99aabbccddeeff00UL
        || parent_first_cow_page[0] != 0x2468ace013579bdfUL
        || parent_first_cow_page[1] != 0xfedcba9876543210UL
        || stack_word != 0xfeedfacecafebeefUL)
    {
        die(99);
    }
    /* Parent-first COW write on the still-shared `parent_first_cow_page`, plus
     * `child_first_cow_page` and `stack_word`, WHILE child 1 is still alive! */
    parent_first_cow_page[0] = 0x0f1e2d3c4b5a6978UL;
    parent_first_cow_page[1] = 0x8796a5b4c3d2e1f0UL;
    child_first_cow_page[0] = 0xaabbccddeeff0011UL;
    child_first_cow_page[1] = 0x13572468ace0bdf1UL;
    stack_word = 0xcafed00d87654321UL;
    if (parent_first_cow_page[0] != 0x0f1e2d3c4b5a6978UL
        || parent_first_cow_page[1] != 0x8796a5b4c3d2e1f0UL
        || child_first_cow_page[0] != 0xaabbccddeeff0011UL
        || child_first_cow_page[1] != 0x13572468ace0bdf1UL
        || stack_word != 0xcafed00d87654321UL)
    {
        die(100);
    }
    char p_done = 'P';
    if (sys3(NR_WRITE, (u64)p_to_child[1], (u64)&p_done, 1) != 1) {
        die(101);
    }
    /* Exit-before-wait: block until kernel closes p_exit[1] during child 1 exit_group. */
    char eof_buf = 0;
    if (read_retry(p_exit[0], &eof_buf, 1) != 0) {
        die(102);
    }
    sys1(NR_CLOSE, (u64)p_to_parent[0]);
    sys1(NR_CLOSE, (u64)p_to_child[1]);
    sys1(NR_CLOSE, (u64)p_exit[0]);

    u32 status1 = 0;
    i64 waited1;
    do {
        waited1 = sys4(NR_WAIT4, (u64)pid1, (u64)&status1, 0, 0);
    } while (waited1 == -EINTR);
    if (waited1 != pid1 || (status1 & 0x7fU) != 0 || ((status1 >> 8) & 0xffU) != 42U) {
        die(103);
    }
    /* Verify child 1's subsequent write to parent_first_cow_page did not leak back. */
    if (parent_first_cow_page[0] != 0x0f1e2d3c4b5a6978UL) {
        die(104);
    }
    sys0(NR_GETPID);
    if (__atomic_load_n(&sigchld_count, __ATOMIC_ACQUIRE) != 1U) {
        die(105);
    }

    /* --- Child 2: deterministic host-observed wait-before-exit (ZERO sched_yield) --- */
    int p2_ready[2];
    if (sys2(NR_PIPE2, (u64)p2_ready, 0) != 0) {
        die(106);
    }
    int relay[2];
    if (sys2(NR_PIPE2, (u64)relay, 0) != 0) {
        die(120);
    }
    relay_wr = relay[1];
    if (spawn_relay_thread() <= 0) {
        die(121);
    }
    i64 pid2 = sys5(NR_CLONE, SIGCHLD, 0, 0, 0, 0);
    if (pid2 < 0) {
        die(107);
    }
    if (pid2 == 0) {
        sys1(NR_CLOSE, (u64)p2_ready[0]);
        char r = '2';
        if (sys3(NR_WRITE, (u64)p2_ready[1], (u64)&r, 1) != 1) {
            die(108);
        }
        sys1(NR_CLOSE, (u64)p2_ready[1]);
        sys1(NR_CLOSE, (u64)relay[1]);
        /* Block until the root's relay thread forwards the host's 'G'. */
        char g = 0;
        if (read_retry(relay[0], &g, 1) != 1 || g != 'G') {
            die(109);
        }
        if (child_first_cow_page[0] != 0xaabbccddeeff0011UL
            || child_first_cow_page[1] != 0x13572468ace0bdf1UL
            || parent_first_cow_page[0] != 0x0f1e2d3c4b5a6978UL)
        {
            die(110);
        }
        write_str("CHILD2_OK\n", 10);
        die(43);
    }
    sys1(NR_CLOSE, (u64)relay[0]);
    sys1(NR_CLOSE, (u64)p2_ready[1]);
    char r2 = 0;
    if (read_retry(p2_ready[0], &r2, 1) != 1 || r2 != '2') {
        die(111);
    }
    sys1(NR_CLOSE, (u64)p2_ready[0]);
    u32 status2 = 0;
    if (sys4(NR_WAIT4, (u64)pid2, (u64)&status2, WNOHANG, 0) != 0) {
        die(112);
    }

    /* Immediately park in blocking wait4; host releases Child 2 only after seeing
     * `root read wait evidence: ZoneParkedChildWait` in `--stall-report`. */
    i64 waited2;
    do {
        waited2 = sys4(NR_WAIT4, (u64)pid2, (u64)&status2, 0, 0);
    } while (waited2 == -EINTR);
    if (waited2 != pid2 || (status2 & 0x7fU) != 0 || ((status2 >> 8) & 0xffU) != 43U) {
        die(113);
    }
    sys0(NR_GETPID);
    if (__atomic_load_n(&sigchld_count, __ATOMIC_ACQUIRE) != 2U) {
        die(114);
    }

    write_str("PARENT_OK\n", 10);
    die(0);
}
