/*
 * Two-live-process soft AArch64 synchronized two-way COW + wait4 ordering witness (#4102, #4145 P0-9).
 *
 * Verifies deterministically (zero sleeps, pipe-synchronized):
 *   1. Synchronized TWO-WAY live COW (Child 1):
 *      - Parent forks child 1 via clone(SIGCHLD, 0, 0, 0, 0).
 *      - While BOTH parent and child 1 are alive:
 *        a. Child 1 verifies initial cow_page[0..2] + stack_word, writes its own
 *           values (child COW), and sends 'C' on p_to_parent[1].
 *        b. Parent reads 'C', verifies its own cow_page + stack_word were NOT
 *           corrupted by child 1's live COW write, then mutates its OWN cow_page
 *           + stack_word (root COW) WHILE child 1 is still alive, and sends 'P'
 *           on p_to_child[1].
 *        c. Child 1 reads 'P', verifies its cow_page[0], cow_page[1], and
 *           stack_word were NOT corrupted by parent's live root COW write,
 *           prints "CHILD_COW\n", and exits 42 (leaving p_exit[1] open so
 *           kernel closes it on exit).
 *   2. Exit-before-wait ordering (Child 1):
 *      - Parent blocks in read(p_exit[0]) until EOF (0), guaranteeing child 1
 *        has already reached exit teardown before parent enters wait4(pid1).
 *      - Parent reaps child 1 via wait4 and checks WIFEXITED && WEXITSTATUS == 42.
 *   3. Wait-before-exit ordering (Child 2):
 *      - Parent forks child 2, which blocks reading 'G' from p2_go[0].
 *      - Parent checks wait4(pid2, WNOHANG) == 0 (still live), writes 'G' to
 *        p2_go[1], and immediately blocks in wait4(pid2, 0) while child 2
 *        verifies parent's updated cow_page[0], yields via sched_yield, prints
 *        "CHILD2_OK\n", and exits 43, waking parent's parked wait4.
 *   4. Parent prints "PARENT_OK\n" and exits 0.
 */

typedef unsigned long u64;
typedef long i64;
typedef unsigned int u32;

#define NR_CLOSE 57
#define NR_PIPE2 59
#define NR_READ 63
#define NR_WRITE 64
#define NR_EXIT_GROUP 94
#define NR_SCHED_YIELD 124
#define NR_CLONE 220
#define NR_WAIT4 260
#define SIGCHLD 17
#define WNOHANG 1
#define EINTR 4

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

static void die(u64 code) {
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

__attribute__((aligned(4096))) static volatile u64 cow_page[512] = {
    0x1122334455667788UL,
    0x99aabbccddeeff00UL,
};

void _start(void) {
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

    // --- Child 1: synchronized two-way live COW + exit-before-wait ---
    i64 pid1 = sys5(NR_CLONE, SIGCHLD, 0, 0, 0, 0);
    if (pid1 < 0) {
        die(91);
    }
    if (pid1 == 0) {
        sys1(NR_CLOSE, (u64)p_to_parent[0]);
        sys1(NR_CLOSE, (u64)p_to_child[1]);
        sys1(NR_CLOSE, (u64)p_exit[0]);

        if (cow_page[0] != 0x1122334455667788UL
            || cow_page[1] != 0x99aabbccddeeff00UL
            || stack_word != 0xfeedfacecafebeefUL)
        {
            die(92);
        }
        cow_page[0] = 0xdeadbeef12345678UL;
        stack_word = 0x5555666677778888UL;
        if (cow_page[0] != 0xdeadbeef12345678UL || stack_word != 0x5555666677778888UL) {
            die(93);
        }
        // Tell parent child's live COW write is done; wait for parent's live COW write.
        char ch = 'C';
        if (sys3(NR_WRITE, (u64)p_to_parent[1], (u64)&ch, 1) != 1) {
            die(94);
        }
        char ack = 0;
        if (read_retry(p_to_child[0], &ack, 1) != 1 || ack != 'P') {
            die(95);
        }
        // Parent mutated cow_page[0], cow_page[1], and stack_word while we were live;
        // verify none of parent's writes leaked into our address space.
        if (cow_page[0] != 0xdeadbeef12345678UL
            || cow_page[1] != 0x99aabbccddeeff00UL
            || stack_word != 0x5555666677778888UL)
        {
            die(96);
        }
        write_str("CHILD_COW\n", 10);
        // Leave p_exit[1] open so kernel exit_group teardown closes it and signals EOF.
        die(42);
    }

    sys1(NR_CLOSE, (u64)p_to_parent[1]);
    sys1(NR_CLOSE, (u64)p_to_child[0]);
    sys1(NR_CLOSE, (u64)p_exit[1]);

    // Wait for child 1's live COW write, verify isolation, then perform parent's
    // live root COW write WHILE child 1 is still alive.
    char c_done = 0;
    if (read_retry(p_to_parent[0], &c_done, 1) != 1 || c_done != 'C') {
        die(97);
    }
    if (cow_page[0] != 0x1122334455667788UL
        || cow_page[1] != 0x99aabbccddeeff00UL
        || stack_word != 0xfeedfacecafebeefUL)
    {
        die(98);
    }
    cow_page[0] = 0xaabbccddeeff0011UL;
    cow_page[1] = 0x13572468ace0bdf1UL;
    stack_word = 0xcafed00d87654321UL;
    if (cow_page[0] != 0xaabbccddeeff0011UL
        || cow_page[1] != 0x13572468ace0bdf1UL
        || stack_word != 0xcafed00d87654321UL)
    {
        die(99);
    }
    char p_done = 'P';
    if (sys3(NR_WRITE, (u64)p_to_child[1], (u64)&p_done, 1) != 1) {
        die(100);
    }
    // Exit-before-wait: wait for kernel close of p_exit[1] during child 1 exit_group.
    char eof_buf = 0;
    if (read_retry(p_exit[0], &eof_buf, 1) != 0) {
        die(101);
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
        die(102);
    }

    // --- Child 2: wait-before-exit ordering ---
    int p2_ready[2];
    int p2_go[2];
    if (sys2(NR_PIPE2, (u64)p2_ready, 0) != 0 || sys2(NR_PIPE2, (u64)p2_go, 0) != 0) {
        die(103);
    }
    i64 pid2 = sys5(NR_CLONE, SIGCHLD, 0, 0, 0, 0);
    if (pid2 < 0) {
        die(104);
    }
    if (pid2 == 0) {
        sys1(NR_CLOSE, (u64)p2_ready[0]);
        sys1(NR_CLOSE, (u64)p2_go[1]);
        char r = '2';
        if (sys3(NR_WRITE, (u64)p2_ready[1], (u64)&r, 1) != 1) {
            die(105);
        }
        char g = 0;
        if (read_retry(p2_go[0], &g, 1) != 1 || g != 'G') {
            die(106);
        }
        // Yield so parent is parked inside blocking wait4 before we exit.
        for (int i = 0; i < 8; i++) {
            sys0(NR_SCHED_YIELD);
        }
        // Child 2 inherited parent's mutated cow_page values.
        if (cow_page[0] != 0xaabbccddeeff0011UL || cow_page[1] != 0x13572468ace0bdf1UL) {
            die(107);
        }
        write_str("CHILD2_OK\n", 10);
        die(43);
    }
    sys1(NR_CLOSE, (u64)p2_ready[1]);
    sys1(NR_CLOSE, (u64)p2_go[0]);
    char r2 = 0;
    if (read_retry(p2_ready[0], &r2, 1) != 1 || r2 != '2') {
        die(108);
    }
    u32 status2 = 0;
    // Child 2 is alive and blocked on p2_go[0]: WNOHANG must return 0.
    if (sys4(NR_WAIT4, (u64)pid2, (u64)&status2, WNOHANG, 0) != 0) {
        die(109);
    }
    char g2 = 'G';
    if (sys3(NR_WRITE, (u64)p2_go[1], (u64)&g2, 1) != 1) {
        die(110);
    }
    sys1(NR_CLOSE, (u64)p2_ready[0]);
    sys1(NR_CLOSE, (u64)p2_go[1]);

    // Immediately park in blocking wait4 before child 2 yields and exits.
    i64 waited2;
    do {
        waited2 = sys4(NR_WAIT4, (u64)pid2, (u64)&status2, 0, 0);
    } while (waited2 == -EINTR);
    if (waited2 != pid2 || (status2 & 0x7fU) != 0 || ((status2 >> 8) & 0xffU) != 43U) {
        die(111);
    }

    write_str("PARENT_OK\n", 10);
    die(0);
}
