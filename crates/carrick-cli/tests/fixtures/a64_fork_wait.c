/*
 * Two-live-process soft AArch64 fork + COW + wait4 witness (#4102 L6a-2 PR 3).
 *
 * Verifies:
 *   1. Parent forks a native child via clone(SIGCHLD, 0, 0, 0, 0).
 *   2. Child reads inherited data + stack words, mutates both (triggering
 *      child COW faults), verifies its writes, prints "CHILD_COW\n", and
 *      exits 42 via exit_group(42).
 *   3. Parent waits via wait4(pid, &status, 0, 0), verifies WIFEXITED &&
 *      WEXITSTATUS == 42, verifies its own data + stack words were not
 *      corrupted by child COW writes, mutates its own COW page (root COW),
 *      prints "PARENT_OK\n", and exits 0.
 */

typedef unsigned long u64;
typedef long i64;
typedef unsigned int u32;

#define NR_WRITE 64
#define NR_EXIT_GROUP 94
#define NR_CLONE 220
#define NR_WAIT4 260
#define SIGCHLD 17
#define EINTR 4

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

__attribute__((aligned(4096))) static volatile u64 cow_page[512] = {
    0x1122334455667788UL,
    0x99aabbccddeeff00UL,
};

void _start(void) {
    volatile u64 stack_word = 0xfeedfacecafebeefUL;

    i64 pid = sys5(NR_CLONE, SIGCHLD, 0, 0, 0, 0);
    if (pid < 0) {
        die(91);
    }
    if (pid == 0) {
        if (cow_page[0] != 0x1122334455667788UL || stack_word != 0xfeedfacecafebeefUL) {
            die(92);
        }
        cow_page[0] = 0xdeadbeef12345678UL;
        stack_word = 0x5555666677778888UL;
        if (cow_page[0] != 0xdeadbeef12345678UL || stack_word != 0x5555666677778888UL) {
            die(93);
        }
        write_str("CHILD_COW\n", 10);
        die(42);
    }

    u32 status = 0;
    i64 waited;
    do {
        waited = sys4(NR_WAIT4, (u64)pid, (u64)&status, 0, 0);
    } while (waited == -EINTR);
    if (waited != pid) {
        die(94);
    }
    if ((status & 0x7fU) != 0 || ((status >> 8) & 0xffU) != 42U) {
        die(95);
    }
    if (cow_page[0] != 0x1122334455667788UL || stack_word != 0xfeedfacecafebeefUL) {
        die(96);
    }
    cow_page[0] = 0xaabbccddeeff0011UL;
    if (cow_page[0] != 0xaabbccddeeff0011UL) {
        die(97);
    }
    write_str("PARENT_OK\n", 10);
    die(0);
}
