/*
 * #4324: a forked child computes at EL0, in its own address space, while its
 * parent waits for it in wait4. A host interrupt of the CPU they share must
 * only pause the child: it resumes with its registers and memory intact.
 *
 * The parent ignores SIGTERM, so the host can interrupt the carrier with
 * SIGTERM as often as it likes and the program must not notice (signal(7): an
 * ignored signal is discarded and interrupts nothing). The child prints "R\n"
 * and then runs LOOPS rounds of a register-only recurrence, with no syscall
 * and no memory access: every interrupt the host sends after "R\n" and before
 * the child's exit stops the CPU in the child's EL0 code. It then checks its
 * result and a page it wrote after the fork, and exits 7. The parent checks
 * that its own copy of the page kept the parent's value and prints "P\n". It
 * then reads stdin to its end, so the host decides when its last interrupt was
 * sent, and exits 0.
 *
 * Failure codes: 81 sigaction, 82 fork, 83 ready marker, 84 the recurrence's
 * result, 85 the child's page, 86 wait4, 87 the child's status, 88 the
 * parent's page, 89 the final marker, 90 stdin.
 */

typedef unsigned long u64;
typedef long i64;

#define NR_READ 63
#define NR_WRITE 64
#define NR_EXIT_GROUP 94
#define NR_RT_SIGACTION 134
#define NR_CLONE 220
#define NR_WAIT4 260
#define SIGTERM 15
#define SIGCHLD 17
#define SIG_IGN 1UL
#define EINTR 4

#ifndef LOOPS
#define LOOPS 400000000UL
#endif

struct kernel_sigaction {
    u64 sa_handler;
    u64 sa_flags;
    u64 sa_restorer;
    u64 sa_mask;
};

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
    sys5(NR_EXIT_GROUP, code, 0, 0, 0, 0);
    for (;;) {
        __asm__ volatile("brk #0");
    }
}

static void say(const char *line, u64 code) {
    if (sys5(NR_WRITE, 1, (u64)line, 2, 0, 0) != 2) {
        die(code);
    }
}

__attribute__((aligned(4096))) static volatile u64 page[512] = {0x5041524e54UL};

void _start(void) {
    struct kernel_sigaction ignore = {SIG_IGN, 0, 0, 0};
    if (sys5(NR_RT_SIGACTION, SIGTERM, (u64)&ignore, 0, 8, 0) != 0) {
        die(81);
    }
    i64 child = sys5(NR_CLONE, SIGCHLD, 0, 0, 0, 0);
    if (child < 0) {
        die(82);
    }
    if (child == 0) {
        page[0] = 0x4348494c44UL;
        say("R\n", 83);
        /* x += count, for count = LOOPS .. 1: LOOPS * (LOOPS + 1) / 2. */
        u64 sum = 0;
        u64 count = LOOPS;
        __asm__ volatile("1: add %0, %0, %1\n"
                         "   subs %1, %1, #1\n"
                         "   b.ne 1b\n"
                         : "+r"(sum), "+r"(count)
                         :
                         : "cc");
        if (sum != LOOPS * (LOOPS + 1UL) / 2UL || count != 0) {
            die(84);
        }
        if (page[0] != 0x4348494c44UL) {
            die(85);
        }
        die(7);
    }
    int status = 0;
    i64 reaped;
    do {
        reaped = sys5(NR_WAIT4, (u64)child, (u64)&status, 0, 0, 0);
    } while (reaped == -EINTR);
    if (reaped != child) {
        die(86);
    }
    if (status != 7 << 8) {
        die(87);
    }
    if (page[0] != 0x5041524e54UL) {
        die(88);
    }
    say("P\n", 89);
    char byte;
    i64 got;
    do {
        got = sys5(NR_READ, 0, (u64)&byte, 1, 0, 0);
    } while (got == 1 || got == -EINTR);
    die(got == 0 ? 0 : 90);
}
