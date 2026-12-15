/*
 * #4141: a ring member queued behind a host-loaded leader that never yields
 * (the shape of the static Go stall). The root clones one member, then spins
 * without a syscall: it never parks and never yields its CPU. The member
 * sleeps SLEEPS times in nanosleep (1 ms each; on the soft A64 seat each
 * expiry places the member back on the zone queue of the slot the spinning
 * leader holds), then writes "R\n" and ends the group with exit_group(42).
 *
 * Linux ends the leader's time slice and runs the member, so the program
 * exits 42 with stdout "R\n". A carrier whose preemption driver does not
 * count the zone-queued member as demand on the leader's CPU never runs the
 * member again: the run stalls until its bound.
 *
 * Failure codes: 91 clone failed, 92 a sleep failed (its errno on stdout as
 * "Ennn"), 94 the write failed.
 */

typedef unsigned long u64;
typedef long i64;
typedef unsigned int u32;

struct timespec {
    i64 tv_sec;
    i64 tv_nsec;
};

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

static __attribute__((noreturn)) void exit_group(int code) {
    sys1(94, (u64)code);
    __asm__ volatile("brk #0");
    __builtin_unreachable();
}

#ifndef SLEEPS
#define SLEEPS 8
#endif

static unsigned char member_stack[16384] __attribute__((aligned(16)));
/* Initialized, so the RW segment carries .data and its file offset stays
 * inside the file: a bss-only PT_LOAD past EOF is refused today (#4104). */
static volatile u32 member_tidword = 1;
static volatile u64 spins;

static void report_errno(i64 r) {
    u64 e = (u64)(-r);
    char line[5] = { 'E', (char)('0' + (e / 100) % 10), (char)('0' + (e / 10) % 10),
                     (char)('0' + e % 10), '\n' };
    sys3(64, 1, (u64)line, sizeof(line));
}

static __attribute__((noreturn, used)) void member_entry(void) {
    for (int i = 0; i < SLEEPS; i++) {
        struct timespec nap = { 0, 1000000 };
        /* nanosleep(&nap, NULL) */
        i64 r = sys2(101, (u64)&nap, 0);
        if (r != 0) {
            report_errno(r);
            exit_group(92);
        }
    }
    static const char out[2] = { 'R', '\n' };
    if (sys3(64, 1, (u64)out, 2) != 2) {
        exit_group(94);
    }
    exit_group(42);
}

static i64 spawn_member(void) {
    u64 flags = 0x250f00UL; /* CLONE_VM|FS|FILES|SIGHAND|THREAD|SYSVSEM|CHILD_CLEARTID */
    register u64 x0 __asm__("x0") = flags;
    register u64 x1 __asm__("x1") = (u64)(member_stack + sizeof(member_stack));
    register u64 x2 __asm__("x2") = 0;
    register u64 x3 __asm__("x3") = 0;
    register u64 x4 __asm__("x4") = (u64)&member_tidword;
    register u64 x8 __asm__("x8") = 220; /* clone */
    __asm__ volatile(
        "svc #0\n"
        "cbnz x0, 1f\n"
        "bl member_entry\n"
        "1:\n"
        : "+r"(x0)
        : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x8)
        : "memory", "x30"
    );
    return (i64)x0;
}

void _start(void) {
    if (spawn_member() < 0) {
        exit_group(91);
    }
    /* Never yield: no syscall, no park. Only a preemption runs the member. */
    for (;;) {
        spins = spins + 1;
    }
}
