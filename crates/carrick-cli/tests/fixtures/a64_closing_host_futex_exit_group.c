/*
 * #4118 Bug (b): ring-born sibling calls exit_group(42) while the root leader
 * is parked on a host-forwarded non-private FUTEX_WAIT (op=0, Enrolled host
 * BlockedContinuation with zone_wait == None).
 *
 * Closing wakes the root leader via wake_native_terminal_members ->
 * scheduler.wake_control (no Ready event published on the host continuation).
 * Before the fix, SoftA64ExitService::resume_blocked called
 * resume_blocked_lease() -> ready_event() -> MissingContinuation -> exit 125.
 * After the fix, CarrierExecutor/SoftA64 retires via retire_terminal_blocked ->
 * cancel_terminal_blocked_lease -> stdout "C\n", exit 42.
 *
 * Failure codes: 91 clone failed, 92 host futex returned unexpectedly,
 * 93 write failed.
 */

typedef unsigned long u64;
typedef long i64;
typedef unsigned int u32;

#define FUTEX_WAIT_SHARED 0UL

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

static __attribute__((noreturn)) void exit_group(int code) {
    sys1(94, (u64)code);
    __asm__ volatile("brk #0");
    __builtin_unreachable();
}

static unsigned char worker_stack[16384] __attribute__((aligned(16)));
static volatile u32 worker_tidword = 1;
static volatile u32 never_woken = 0;

static __attribute__((noreturn, used)) void worker_entry(void) {
    const char ok[2] = { 'C', '\n' };
    if (sys3(64, 1, (u64)ok, 2) != 2) {
        exit_group(93);
    }
    exit_group(42);
}

static i64 spawn_worker(void) {
    u64 flags = 0x250f00UL;
    u64 stack_top = (u64)(worker_stack + sizeof(worker_stack));
    register u64 x0 __asm__("x0") = flags;
    register u64 x1 __asm__("x1") = stack_top;
    register u64 x2 __asm__("x2") = 0;
    register u64 x3 __asm__("x3") = 0;
    register u64 x4 __asm__("x4") = (u64)&worker_tidword;
    register u64 x8 __asm__("x8") = 220;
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
    if (spawn_worker() < 0) {
        exit_group(91);
    }
    /* Non-private FUTEX_WAIT (op=0) forwards to the host SyscallDispatcher and
     * parks the root leader on a host BlockedContinuation::FutexWait. */
    (void)sys4(98, (u64)&never_woken, FUTEX_WAIT_SHARED, 0, 0);
    exit_group(92);
}
