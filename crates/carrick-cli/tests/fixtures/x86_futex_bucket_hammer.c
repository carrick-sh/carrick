// Two live threads hammer one futex bucket beside a full pool of blocked
// waiters, in a fork child and then in the run root (#3191).
//
// A futex wait that finds its hash bucket held by another thread's wait or
// wake must wait for that short section, never answer. glibc treats ENOSYS
// (or any other unexpected errno) from a futex wait as fatal. Each process:
//
//   park   POOL threads block in untimed FUTEX_WAIT on `park_word`, which
//          stays 0 until the end: the run's execution pool is exhausted by
//          blocked waiters, and the players below are the threads that
//          still run.
//   ping   two player threads take ROUNDS turns each on `turn`: a player
//          waits (FUTEX_WAIT_PRIVATE on the value it read) until the turn is
//          its parity, then advances it and wakes the other. Every wait
//          and wake is on the one word, so each round contends the bucket.
//          A wait answers 0 or EAGAIN (-11); a wake answers 0 or 1.
//          Anything else counts in `wrong`.
//   end    the main thread sets `park_word`, wakes it once with INT_MAX and
//          waits until every pool thread has finished. A pool thread that
//          had not parked yet sees 1 (or EAGAIN) and never parks, so the
//          one wake's count must equal the pool waits that answered 0:
//          no barrier on the pool's progress is needed or assumed.
//
// Each process prints "<who> ping=<rounds> wrong=<n> park=<ok>" where <ok>
// is 1 when the wake count equals the pool's woken waits. Linux reads
// "ping=ROUNDS wrong=0 park=1". Exit 7: both lines printed and the child
// exited 0. Ordered on futex words only: no sleep or yield decides
// anything.
//
// No libc: the threads are raw `clone` calls on mapped stacks.
static long sc(long n, long a, long b, long c, long d, long e, long f) {
    register long r10 __asm__("r10") = d;
    register long r8 __asm__("r8") = e;
    register long r9 __asm__("r9") = f;
    long ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9) : "rcx", "r11", "memory");
    return ret;
}
// rdi: clone flags; rsi: the new stack, holding the argument then the entry.
long thread_spawn(long flags, void *stack);
__asm__(".globl thread_spawn\n"
        "thread_spawn:\n"
        " mov $56,%eax\n"
        " xor %edx,%edx\n"
        " xor %r10d,%r10d\n"
        " xor %r8d,%r8d\n"
        " syscall\n"
        " test %rax,%rax\n"
        " jnz 1f\n"
        " pop %rdi\n"
        " pop %rax\n"
        " call *%rax\n"
        " mov $60,%eax\n"
        " xor %edi,%edi\n"
        " syscall\n"
        "1: ret\n");

#define CLONE_THREAD_FLAGS 0x50f00 /* VM | FS | FILES | SIGHAND | THREAD | SYSVSEM */
#define FUTEX_WAIT_PRIVATE 128
#define FUTEX_WAKE_PRIVATE 129
#ifndef POOL
#define POOL 16
#endif
#ifndef ROUNDS
#define ROUNDS 20000
#endif

static volatile int turn;
static volatile int wrong;
static volatile int players_done;
static volatile int park_word;
static volatile int park_done;
static volatile int park_woken;
static volatile int pings;

static long futex(volatile int *word, long op, long value) {
    return sc(202, (long)word, op, value, 0, 0, 0);
}

static void bump(volatile int *word) {
    __atomic_add_fetch(word, 1, __ATOMIC_RELEASE);
    if (futex(word, FUTEX_WAKE_PRIVATE, 0x7fffffff) < 0)
        __atomic_add_fetch(&wrong, 1, __ATOMIC_RELEASE);
}

// Wait, untimed, until *word == target, counting any answer Linux never gives.
static void wait_eq(volatile int *word, int target) {
    for (;;) {
        int cur = __atomic_load_n(word, __ATOMIC_ACQUIRE);
        if (cur == target) return;
        long r = futex(word, FUTEX_WAIT_PRIVATE, cur);
        if (r != 0 && r != -11) __atomic_add_fetch(&wrong, 1, __ATOMIC_RELEASE);
    }
}

static void spawn(void (*entry)(long), long arg) {
    long stack = sc(9, 0, 65536, 3, 0x22, -1, 0);
    if (stack < 0 && stack > -4096) sc(231, 91, 0, 0, 0, 0, 0);
    long *top = (long *)(stack + 65536);
    *--top = (long)entry;
    *--top = arg;
    if (thread_spawn(CLONE_THREAD_FLAGS, top) < 0) sc(231, 92, 0, 0, 0, 0, 0);
}

static void park_entry(long i) {
    (void)i;
    for (;;) {
        if (__atomic_load_n(&park_word, __ATOMIC_ACQUIRE) == 1) break;
        long r = futex(&park_word, FUTEX_WAIT_PRIVATE, 0);
        if (r == 0) __atomic_add_fetch(&park_woken, 1, __ATOMIC_RELEASE);
        else if (r != -11) __atomic_add_fetch(&wrong, 1, __ATOMIC_RELEASE);
    }
    bump(&park_done);
}

static void player(long parity) {
    for (int i = 0; i < ROUNDS; i++) {
        for (;;) {
            int cur = __atomic_load_n(&turn, __ATOMIC_ACQUIRE);
            if ((cur & 1) == parity) break;
            long r = futex(&turn, FUTEX_WAIT_PRIVATE, cur);
            if (r != 0 && r != -11) __atomic_add_fetch(&wrong, 1, __ATOMIC_RELEASE);
        }
        __atomic_add_fetch(&turn, 1, __ATOMIC_RELEASE);
        long r = futex(&turn, FUTEX_WAKE_PRIVATE, 1);
        if (r != 0 && r != 1) __atomic_add_fetch(&wrong, 1, __ATOMIC_RELEASE);
        if (parity == 0) __atomic_add_fetch(&pings, 1, __ATOMIC_RELAXED);
    }
    bump(&players_done);
}

static char *put(char *p, const char *s) {
    while (*s) *p++ = *s++;
    return p;
}

static char *put_long(char *p, long v) {
    char digits[24];
    int n = 0;
    unsigned long u = v < 0 ? -(unsigned long)v : (unsigned long)v;
    if (v < 0) *p++ = '-';
    do {
        digits[n++] = '0' + u % 10;
        u /= 10;
    } while (u);
    while (n) *p++ = digits[--n];
    return p;
}

static void run(const char *who) {
    turn = 0;
    wrong = 0;
    players_done = 0;
    park_word = 0;
    park_done = 0;
    park_woken = 0;
    pings = 0;
    for (long i = 0; i < POOL; i++) spawn(park_entry, i);
    spawn(player, 0);
    spawn(player, 1);
    wait_eq(&players_done, 2);
    // Release the parked pool with one wake. After the store no wait on
    // `park_word` can park (the kernel compares 0 against 1), so this one
    // wake ends every wait that parked, and each of those answers 0.
    __atomic_store_n(&park_word, 1, __ATOMIC_RELEASE);
    long woken = futex(&park_word, FUTEX_WAKE_PRIVATE, 0x7fffffff);
    if (woken < 0) __atomic_add_fetch(&wrong, 1, __ATOMIC_RELEASE);
    wait_eq(&park_done, POOL);
    char line[128];
    char *p = put(line, who);
    p = put(p, " ping=");
    p = put_long(p, pings);
    p = put(p, " wrong=");
    p = put_long(p, wrong);
    p = put(p, " park=");
    p = put_long(p, woken == __atomic_load_n(&park_woken, __ATOMIC_ACQUIRE));
    p = put(p, "\n");
    sc(1, 1, (long)line, p - line, 0, 0, 0);
}

// The kernel enters _start with no return address on the stack.
__attribute__((force_align_arg_pointer)) void _start(void) {
    long child = sc(57, 0, 0, 0, 0, 0, 0);
    if (child < 0) sc(231, 94, 0, 0, 0, 0, 0);
    if (child == 0) {
        run("child");
        sc(231, 0, 0, 0, 0, 0, 0);
    }
    int status = -1;
    if (sc(61, child, (long)&status, 0, 0, 0, 0) != child) sc(231, 95, 0, 0, 0, 0, 0);
    run("root");
    sc(231, status == 0 ? 7 : 96, 0, 0, 0, 0, 0);
}
