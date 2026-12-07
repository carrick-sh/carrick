// CLOCK_MONOTONIC never steps back between two live threads (#3703).
//
// The main thread and one raw `CLONE_VM` thread take strict turns. On its
// turn a thread reads `clock_gettime(CLOCK_MONOTONIC)`, checks the value is
// not below the one the other thread just published, publishes its own and
// hands the turn over. Between turns the main thread burns a few hundred
// loop iterations and the other thread none, so the two do different amounts
// of work per read. Prints `clock=ok` and exits 7, or prints the turn and the
// two values of the first step back and exits 95.
//
// No libc: the thread is a raw `clone` call on a mapped stack.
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
#define TURNS 600L
static volatile long turn;  // even: main reads next; odd: the thread does
static volatile long last;  // the value the previous turn published
static volatile long bad_turn, bad_prev, bad_now;
static volatile long spin_sink;

static long now(void) {
    long ts[2];
    if (sc(228, 1, (long)ts, 0, 0, 0, 0) != 0) return -1; // clock_gettime(CLOCK_MONOTONIC)
    return ts[0] * 1000000000L + ts[1];
}

static void take_turns(long parity, long spin) {
    for (;;) {
        long t = turn;
        if (t >= TURNS || bad_turn) return;
        if ((t & 1) != parity) {
            sc(24, 0, 0, 0, 0, 0, 0); // sched_yield
            continue;
        }
        for (long i = 0; i < spin; i++) spin_sink += i;
        long prev = last;
        long value = now();
        if (value < prev || value < 0) {
            bad_prev = prev;
            bad_now = value;
            bad_turn = t + 1;
            return;
        }
        last = value;
        turn = t + 1;
    }
}

static void member(void *unused) {
    (void)unused;
    take_turns(1, 0);
}

static void put_hex(const char *label, long value) {
    char line[40];
    int n = 0;
    while (*label) line[n++] = *label++;
    for (int i = 15; i >= 0; i--) line[n++] = "0123456789abcdef"[(value >> (4 * i)) & 15];
    line[n++] = '\n';
    sc(1, 1, (long)line, n, 0, 0, 0);
}

void start_c(long *sp) {
    (void)sp;
    long stack = sc(9, 0, 65536, 3, 0x22, -1, 0);
    if (stack < 0 && stack > -4096) sc(231, 96, 0, 0, 0, 0, 0);
    long *top = (long *)(stack + 65536) - 2;
    top[0] = 0;
    top[1] = (long)member;
    if (thread_spawn(CLONE_THREAD_FLAGS, top) < 0) sc(231, 97, 0, 0, 0, 0, 0);
    take_turns(0, 300);
    if (bad_turn) {
        put_hex("step back at turn=", bad_turn);
        put_hex("prev=", bad_prev);
        put_hex("now=", bad_now);
        sc(231, 95, 0, 0, 0, 0, 0);
    }
    sc(1, 1, (long)"clock=ok\n", 9, 0, 0, 0);
    sc(231, 7, 0, 0, 0, 0, 0);
}
__asm__(".globl _start\n_start:\n mov %rsp,%rdi\n and $-16,%rsp\n call start_c\n hlt\n");
