// A forked vfork lender whose sibling thread execs under its borrower
// (#3799, #3860 review round 3).
//
// Each round has three live tasks on one MM. The root forks a lender. The
// lender's worker thread vforks and is suspended on the child; the lender's
// main thread then calls execve. Linux kills the suspended worker, gives
// the lender a fresh MM and drops only the lender's reference to the old
// one: the vfork child keeps running on the old MM, which lives until its
// last user leaves. The lender is a fork child, never the run root, so its
// MM is ordinary fork stock that must come back every round.
//
// FAULT: the child waits for the successor image's byte (so the exec has
// committed), then maps four fresh pages and touches sixteen untouched
// pages of a map the lender made, storing a distinct high-bit word in each
// and reading every one back, acknowledges and exits. The successor reaps
// it and exits 0.
//
// RACE: the child sleeps `round * 50 us mod 3 ms` and exits while the
// lender's exec is in flight, so the loan ends before, during or after the
// exec's commit. RACE_EXEC: the child execs instead of exiting.
//
// The root prints `ok=<rounds>` in hex and exits 7.
//
// 81: pipe2 failed or misnumbered; 82: the fork failed (errno printed);
// 83: a lender's wait status was not exit 0 (round in the high half, status
// in the low); 85: the worker thread did not start; 86: the lender's exec
// returned; 87: the successor's wait for the vfork child failed or its
// status was not 0; 88: the child's report was not `C` (`b`: a page lost
// its word; `m`: the fresh map failed); 91/92: the child's pipe read or
// write failed; 94/95: the successor's pipe write or read failed.
//
// No libc: the clones are raw syscalls.
#ifndef ROUNDS
#define ROUNDS 1
#endif

static long sc(long n, long a, long b, long c, long d, long e, long f) {
    register long r10 __asm__("r10") = d;
    register long r8 __asm__("r8") = e;
    register long r9 __asm__("r9") = f;
    long ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9) : "rcx", "r11", "memory");
    return ret;
}

// `clone(CLONE_VM | CLONE_VFORK | SIGCHLD)` on the caller's own stack.
long vfork_run(void (*body)(long), long arg);
__asm__(".globl vfork_run\n"
        "vfork_run:\n"
        " mov %rdi,%r8\n"
        " mov %rsi,%r9\n"
        " mov $56,%eax\n"
        " mov $0x4111,%edi\n"
        " xor %esi,%esi\n"
        " xor %edx,%edx\n"
        " xor %r10d,%r10d\n"
        " syscall\n"
        " test %rax,%rax\n"
        " jnz 1f\n"
        " mov %r9,%rdi\n"
        " and $-16,%rsp\n"
        " call *%r8\n"
        " ud2\n"
        "1: ret\n");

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

#define PAGES 16
#define FRESH 4
static volatile int worker_started;
static volatile int child_started;
static long round_now;
static unsigned long *made;
static char *image;
static char **environment;

// Distinct, asymmetric high-bit words per page and round.
static unsigned long word_for(long page) {
    return 0x8badf00d00000000UL ^ ((unsigned long)page << 44) ^ ((unsigned long)round_now << 20)
        ^ (0x5eed0000UL + (unsigned long)page);
}

static void nap_us(long us) {
    long t[2] = {us / 1000000, (us % 1000000) * 1000};
    sc(35, (long)t, 0, 0, 0, 0, 0);
}

static void exec_self(char *role) {
    char *args[3] = {image, role, 0};
    sc(59, (long)image, (long)args, (long)environment, 0, 0, 0);
    sc(59, (long)"/proc/self/exe", (long)args, (long)environment, 0, 0, 0);
}

static void child_body(long arg) {
    (void)arg;
    child_started = 1;
#if defined(RACE) || defined(RACE_EXEC)
    nap_us((round_now * 50) % 3000);
#ifdef RACE_EXEC
    exec_self("c");
    sc(231, 86, 0, 0, 0, 0, 0);
#endif
    sc(231, 0, 0, 0, 0, 0, 0);
#else
    char byte = 0;
    // The successor image's byte: the lender's exec has committed.
    if (sc(0, 3, (long)&byte, 1, 0, 0, 0) != 1 || byte != 'E') sc(231, 91, 0, 0, 0, 0, 0);
    byte = 'C';
    unsigned long *fresh = (unsigned long *)sc(9, 0, FRESH * 4096, 3, 0x22, -1, 0);
    if ((unsigned long)fresh >= (unsigned long)-4095) {
        byte = 'm';
    } else {
        for (long page = 0; page < FRESH; page++) fresh[page * 512] = ~word_for(page);
        for (long page = 0; page < PAGES; page++) made[page * 512] = word_for(page);
        for (long page = 0; page < FRESH; page++)
            if (fresh[page * 512] != ~word_for(page)) byte = 'b';
        for (long page = 0; page < PAGES; page++)
            if (made[page * 512] != word_for(page)) byte = 'b';
    }
    if (sc(1, 6, (long)&byte, 1, 0, 0, 0) != 1) sc(231, 92, 0, 0, 0, 0, 0);
    sc(231, 0, 0, 0, 0, 0, 0);
#endif
}

static void worker(long arg) {
    (void)arg;
    worker_started = 1;
    vfork_run(child_body, 0);
    // The child left before the exec committed: wait to be killed by it.
    for (;;) nap_us(1000);
}

static void put_hex(char *at, unsigned long value, int digits) {
    for (int i = 0; i < digits; i++) at[digits - 1 - i] = "0123456789abcdef"[(value >> (4 * i)) & 15];
}

static void fail(int code, unsigned long value) {
    char line[] = "fail 0x0000000000000000\n";
    put_hex(line + 7, value, 16);
    sc(1, 1, (long)line, sizeof line - 1, 0, 0, 0);
    sc(231, code, 0, 0, 0, 0, 0);
}

static void lender(void) {
    made = (unsigned long *)sc(9, 0, PAGES * 4096, 3, 0x22, -1, 0); // mmap rw private anon
    long *stack = (long *)sc(9, 0, 1 << 16, 3, 0x22, -1, 0);
    long *top = (long *)((char *)stack + (1 << 16));
    top[-2] = 0;
    top[-1] = (long)worker;
    // CLONE_VM|FS|FILES|SIGHAND|THREAD|SYSVSEM
    if (thread_spawn(0x50f00, top - 2) < 0) sc(231, 85, 0, 0, 0, 0, 0);
    for (int tries = 0; tries < 400000 && !child_started; tries++) sc(24, 0, 0, 0, 0, 0, 0); // sched_yield
    if (!child_started) sc(231, 85, 0, 0, 0, 0, 0);
    exec_self("s");
    sc(231, 86, 0, 0, 0, 0, 0);
}

// The lender's exec successor: a fresh image on a fresh MM.
static void successor(void) {
#if !defined(RACE) && !defined(RACE_EXEC)
    char byte = 'E';
    if (sc(1, 4, (long)&byte, 1, 0, 0, 0) != 1) sc(231, 94, 0, 0, 0, 0, 0);
    if (sc(0, 5, (long)&byte, 1, 0, 0, 0) != 1) sc(231, 95, 0, 0, 0, 0, 0);
    if (byte != 'C') sc(231, 88, 0, 0, 0, 0, 0);
#endif
    int status = -1;
    if (sc(61, -1, (long)&status, 0, 0, 0, 0) <= 0 || status != 0) sc(231, 87, 0, 0, 0, 0, 0);
    sc(231, 0, 0, 0, 0, 0, 0);
}

void start_c(long *sp) {
    long argc = sp[0];
    char **argv = (char **)(sp + 1);
    image = argv[0];
    environment = argv + argc + 1;
    if (argc > 1 && argv[1][0] == 's') successor();
    if (argc > 1) sc(231, 0, 0, 0, 0, 0, 0);
    int first[2] = {-1, -1};
    int second[2] = {-1, -1};
    if (sc(293, (long)first, 0, 0, 0, 0, 0) != 0 || first[0] != 3 || first[1] != 4
        || sc(293, (long)second, 0, 0, 0, 0, 0) != 0 || second[0] != 5 || second[1] != 6)
        fail(81, 0);
    for (long round = 0; round < ROUNDS; round++) {
        round_now = round;
        long pid = sc(56, 17, 0, 0, 0, 0, 0); // fork
        if (pid < 0) fail(82, ((unsigned long)round << 32) | (unsigned long)-pid);
        if (pid == 0) lender();
        int status = -1;
        if (sc(61, pid, (long)&status, 0, 0, 0, 0) != pid || status != 0)
            fail(83, ((unsigned long)round << 32) | (unsigned int)status);
    }
    char line[] = "ok=0000\n";
    put_hex(line + 3, ROUNDS, 4);
    sc(1, 1, (long)line, sizeof line - 1, 0, 0, 0);
    sc(231, 7, 0, 0, 0, 0, 0);
}
__asm__(".globl _start\n_start:\n mov %rsp,%rdi\n and $-16,%rsp\n call start_c\n hlt\n");
