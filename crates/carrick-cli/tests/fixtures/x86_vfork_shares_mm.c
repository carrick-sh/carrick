// vfork(2) shares the parent's address space (#3799).
//
// The child of `clone(CLONE_VM | CLONE_VFORK | SIGCHLD)` runs on its parent's
// memory until it execs or exits, and the parent is suspended until then.
// So a word the child stores before it leaves is visible to the parent when
// its clone returns. A copy-on-write child would hide the store.
//
// The child stores a distinct high-bit word per round, then leaves by one of:
//   (default)   `_exit(0)`;
//   -DEXEC      a failed `execve` (ENOENT), a second store, then a good
//               `execve` of this image with the argument `c` (it exits 0).
//               The second store witnesses that the failed exec did not
//               release the parent: a parent that ran on would race it;
//   -DKILLED    `kill(getpid(), SIGKILL)`: the parent must still be released,
//               and wait4 reports SIGKILL.
// The exec variant also sleeps 5 ms and then writes one byte to a pipe after
// the failed exec;
// the parent reads it without blocking when its clone returns (89 if it is
// not there yet: the parent ran before the child left). A pipe is shared
// whether or not the MM is, so -DORDER_ONLY checks only that order and
// skips the memory checks (91, 92).
// With -DSIBLING a second thread of the parent counts in a loop while the
// root vforks: the child waits (bounded) until it sees the sibling's count
// advance, so the sibling ran while the vfork parent was suspended.
//
// The root prints `ok=8` and exits 7. 91: the child's store was not visible
// when the clone returned; 92: the exec variant's post-failure store was not
// visible; 88: pipe2 failed; 89: the exec variant's pipe byte was not there;
// 87: the -DORDER_ONLY parent returned only after the exec'd image (which
// lingers 100 ms) exited, so the exec did not release it; 93: a wrong wait
// status (printed); 94: a failed clone (errno
// printed); 95: the sibling never ran during a vfork; 96: the sibling thread
// did not start.
//
// No libc: the clones are raw syscalls.
static long sc(long n, long a, long b, long c, long d, long e, long f) {
    register long r10 __asm__("r10") = d;
    register long r8 __asm__("r8") = e;
    register long r9 __asm__("r9") = f;
    long ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9) : "rcx", "r11", "memory");
    return ret;
}

// rdi: the child's body (never returns), rsi: its argument.
// `clone(CLONE_VM | CLONE_VFORK | SIGCHLD)` on the caller's own stack, as
// vfork does. The child calls the body below the parent's frame; the parent
// returns the child's pid, or -errno.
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

// -DROUNDS=n runs n rounds; the root still prints `ok=8`.
#ifndef ROUNDS
#define ROUNDS 8
#endif
static volatile unsigned long stored;
static volatile unsigned long after_failed_exec;
static volatile long sibling_count;
static volatile int sibling_started;
static volatile int stop;
static char *exec_path;
static char *exec_args[3];
static char **exec_envp;
static int order_pipe[2];

// Distinct, asymmetric high-bit words per round: a truncated or
// sign-extended copy can't match.
static unsigned long word_for(long round) {
    return 0x8badf00d00000000UL ^ ((unsigned long)round << 40) ^ (0x5eed0000UL + (unsigned long)round);
}

static void child_body(long round) {
    stored = word_for(round);
#ifdef SIBLING
    // Bounded: the sibling must advance while this parent is suspended.
    long seen = sibling_count;
    // At most about a second: 1 ms naps, so a slow (soft) CPU ends too.
    long tick[2] = {0, 1000000};
    for (int tries = 0; tries < 1000 && sibling_count == seen; tries++) sc(35, (long)tick, 0, 0, 0, 0, 0);
#endif
#if defined(EXEC)
    sc(59, (long)"/nonexistent/vfork-shares-mm", (long)exec_args, (long)exec_envp, 0, 0, 0);
    after_failed_exec = ~word_for(round);
    // Leave the CPU before the write: a parent released early runs here.
    long nap[2] = {0, 5000000};
    sc(35, (long)nap, 0, 0, 0, 0, 0);
    sc(1, order_pipe[1], (long)"x", 1, 0, 0, 0);
    sc(59, (long)exec_path, (long)exec_args, (long)exec_envp, 0, 0, 0);
    sc(231, 120, 0, 0, 0, 0, 0);
#elif defined(KILLED)
    sc(62, sc(39, 0, 0, 0, 0, 0, 0), 9, 0, 0, 0, 0);
    sc(231, 121, 0, 0, 0, 0, 0);
#else
    sc(60, 0, 0, 0, 0, 0, 0);
#endif
}

#ifdef SIBLING
static void sibling(long arg) {
    (void)arg;
    sibling_started = 1;
    while (!stop) sibling_count++;
}
#endif

static void put_hex(char *at, unsigned long value, int digits) {
    for (int i = 0; i < digits; i++) at[digits - 1 - i] = "0123456789abcdef"[(value >> (4 * i)) & 15];
}

static void fail(int code, unsigned long value) {
    char line[] = "fail 0x0000000000000000\n";
    put_hex(line + 7, value, 16);
    sc(1, 1, (long)line, sizeof line - 1, 0, 0, 0);
    stop = 1;
    sc(231, code, 0, 0, 0, 0, 0);
}

void start_c(long *sp) {
    long argc = sp[0];
    char **argv = (char **)(sp + 1);
    if (argc > 1) {
        // The exec'd image: "s" outlives its parent's release by 100 ms.
        long linger[2] = {0, 100000000};
        if (argv[1][0] == 's') sc(35, (long)linger, 0, 0, 0, 0, 0);
        sc(231, 0, 0, 0, 0, 0, 0);
    }
    exec_path = argv[0];
    exec_args[0] = argv[0];
#ifdef ORDER_ONLY
    exec_args[1] = "s";
#else
    exec_args[1] = "c";
#endif
    exec_args[2] = 0;
    exec_envp = argv + argc + 1;
    if (sc(293, (long)order_pipe, 04000 | 02000000, 0, 0, 0, 0) != 0) fail(88, 0); // pipe2(O_NONBLOCK|O_CLOEXEC)
#ifdef SIBLING
    // CLONE_VM|FS|FILES|SIGHAND|THREAD|SYSVSEM
    long *stack = (long *)sc(9, 0, 1 << 16, 3, 0x22, -1, 0); // mmap rw private anon
    long *top = (long *)((char *)stack + (1 << 16));
    top[-2] = 0;
    top[-1] = (long)sibling;
    if (thread_spawn(0x50f00, top - 2) < 0) fail(96, 0);
    for (long spin = 0; spin < 2000000000L && !sibling_started; spin++) sc(24, 0, 0, 0, 0, 0, 0);
    if (!sibling_started) fail(96, 1);
#endif
    for (long round = 0; round < ROUNDS; round++) {
        stored = 0;
        after_failed_exec = 0;
        long pid = vfork_run(child_body, round);
        if (pid < 0) fail(94, (unsigned long)-pid);
#ifdef EXEC
        // The child wrote the pipe after its failed exec, before it left.
        char byte = 0;
        long got = sc(0, order_pipe[0], (long)&byte, 1, 0, 0, 0);
        if (got != 1 || byte != 'x') fail(89, (unsigned long)got);
#endif
#ifdef ORDER_ONLY
        // Released by the exec commit, not the exit: the exec'd image is
        // still lingering, so a non-blocking wait4 finds no exit yet.
        int early = -1;
        long reaped = sc(61, pid, (long)&early, 1, 0, 0, 0); // WNOHANG
        if (reaped != 0) fail(87, (unsigned long)reaped);
#endif
#ifndef ORDER_ONLY
        // The parent was suspended until the child left: its store is here.
        if (stored != word_for(round)) fail(91, stored);
#ifdef EXEC
        if (after_failed_exec != ~word_for(round)) fail(92, after_failed_exec);
#endif
#endif
        int status = -1;
        if (sc(61, pid, (long)&status, 0, 0, 0, 0) != pid) fail(93, 0xffff);
#ifdef KILLED
        if (status != 9) fail(93, (unsigned long)status);
#else
        if (status != 0) fail(93, (unsigned long)status);
#endif
    }
#ifdef SIBLING
    if (sibling_count == 0) fail(95, 0);
#endif
    stop = 1;
    sc(1, 1, (long)"ok=8\n", 5, 0, 0, 0);
    sc(231, 7, 0, 0, 0, 0, 0);
}
__asm__(".globl _start\n_start:\n mov %rsp,%rdi\n and $-16,%rsp\n call start_c\n hlt\n");
