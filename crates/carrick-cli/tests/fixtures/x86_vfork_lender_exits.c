// A vfork lender that exits under its borrower (#3799 step 8).
//
// Two live processes on one MM: the root forks a lender. The lender starts
// a worker thread and vforks; its main thread is suspended on the child.
// The vfork child tells the worker to `exit_group(5)`, which ends the
// lender process while the child still runs on the lender's memory. The
// child waits until the lender is gone (its parent pid changes), then
// faults sixteen untouched pages of a map the lender made, storing a
// distinct high-bit word in each and reading every one back. Linux keeps
// the MM alive for its last user, so every page faults in and holds its
// word. The child reports one byte on a pipe and exits; the root reaps the
// lender (status 5), reads the byte, prints `ok=1` and exits 7.
//
// 81: pipe2 failed; 82: a failed clone (errno printed); 83: the lender's
// wait status was not exit 5 (printed); 84: the report byte was not `k`
// (`b` a page lost its word, `t` the lender never left, EOF the child died
// first); 85: the worker thread did not start; 86: the lender's vfork
// returned (it must die suspended).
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
static volatile int worker_started;
static volatile int go;
static volatile long lender_pid;
static unsigned long *fresh;
static int report[2];

// Distinct, asymmetric high-bit words per page.
static unsigned long word_for(long page) {
    return 0x8badf00d00000000UL ^ ((unsigned long)page << 44) ^ (0x5eed0000UL + (unsigned long)page);
}

static void nap_ms(long ms) {
    long t[2] = {0, ms * 1000000};
    sc(35, (long)t, 0, 0, 0, 0, 0);
}

static void worker(long arg) {
    (void)arg;
    worker_started = 1;
    while (!go) nap_ms(1);
    sc(231, 5, 0, 0, 0, 0, 0); // exit_group: the suspended lender dies too
}

static void child_body(long arg) {
    (void)arg;
    go = 1;
    // Bounded, about 4 s: the lender is gone once this child is reparented.
    int gone = 0;
    for (int tries = 0; tries < 4000 && !gone; tries++) {
        gone = sc(110, 0, 0, 0, 0, 0, 0) != lender_pid; // getppid
        if (!gone) nap_ms(1);
    }
    char verdict = gone ? 'k' : 't';
    // Fault untouched pages of the dead lender's MM, then read them back.
    for (long page = 0; page < PAGES; page++) fresh[page * 512] = word_for(page);
    for (long page = 0; page < PAGES; page++)
        if (fresh[page * 512] != word_for(page)) verdict = 'b';
    sc(1, report[1], (long)&verdict, 1, 0, 0, 0);
    sc(231, 0, 0, 0, 0, 0, 0);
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
    lender_pid = sc(39, 0, 0, 0, 0, 0, 0);
    sc(3, report[0], 0, 0, 0, 0, 0);
    fresh = (unsigned long *)sc(9, 0, PAGES * 4096, 3, 0x22, -1, 0); // mmap rw private anon
    long *stack = (long *)sc(9, 0, 1 << 16, 3, 0x22, -1, 0);
    long *top = (long *)((char *)stack + (1 << 16));
    top[-2] = 0;
    top[-1] = (long)worker;
    // CLONE_VM|FS|FILES|SIGHAND|THREAD|SYSVSEM
    if (thread_spawn(0x50f00, top - 2) < 0) sc(231, 85, 0, 0, 0, 0, 0);
    for (int tries = 0; tries < 4000 && !worker_started; tries++) nap_ms(1);
    if (!worker_started) sc(231, 85, 0, 0, 0, 0, 0);
    vfork_run(child_body, 0);
    // Never reached: the worker's exit_group ends this suspended thread.
    sc(231, 86, 0, 0, 0, 0, 0);
}

void start_c(long *sp) {
    (void)sp;
    if (sc(293, (long)report, 0, 0, 0, 0, 0) != 0) fail(81, 0); // pipe2
    long pid = sc(56, 17, 0, 0, 0, 0, 0); // fork
    if (pid < 0) fail(82, (unsigned long)-pid);
    if (pid == 0) lender();
    sc(3, report[1], 0, 0, 0, 0, 0);
    int status = -1;
    if (sc(61, pid, (long)&status, 0, 0, 0, 0) != pid) fail(83, 0xffff);
    if (status != (5 << 8)) fail(83, (unsigned long)status);
    char byte = 0;
    long got = sc(0, report[0], (long)&byte, 1, 0, 0, 0);
    if (got != 1 || byte != 'k') fail(84, got == 1 ? (unsigned long)byte : 0);
    // The orphaned child may be reparented here or elsewhere: reap if ours.
    sc(61, -1, 0, 0, 0, 0, 0);
    sc(1, 1, (long)"ok=1\n", 5, 0, 0, 0);
    sc(231, 7, 0, 0, 0, 0, 0);
}
__asm__(".globl _start\n_start:\n mov %rsp,%rdi\n and $-16,%rsp\n call start_c\n hlt\n");
