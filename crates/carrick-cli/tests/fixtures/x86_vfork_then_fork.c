// A process vforks and execs, reaps the child, then forks (#3589).
//
// This is the shape of dash running `/bin/true; echo $(echo hi)`: dash runs
// a simple command with `vfork()`, then a subshell or a pipeline with a real
// `fork()`. glibc's arm64 `vfork` is `clone(CLONE_VM | CLONE_VFORK |
// SIGCHLD)` with the caller's own stack pointer as the child stack, and x86's
// `vfork` (58) is the same clone with stack 0. Each round here does both
// shapes in turn: `clone(CLONE_VM | CLONE_VFORK | SIGCHLD, stack)` whose
// child execs this image with the argument `c` (it exits 0 at once), a
// `wait4` for it, then glibc's `fork()` (`clone(CLONE_CHILD_SETTID |
// CLONE_CHILD_CLEARTID | SIGCHLD, 0)`) whose child exits 3, and a `wait4`
// for that.
//
// The root prints `ok=8` and exits 7. A failed vfork exits 94, printing the
// round and the errno; a vfork child that did not exit 0 exits 95, printing
// the wait status; a failed fork after a vfork (dash's `Cannot fork`) exits
// 96, printing the round and the errno; a fork child that did not exit 3
// exits 97, printing the wait status; a wait that did not answer the child
// exits 98.
//
// No libc: every call is a raw syscall.
static long sc(long n, long a, long b, long c, long d) {
    register long r10 __asm__("r10") = d;
    long ret;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "0"(n), "D"(a), "S"(b), "d"(c), "r"(r10)
                     : "rcx", "r11", "memory");
    return ret;
}

// rdi: the path, rsi: argv, rdx: envp, rcx: nonzero to pass the caller's
// stack pointer as the child stack (glibc's arm64 vfork), zero for stack 0
// (x86 vfork 58). The child execs, or exits with the errno. The parent
// returns the child's pid, or -errno.
long vfork_exec(const char *path, char **argv, char **envp, long own_stack);
__asm__(".globl vfork_exec\n"
        "vfork_exec:\n"
        " push %rbx\n"
        " mov %rdi,%r8\n"
        " mov %rsi,%r9\n"
        " mov %rdx,%r11\n"
        " xor %esi,%esi\n"
        " test %rcx,%rcx\n"
        " jz 2f\n"
        " mov %rsp,%rsi\n"
        "2: mov $56,%eax\n"
        " mov $0x4111,%edi\n"
        " xor %edx,%edx\n"
        " xor %r10d,%r10d\n"
        " mov %r11,%rbx\n"
        " syscall\n"
        " test %rax,%rax\n"
        " jnz 1f\n"
        // The child writes its stack before it execs, as dash's child runs C
        // code on the parent's stack: four pages below the shared stack
        // pointer, each first-touched or copied in the child.
        " movq $0x5a5a,-8(%rsp)\n"
        " movq $0x5a5a,-4104(%rsp)\n"
        " movq $0x5a5a,-8200(%rsp)\n"
        " movq $0x5a5a,-12296(%rsp)\n"
        " mov $59,%eax\n"
        " mov %r8,%rdi\n"
        " mov %r9,%rsi\n"
        " mov %rbx,%rdx\n"
        " syscall\n"
        " mov %eax,%edi\n"
        " neg %edi\n"
        " mov $231,%eax\n"
        " syscall\n"
        "1: pop %rbx\n"
        " ret\n");

static void out(const char *s, long n) { sc(1, 1, (long)s, n, 0); }

static void out_num(const char *label, long n, long value) {
    char buf[32];
    int i = 0;
    unsigned long v = (unsigned long)value;
    out(label, n);
    for (int shift = 28; shift >= 0; shift -= 4) {
        buf[i++] = "0123456789abcdef"[(v >> shift) & 0xf];
    }
    buf[i++] = '\n';
    out(buf, i);
}

static void exit_group(long code) {
    sc(231, code, 0, 0, 0);
    for (;;) {
    }
}

#define ROUNDS 4

static volatile int tid_word;

void main_c(long *sp) {
    long argc = sp[0];
    char **argv = (char **)(sp + 1);
    char **envp = argv + argc + 1;
    if (argc > 1 && argv[1][0] == 'c') {
        exit_group(0);
    }
    char *child_argv[] = {argv[0], "c", 0};
    int done = 0;
    for (int round = 0; round < ROUNDS; round++) {
        for (long own_stack = 1; own_stack >= 0; own_stack--) {
            long pid = vfork_exec(argv[0], child_argv, envp, own_stack);
            if (pid < 0) {
                out_num("vfork round ", 12, round * 2 + (1 - own_stack));
                out_num("vfork errno ", 12, -pid);
                exit_group(94);
            }
            int status = -1;
            if (sc(61, pid, (long)&status, 0, 0) != pid) {
                exit_group(98);
            }
            if (status != 0) {
                out_num("vfork status ", 13, status);
                exit_group(95);
            }
            // glibc's fork(): CLONE_CHILD_SETTID | CLONE_CHILD_CLEARTID |
            // SIGCHLD with the thread's tid word (here a static, as glibc's
            // lives in static TLS) as the child-tid address.
            long child = sc(56, 0x01200000 | 17, 0, 0, (long)&tid_word);
            if (child == 0) {
                exit_group(3);
            }
            if (child < 0) {
                out_num("fork round ", 11, round * 2 + (1 - own_stack));
                out_num("fork errno ", 11, -child);
                exit_group(96);
            }
            status = -1;
            if (sc(61, child, (long)&status, 0, 0) != child) {
                exit_group(98);
            }
            if (status != 3 << 8) {
                out_num("fork status ", 12, status);
                exit_group(97);
            }
            done++;
        }
    }
    char line[] = "ok=0\n";
    line[3] = (char)('0' + done);
    out(line, 5);
    exit_group(7);
}

__asm__(".globl _start\n"
        "_start:\n"
        " mov %rsp,%rdi\n"
        " and $-16,%rsp\n"
        " call main_c\n"
        " hlt\n");
