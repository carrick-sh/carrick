// Fork children exec a large static image at the same time (#3204).
//
// Built with -DSUCCESSOR, the image carries LARGE bytes of zero fill
// (.bss), so each exec successor's build maps LARGE / 4096 private pages;
// it checks and touches its last zero-fill page and exits 0.
//
// Built without it, the root (a small image) runs ROUNDS rounds: it forks
// CHILDREN children, each blocked reading one pipe; it then wakes them all
// at once, and each execs the successor (argv[1], or /successor when there
// is no argument). After every round the root reaps all children; after
// the last it prints `ok=8` and exits 7.
//
// An exec refused before its point of no return exits 100 + errno, a
// refused fork 150 + errno; 94 is a failed pipe or write, 95 a child that
// did not exit 0 or 100 + errno (a build that fails past the point of no
// return kills the child with SIGSEGV: 95), 97 a zero-fill page that was
// not zero. A carrier failure ends the whole run (rc 125).
//
// No libc.
static long sc(long n, long a, long b, long c, long d, long e, long f) {
    register long r10 __asm__("r10") = d;
    register long r8 __asm__("r8") = e;
    register long r9 __asm__("r9") = f;
    long ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9) : "rcx", "r11", "memory");
    return ret;
}

#ifdef SUCCESSOR
#define LARGE (256L << 20)

static char zero_fill[LARGE];

void start_c(long *sp) {
    (void)sp;
    volatile char *last = &zero_fill[LARGE - 1];
    if (*last != 0) sc(231, 97, 0, 0, 0, 0, 0);
    *last = 1;
    sc(231, 0, 0, 0, 0, 0, 0);
}
#else
#define CHILDREN 4
#define ROUNDS 2

void start_c(long *sp) {
    long argc = sp[0];
    char **argv = (char **)(sp + 1);
    char **envp = argv + argc + 1;
    char *successor = argc > 1 ? argv[1] : "/successor";
    long execs = 0;
    for (int round = 0; round < ROUNDS; round++) {
        int pipe[2] = {-1, -1};
        if (sc(22, (long)pipe, 0, 0, 0, 0, 0) != 0) sc(231, 94, 0, 0, 0, 0, 0);
        long pids[CHILDREN];
        for (int i = 0; i < CHILDREN; i++) {
            long pid = sc(57, 0, 0, 0, 0, 0, 0);
            if (pid == 0) {
                char go = 0;
                if (sc(0, pipe[0], (long)&go, 1, 0, 0, 0) != 1) sc(231, 94, 0, 0, 0, 0, 0);
                char *args[] = {successor, 0};
                long ret = sc(59, (long)successor, (long)args, (long)envp, 0, 0, 0);
                sc(231, ret < 0 && ret > -100 ? 100 - ret : 93, 0, 0, 0, 0, 0);
            }
            if (pid < 0) sc(231, pid > -100 ? 150 - pid : 94, 0, 0, 0, 0, 0);
            pids[i] = pid;
        }
        char go[CHILDREN];
        for (int i = 0; i < CHILDREN; i++) go[i] = 1;
        if (sc(1, pipe[1], (long)go, CHILDREN, 0, 0, 0) != CHILDREN) sc(231, 94, 0, 0, 0, 0, 0);
        for (int i = 0; i < CHILDREN; i++) {
            int status = -1;
            if (sc(61, pids[i], (long)&status, 0, 0, 0, 0) != pids[i]) sc(231, 95, 0, 0, 0, 0, 0);
            if ((status & 0x7f) != 0) sc(231, 95, 0, 0, 0, 0, 0);
            int code = (status >> 8) & 0xff;
            if (code != 0) sc(231, code > 100 ? code : 95, 0, 0, 0, 0, 0);
            execs++;
        }
        sc(3, pipe[0], 0, 0, 0, 0, 0);
        sc(3, pipe[1], 0, 0, 0, 0, 0);
    }
    char line[] = "ok=8\n";
    if (execs != CHILDREN * ROUNDS) line[3] = '?';
    sc(1, 1, (long)line, sizeof(line) - 1, 0, 0, 0);
    sc(231, 7, 0, 0, 0, 0, 0);
}
#endif
__asm__(".globl _start\n_start:\n mov %rsp,%rdi\n and $-16,%rsp\n call start_c\n hlt\n");
