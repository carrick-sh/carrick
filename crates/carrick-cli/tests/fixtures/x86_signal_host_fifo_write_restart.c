// A host-backed FIFO is filled by the harness before this process opens it.
// The first write has made no progress when SIGTERM arrives; SA_RESTART must
// rerun the original x86 write after the harness drains one pipe page.
static long sc(long n, long a, long b, long c, long d) {
    register long r10 __asm__("r10") = d;
    long ret;
    __asm__ volatile("syscall" : "=a"(ret)
                     : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10)
                     : "rcx", "r11", "r8", "r9", "memory");
    return ret;
}

struct k_sigaction {
    void (*handler)(int);
    unsigned long flags;
    void (*restorer)(void);
    unsigned long mask;
};

void restorer(void);
__asm__(".globl restorer\nrestorer:\n mov $15,%eax\n syscall\n");

static void on_term(int signal) {
    (void)signal;
    sc(1, 1, (long)"T\n", 2, 0);
}

static volatile int start_write;
static void on_start(int signal) {
    (void)signal;
    start_write = 1;
}

__attribute__((used)) static void start_c(long *stack) {
    const char *path = (const char *)stack[2];
    struct k_sigaction action = {on_term, 0x14000000UL, restorer, 0};
    if (sc(13, 15, (long)&action, 0, 8) != 0) goto fail;
    action.handler = on_start;
    action.flags = 0x04000000UL;
    if (sc(13, 10, (long)&action, 0, 8) != 0) goto fail;
    long created = sc(259, -100, (long)path, 010600, 0);
    if (created != 0) sc(231, -created, 0, 0, 0);
    if (sc(1, 1, (long)"C\n", 2, 0) != 2) goto fail;
    while (!start_write) sc(34, 0, 0, 0, 0);
    long fifo = sc(257, -100, (long)path, 1, 0);
    if (fifo < 0) goto fail;
    if (sc(1, 1, (long)"R\n", 2, 0) != 2) goto fail;
    if (sc(1, fifo, (long)"W", 1, 0) != 1) goto fail;
    if (sc(1, 1, (long)"D\n", 2, 0) != 2) goto fail;
    sc(231, 0, 0, 0, 0);
fail:
    sc(231, 71, 0, 0, 0);
}

__asm__(".globl _start\n_start:\n mov %rsp,%rdi\n and $-16,%rsp\n call start_c\n hlt\n");
