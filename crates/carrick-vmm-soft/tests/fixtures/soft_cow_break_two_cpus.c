// COW break of an executed page with two live soft x86 CPUs (#3609, #3632).
//
// The parent and a spinning sibling thread both cache the translation of one
// anonymous RWX page. After a fork the parent writes that page while the
// child still maps it, so the write is a real COW break: the parent's VA
// moves to a new frame whose bytes differ, and no code write ever lands on
// the old frame. Only the TLB re-authentication at block entry tells the
// cached translation of the old frame from the new mapping. The child keeps
// the old frame and must still run the old bytes.

static long sc(long n, long a, long b, long c, long d, long e, long f) {
    register long r10 __asm__("r10") = d;
    register long r8 __asm__("r8") = e;
    register long r9 __asm__("r9") = f;
    long ret;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9)
                     : "rcx", "r11", "memory");
    return ret;
}

static void die(long code) { sc(231, code, 0, 0, 0, 0, 0); }

static volatile unsigned char *code_page = 0;
static int go = 0;
static int sibling_warm = 0;
static int sibling_done = 0;
static int sibling_bad = 0;
static int sibling_final = 0;

static int call_page(void) {
    int (*fn)(void) = (int (*)(void))code_page;
    return fn();
}

static void sibling_entry(void) {
    // Live on the other CPU for the whole fork and COW break, re-entering
    // the cached translation.
    while (__atomic_load_n(&go, __ATOMIC_ACQUIRE) == 0) {
        int v = call_page();
        if (v != 7 && v != 9) __atomic_store_n(&sibling_bad, 1, __ATOMIC_RELEASE);
        __atomic_store_n(&sibling_warm, 1, __ATOMIC_RELEASE);
    }
    // The parent's write retired before `go`: this entry must see it.
    __atomic_store_n(&sibling_final, call_page(), __ATOMIC_RELEASE);
    __atomic_store_n(&sibling_done, 1, __ATOMIC_RELEASE);
    sc(202, (long)&sibling_done, 129, 1, 0, 0, 0);
    sc(60, 0, 0, 0, 0, 0, 0);
}

void _start(void) {
    long page = sc(9, 0, 4096, 7, 0x22, -1, 0);
    if (page < 0) die(90);
    code_page = (volatile unsigned char *)page;
    // mov eax, 7; ret
    code_page[0] = 0xb8; code_page[1] = 7; code_page[2] = 0;
    code_page[3] = 0; code_page[4] = 0; code_page[5] = 0xc3;
    for (int i = 0; i < 4; i++)
        if (call_page() != 7) die(91);

    long stack = sc(9, 0, 16384, 3, 0x22, -1, 0);
    if (stack < 0) die(92);
    long sp = stack + 16384;
    long flags = 0x50f00; /* VM | FS | FILES | SIGHAND | THREAD | SYSVSEM */
    register long fn __asm__("r9") = (long)sibling_entry;
    long tid;
    __asm__ volatile(
        "mov $56, %%eax\n"
        "xor %%edx, %%edx\n"
        "xor %%r10d, %%r10d\n"
        "xor %%r8d, %%r8d\n"
        "syscall\n"
        "test %%rax, %%rax\n"
        "jnz 1f\n"
        "call *%%r9\n"
        "mov $60, %%eax\n"
        "xor %%edi, %%edi\n"
        "syscall\n"
        "1:\n"
        : "=a"(tid)
        : "D"(flags), "S"(sp), "r"(fn)
        : "rcx", "rdx", "r8", "r10", "r11", "memory");
    if (tid < 0) die(93);
    while (__atomic_load_n(&sibling_warm, __ATOMIC_ACQUIRE) == 0) {
    }

    int pfd[2];
    if (sc(293, (long)pfd, 0, 0, 0, 0, 0) != 0) die(94);
    long child = sc(57, 0, 0, 0, 0, 0, 0);
    if (child < 0) die(95);
    if (child == 0) {
        // Holds the old frame until the parent has broken COW and checked.
        char b = 0;
        sc(3, pfd[1], 0, 0, 0, 0, 0);
        sc(0, pfd[0], (long)&b, 1, 0, 0, 0);
        sc(231, call_page() == 7 ? 0 : 1, 0, 0, 0, 0, 0);
    }
    sc(3, pfd[0], 0, 0, 0, 0, 0);

    // The COW break: the child still maps the page.
    code_page[1] = 9;
    if (call_page() != 9) die(96);
    __atomic_store_n(&go, 1, __ATOMIC_RELEASE);
    while (__atomic_load_n(&sibling_done, __ATOMIC_ACQUIRE) == 0) {
        long rc = sc(202, (long)&sibling_done, 128, 0, 0, 0, 0);
        if (rc != 0 && rc != -11) die(97);
    }
    if (__atomic_load_n(&sibling_bad, __ATOMIC_ACQUIRE) != 0) die(98);
    if (__atomic_load_n(&sibling_final, __ATOMIC_ACQUIRE) != 9) die(99);

    // Release the child: its view is the old frame.
    char b = 1;
    if (sc(1, pfd[1], (long)&b, 1, 0, 0, 0) != 1) die(100);
    int status = -1;
    if (sc(61, child, (long)&status, 0, 0, 0, 0) != child) die(101);
    if (status != 0) die(102);
    if (call_page() != 9) die(103);
    sc(1, 1, (long)"ok", 2, 0, 0, 0);
    die(7);
}
