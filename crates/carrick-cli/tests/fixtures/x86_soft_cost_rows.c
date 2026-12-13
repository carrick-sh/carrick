// No-libc cost-row fixtures for docs/design/soft-x86-indirect-branch.md (#3863, seam C2).
// Compiled with:
//   cc -nostdlib -static -no-pie -O1 -fno-stack-protector -fno-asynchronous-unwind-tables
//      -DROW_<NAME> [-DN=<E>] -o <out> x86_soft_cost_rows.c

typedef unsigned long u64;
typedef long i64;

static inline i64 sc(i64 n, i64 a, i64 b, i64 c, i64 d, i64 e, i64 f) {
    register i64 r10 __asm__("r10") = d;
    register i64 r8 __asm__("r8") = e;
    register i64 r9 __asm__("r9") = f;
    i64 r;
    __asm__ volatile(
        "syscall"
        : "=a"(r)
        : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9)
        : "rcx", "r11", "memory"
    );
    return r;
}

#define S1(n, a) sc(n, (i64)(a), 0, 0, 0, 0, 0)
#define S2(n, a, b) sc(n, (i64)(a), (i64)(b), 0, 0, 0, 0)
#define S3(n, a, b, c) sc(n, (i64)(a), (i64)(b), (i64)(c), 0, 0, 0)
#define S4(n, a, b, c, d) sc(n, (i64)(a), (i64)(b), (i64)(c), (i64)(d), 0, 0)

__asm__(
    ".globl _start\n"
    "_start:\n"
    "  xor %ebp, %ebp\n"
    "  and $-16, %rsp\n"
    "  call main\n"
    "  mov %eax, %edi\n"
    "  mov $231, %eax\n"
    "  syscall\n"
    ".globl restorer\n"
    "restorer:\n"
    "  mov $15, %eax\n"
    "  syscall\n"
);

extern void restorer(void);

struct ksa {
    void *handler;
    u64 flags;
    void *restorer;
    u64 mask;
};

static volatile u64 count;
static volatile u64 bad;

#if !defined(ROW_FIB_SWITCH)
// The loop body the design names: a direct call, an indirect call, and their returns.
__attribute__((noinline)) static u64 leaf(u64 x) {
    __asm__ volatile("" : "+r"(x));
    return x + 1;
}

__attribute__((noinline)) static u64 leaf2(u64 x) {
    __asm__ volatile("" : "+r"(x));
    return x ^ 3;
}

static u64 (*volatile ind)(u64) = leaf2;
static volatile u64 acc;

#define BODY()                   \
    do {                         \
        u64 v = acc;             \
        v = leaf(v);             \
        v = ind(v);              \
        acc = v;                 \
    } while (0)
#endif

#if defined(ROW_FIB_SWITCH)

static u64 fib(u64 n);
static u64 (*volatile fib_indirect)(u64) = fib;

__attribute__((noinline)) static u64 fib(u64 n) {
    if (n <= 1) {
        return n;
    }
    return fib_indirect(n - 1) + fib(n - 2);
}

// Explicit indirect jump table (`jmp *table(,%rax,8)`), guaranteeing an
// indirect JMP r/m64 every iteration regardless of compiler heuristics.
__attribute__((noinline)) static u64 dispatch_switch(u64 state, u64 iters) {
    u64 sum = 0;
    for (u64 i = 0; i < iters; i++) {
        u64 idx = state & 7;
        u64 delta;
        __asm__ volatile(
            "lea 1f(%%rip), %%rcx\n"
            "jmp *(%%rcx, %[idx], 8)\n"
            ".section .rodata\n"
            ".balign 8\n"
            "1:\n"
            "  .quad 2f, 3f, 4f, 5f, 6f, 7f, 8f, 9f\n"
            ".previous\n"
            "2: mov $3, %[delta]\n  jmp 10f\n"
            "3: mov $5, %[delta]\n  jmp 10f\n"
            "4: mov $7, %[delta]\n  jmp 10f\n"
            "5: mov $11, %[delta]\n  jmp 10f\n"
            "6: mov $13, %[delta]\n  jmp 10f\n"
            "7: mov $17, %[delta]\n  jmp 10f\n"
            "8: mov $19, %[delta]\n  jmp 10f\n"
            "9: mov $23, %[delta]\n"
            "10:\n"
            : [delta] "=&r"(delta)
            : [idx] "r"(idx)
            : "rcx"
        );
        sum += delta;
        state = state * 5 + delta;
    }
    return sum;
}

#elif defined(ROW_FAULT)

extern char fault_insn[];
extern char fault_next[];
static volatile char *page;

static void on_fault(int sig, void *si, void *uc) {
    (void)sig;
    u64 *rip = (u64 *)((char *)uc + 168);
    u64 *efl = (u64 *)((char *)uc + 176);
    if (*(void **)((char *)si + 16) != (void *)page) {
        bad |= 1;
    }
    if (*(int *)((char *)si + 8) != 2) {
        bad |= 8; // SEGV_ACCERR
    }
    if (*rip != (u64)fault_insn) {
        bad |= 2;
    }
    if (!(*efl & 0x10000UL)) {
        bad |= 4; // RFLAGS.RF
    }
    *rip = (u64)fault_next;
    count++;
}

static int install_siginfo(int sig, void *handler) {
    struct ksa sa = { handler, 4UL | 0x04000000UL, restorer, 0 };
    return (int)S4(13, sig, &sa, 0, 8);
}

#elif defined(ROW_TIMER)

static void on_alarm(int sig) {
    (void)sig;
    count++;
}

#endif

int main(void) {
#if defined(ROW_FIB_SWITCH)
    u64 f = 0;
    for (u64 i = 0; i < 4; i++) {
        f += fib(18); // fib(18) == 2584
    }
    u64 s = dispatch_switch(1, 20000);
    if (f != 4UL * 2584UL) {
        return 90;
    }
    if (s == 0) {
        return 91;
    }
    return 7;

#elif defined(ROW_SYSCALL)
    for (u64 i = 0; i < (u64)N; i++) {
        BODY();
        if (S1(39, 0) <= 0) {
            return 90;
        }
    }
    return 7;

#elif defined(ROW_FAULT)
    page = (char *)sc(9, 0, 4096, 1 /* PROT_READ */, 0x22, -1, 0);
    if ((i64)page < 0) {
        return 90;
    }
    if (install_siginfo(11, (void *)on_fault)) {
        return 91;
    }
    for (u64 i = 0; i < (u64)N; i++) {
        BODY();
        __asm__ volatile(
            ".globl fault_insn\n"
            "fault_insn: movb $1, (%0)\n"
            ".globl fault_next\n"
            "fault_next:\n"
            :
            : "r"(page)
            : "memory"
        );
    }
    if (count != (u64)N) {
        return 92;
    }
    if (page[0] != 0) {
        return 93;
    }
    // Check si_addr, SEGV_ACCERR, and saved RIP. On native Linux x86_64
    // the kernel may clear RF in ucontext, whereas Carrick CPL0 preserves it;
    // return 7 when RF was preserved and 8 when only RF differed.
    if (bad & ~4UL) {
        return 100 + (int)bad;
    }
#ifdef REQUIRE_RF
    if (bad & 4UL) {
        return 8;
    }
#endif
    return 7;

#elif defined(ROW_TIMER)
    struct ksa sa = { (void *)on_alarm, 0x04000000UL, restorer, 0 };
    if (S4(13, 14, &sa, 0, 8)) {
        return 91;
    }
    u64 it[4] = { 0, 100, 0, 100 }; // 100 us interval
    if (S3(38, 0, it, 0)) {
        return 90;
    }
    while (count < (u64)N) {
        BODY();
    }
    u64 disarm[4] = { 0, 0, 0, 0 };
    S3(38, 0, disarm, 0);
    return 7;

#elif defined(ROW_IDLE)
    int a[2];
    int b[2];
    char c = 'x';
    if (S1(22, a) || S1(22, b)) {
        return 90;
    }
    i64 pid = S1(57, 0);
    if (pid < 0) {
        return 91;
    }
    if (pid == 0) {
        S1(3, a[1]);
        S1(3, b[0]);
        for (;;) {
            if (S3(0, a[0], &c, 1) != 1) {
                break;
            }
            BODY();
            if (S3(1, b[1], &c, 1) != 1) {
                break;
            }
        }
        S1(231, 0);
    }
    S1(3, a[0]);
    S1(3, b[1]);
    for (u64 i = 0; i < (u64)N; i++) {
        BODY();
        if (S3(1, a[1], &c, 1) != 1) {
            return 92;
        }
        if (S3(0, b[0], &c, 1) != 1) {
            return 93;
        }
    }
    S1(3, a[1]);
    int st = -1;
    if (S4(61, pid, &st, 0, 0) != pid || st != 0) {
        return 94;
    }
    return 7;

#elif defined(ROW_DEMAND_FAULT)
    const u64 batch = 64;
    u64 done = 0;
    while (done < (u64)N) {
        u64 pages = ((u64)N - done) < batch ? ((u64)N - done) : batch;
        char *buf = (char *)sc(9, 0, (i64)(pages * 4096), 3 /* PROT_READ|PROT_WRITE */, 0x22, -1, 0);
        if ((i64)buf < 0) {
            return 90;
        }
        for (u64 j = 0; j < pages; j++) {
            BODY();
            buf[j * 4096] = (char)(j + 1);
        }
        if (S2(11, buf, pages * 4096) != 0) {
            return 91;
        }
        done += pages;
    }
    return 7;

#else
#error "define one of ROW_FIB_SWITCH, ROW_SYSCALL, ROW_FAULT, ROW_TIMER, ROW_IDLE, ROW_DEMAND_FAULT"
#endif
}
