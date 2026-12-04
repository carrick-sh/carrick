// Guest FP/SIMD state across integer-only blocks and the boundaries that
// read the soft CPU's context image: FXSAVE/XSAVE, signal delivery and
// return, fork, and thread switches (#3609, #3632).
//
// -DONLY=<n> runs one boundary alone (1 FXSAVE/XSAVE, 2 signal, 3 fork,
// 4 thread switch), so each boundary is its own witness; the default runs
// all four in one process.
//
// Built with -mno-sse so the compiler never touches XMM/MXCSR itself: every
// SIMD instruction is in the assembly routines below, and everything between
// them is integer-only translated blocks.

#ifndef ONLY
#define ONLY 0
#endif
#define RUN(stage) (ONLY == 0 || ONLY == (stage))

typedef unsigned long u64;
typedef unsigned int u32;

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

__asm__(
    ".text\n"
    ".globl xmm_load\n"
    "xmm_load:\n"
    "  movdqu 0(%rdi), %xmm0\n"
    "  movdqu 16(%rdi), %xmm1\n"
    "  movdqu 32(%rdi), %xmm2\n"
    "  movdqu 48(%rdi), %xmm3\n"
    "  movdqu 64(%rdi), %xmm4\n"
    "  movdqu 80(%rdi), %xmm5\n"
    "  movdqu 96(%rdi), %xmm6\n"
    "  movdqu 112(%rdi), %xmm7\n"
    "  movdqu 128(%rdi), %xmm8\n"
    "  movdqu 144(%rdi), %xmm9\n"
    "  movdqu 160(%rdi), %xmm10\n"
    "  movdqu 176(%rdi), %xmm11\n"
    "  movdqu 192(%rdi), %xmm12\n"
    "  movdqu 208(%rdi), %xmm13\n"
    "  movdqu 224(%rdi), %xmm14\n"
    "  movdqu 240(%rdi), %xmm15\n"
    "  ret\n"
    ".globl xmm_store\n"
    "xmm_store:\n"
    "  movdqu %xmm0, 0(%rdi)\n"
    "  movdqu %xmm1, 16(%rdi)\n"
    "  movdqu %xmm2, 32(%rdi)\n"
    "  movdqu %xmm3, 48(%rdi)\n"
    "  movdqu %xmm4, 64(%rdi)\n"
    "  movdqu %xmm5, 80(%rdi)\n"
    "  movdqu %xmm6, 96(%rdi)\n"
    "  movdqu %xmm7, 112(%rdi)\n"
    "  movdqu %xmm8, 128(%rdi)\n"
    "  movdqu %xmm9, 144(%rdi)\n"
    "  movdqu %xmm10, 160(%rdi)\n"
    "  movdqu %xmm11, 176(%rdi)\n"
    "  movdqu %xmm12, 192(%rdi)\n"
    "  movdqu %xmm13, 208(%rdi)\n"
    "  movdqu %xmm14, 224(%rdi)\n"
    "  movdqu %xmm15, 240(%rdi)\n"
    "  ret\n"
    ".globl mxcsr_load\n"
    "mxcsr_load:\n"
    "  ldmxcsr (%rdi)\n"
    "  ret\n"
    ".globl mxcsr_store\n"
    "mxcsr_store:\n"
    "  stmxcsr (%rdi)\n"
    "  ret\n"
    ".globl fx_save\n"
    "fx_save:\n"
    "  fxsave64 (%rdi)\n"
    "  ret\n"
    ".globl x_save\n"
    "x_save:\n"
    "  mov $7, %eax\n"
    "  xor %edx, %edx\n"
    "  xsave64 (%rdi)\n"
    "  ret\n"
    ".globl sig_restorer\n"
    "sig_restorer:\n"
    "  mov $15, %eax\n"
    "  syscall\n");

extern void xmm_load(const u64 *words);
extern void xmm_store(u64 *words);
extern void mxcsr_load(const u32 *value);
extern void mxcsr_store(u32 *value);
extern void fx_save(unsigned char *area);
extern void x_save(unsigned char *area);
extern void sig_restorer(void);

// All SSE exceptions masked, round toward zero: not the reset value 0x1f80.
#define GUEST_MXCSR 0x7f80u
#define MXCSR_CONTROL 0xffc0u

// Distinct, asymmetric, high-bit words per register half and per owner.
static void pattern(u64 *words, u64 owner) {
    for (u64 i = 0; i < 16; i++) {
        words[2 * i] = 0x8123456789ab0000ul | (owner << 8) | i;
        words[2 * i + 1] = 0xf0e1d2c3b4a50000ul | (owner << 12) | (i << 4) | 0xf;
    }
}

static int same(const u64 *a, const u64 *b) {
    for (int i = 0; i < 32; i++)
        if (a[i] != b[i]) return 0;
    return 1;
}

// Integer-only blocks, including complex helpers (push/pop, calls) and a
// ring crossing.
static volatile u64 spin_sink;
static void integer_work(int rounds) {
    for (int i = 0; i < rounds; i++) spin_sink += (u64)i * 3;
    sc(39, 0, 0, 0, 0, 0, 0);
}

static int mxcsr_is_guest(void) {
    u32 now = 0;
    mxcsr_store(&now);
    return (now & MXCSR_CONTROL) == GUEST_MXCSR;
}

static unsigned char fx_area[512] __attribute__((aligned(64)));
static unsigned char xs_area[4096] __attribute__((aligned(64)));

static u64 word_at(const unsigned char *p) {
    u64 v = 0;
    for (int i = 7; i >= 0; i--) v = (v << 8) | p[i];
    return v;
}

static int image_has(const unsigned char *area, const u64 *want) {
    for (int i = 0; i < 32; i++)
        if (word_at(area + 160 + 8 * i) != want[i]) return 0;
    u32 mxcsr = (u32)word_at(area + 24);
    return (mxcsr & MXCSR_CONTROL) == GUEST_MXCSR;
}

// --- signal -----------------------------------------------------------------

static u64 sig_expected[32];
static u64 sig_scratch[32];
static int sig_seen = 0;
#define SIG_PATCH_LO 0x9bcdef0123456789ul
#define SIG_PATCH_HI 0xe1f2a3b4c5d6e7f8ul

static void on_signal(int sig, void *info, void *uc) {
    (void)sig;
    (void)info;
    // ucontext: uc_flags, uc_link, uc_stack (24), gregs[23], then fpregs.
    unsigned char *fp = *(unsigned char **)((unsigned char *)uc + 224);
    int ok = fp != 0 && image_has(fp, sig_expected);
    // Clobber the live registers: sigreturn must restore the frame's image.
    pattern(sig_scratch, 0x5a);
    xmm_load(sig_scratch);
    u32 other = 0x1f80u;
    mxcsr_load(&other);
    integer_work(64);
    if (fp != 0) {
        // The frame is the authority at sigreturn: patch XMM3 in it.
        u64 lo = SIG_PATCH_LO, hi = SIG_PATCH_HI;
        for (int i = 0; i < 8; i++) {
            fp[160 + 48 + i] = (unsigned char)(lo >> (8 * i));
            fp[160 + 56 + i] = (unsigned char)(hi >> (8 * i));
        }
    }
    __atomic_store_n(&sig_seen, ok ? 1 : 2, __ATOMIC_RELEASE);
}

struct kernel_sigaction {
    void (*handler)(int, void *, void *);
    u64 flags;
    void (*restorer)(void);
    u64 mask;
};

// --- threads ----------------------------------------------------------------

#define THREADS 3
static int thread_bad = 0;
static int threads_done = 0;
static int start_gate = 0;

static void thread_body(u64 owner) {
    u64 mine[32], got[32];
    pattern(mine, owner);
    u32 mxcsr = GUEST_MXCSR;
    mxcsr_load(&mxcsr);
    xmm_load(mine);
    while (__atomic_load_n(&start_gate, __ATOMIC_ACQUIRE) == 0) {
    }
    for (int round = 0; round < 24; round++) {
        integer_work(400);
        sc(24, 0, 0, 0, 0, 0, 0); // sched_yield: three threads share two CPUs
        xmm_store(got);
        if (!same(mine, got) || !mxcsr_is_guest())
            __atomic_store_n(&thread_bad, (int)owner, __ATOMIC_RELEASE);
    }
    __atomic_add_fetch(&threads_done, 1, __ATOMIC_ACQ_REL);
    sc(202, (long)&threads_done, 129, 64, 0, 0, 0);
}

static void thread_entry(void) {
    u64 owner;
    __asm__ volatile("mov %%r12, %0" : "=r"(owner));
    thread_body(owner);
    sc(60, 0, 0, 0, 0, 0, 0);
}

static void spawn(u64 owner) {
    long stack = sc(9, 0, 65536, 3, 0x22, -1, 0);
    if (stack < 0) die(140);
    long sp = stack + 65536;
    long flags = 0x50f00; /* VM | FS | FILES | SIGHAND | THREAD | SYSVSEM */
    register long fn __asm__("r9") = (long)thread_entry;
    register long arg __asm__("r12") = (long)owner;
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
        : "D"(flags), "S"(sp), "r"(fn), "r"(arg)
        : "rcx", "rdx", "r8", "r10", "r11", "memory");
    if (tid < 0) die(141);
}

void _start_c(void) {
    u64 want[32], got[32];
    u32 mxcsr = GUEST_MXCSR;

    mxcsr_load(&mxcsr);

    // A: integer blocks, then the FXSAVE and XSAVE instruction boundaries.
    if (RUN(1)) {
    pattern(want, 1);
    xmm_load(want);
    integer_work(2000);
    fx_save(fx_area);
    if (!image_has(fx_area, want)) die(101);
    integer_work(100);
    x_save(xs_area);
    if ((xs_area[512] & 2) == 0 || !image_has(xs_area, want)) die(102);
    xmm_store(got);
    if (!same(want, got) || !mxcsr_is_guest()) die(103);
    }

    // B: signal delivery reads the image; sigreturn writes it back.
    if (RUN(2)) {
    struct kernel_sigaction sa;
    sa.handler = on_signal;
    sa.flags = 0x04000004ul; /* SA_SIGINFO | SA_RESTORER */
    sa.restorer = sig_restorer;
    sa.mask = 0;
    if (sc(13, 10, (long)&sa, 0, 8, 0, 0) != 0) die(110);
    pattern(want, 2);
    pattern(sig_expected, 2);
    xmm_load(want);
    integer_work(500);
    long pid = sc(39, 0, 0, 0, 0, 0, 0);
    long tid = sc(186, 0, 0, 0, 0, 0, 0);
    if (sc(234, pid, tid, 10, 0, 0, 0) != 0) die(111);
    integer_work(100);
    if (__atomic_load_n(&sig_seen, __ATOMIC_ACQUIRE) != 1) die(112);
    xmm_store(got);
    want[6] = SIG_PATCH_LO;
    want[7] = SIG_PATCH_HI;
    if (!same(want, got)) die(113);
    if (!mxcsr_is_guest()) die(114);
    }

    // C: fork copies the image; parent and child then diverge.
    if (RUN(3)) {
    pattern(want, 3);
    xmm_load(want);
    integer_work(500);
    long child = sc(57, 0, 0, 0, 0, 0, 0);
    if (child < 0) die(120);
    if (child == 0) {
        integer_work(500);
        xmm_store(got);
        sc(231, (same(want, got) && mxcsr_is_guest()) ? 0 : 1, 0, 0, 0, 0, 0);
    }
    pattern(want, 4);
    xmm_load(want);
    integer_work(500);
    int status = -1;
    if (sc(61, child, (long)&status, 0, 0, 0, 0) != child) die(121);
    if (status != 0) die(122);
    xmm_store(got);
    if (!same(want, got) || !mxcsr_is_guest()) die(123);
    }

    // D: three threads with distinct state share two CPUs.
    if (RUN(4)) {
    for (u64 owner = 0x11; owner < 0x11 + THREADS - 1; owner++) spawn(owner);
    __atomic_store_n(&start_gate, 1, __ATOMIC_RELEASE);
    thread_body(0x10);
    for (;;) {
        int done = __atomic_load_n(&threads_done, __ATOMIC_ACQUIRE);
        if (done == THREADS) break;
        long rc = sc(202, (long)&threads_done, 128, done, 0, 0, 0);
        if (rc != 0 && rc != -11) die(130);
    }
    if (__atomic_load_n(&thread_bad, __ATOMIC_ACQUIRE) != 0) die(131);
    }

    sc(1, 1, (long)"ok", 2, 0, 0, 0);
    die(7);
}

__asm__(
    ".text\n"
    ".globl _start\n"
    "_start:\n"
    "  and $-16, %rsp\n"
    "  call _start_c\n"
    "  ud2\n");
