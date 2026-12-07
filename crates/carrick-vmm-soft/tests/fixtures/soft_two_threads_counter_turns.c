// Two live threads on two soft vCPUs take strict turns reading the counter
// with RDTSC (#3703). The handover is a few blocks long, so the reader's
// sibling is mid-chain and holds unpublished blocks at almost every read.
// The test runs the carrier on a counter whose block floor outruns host time,
// so each value is the block floor's: a read below the sibling's earlier read
// is a vCPU that showed its guest blocks it had not published.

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

static unsigned int current_apic_id(void) {
    unsigned int eax = 1, ebx = 0, ecx = 0, edx = 0;
    __asm__ volatile("cpuid" : "+a"(eax), "=b"(ebx), "+c"(ecx), "=d"(edx));
    return (ebx >> 24) & 0xffu;
}

// One floor step: must match FLOOR_TICKS in soft_siblings.rs.
#define FLOOR_TICKS (1ul << 20)
#define ROUNDS 400u

static unsigned long rdtsc(void) {
    unsigned int lo, hi;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return ((unsigned long)hi << 32) | lo;
}

static int ready_child = 0;
static int done_flag = 0;
static unsigned int apic_mask = 0;
static unsigned int turn = 0;
static unsigned long shared_prev = 0;
static unsigned int floor_reads = 0;
static int fail_code = 0;

static void record_fail(int code) {
    int expected = 0;
    __atomic_compare_exchange_n(&fail_code, &expected, code, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
    __atomic_store_n(&turn, ROUNDS, __ATOMIC_RELEASE);
}

static void run_turns(unsigned int parity) {
    unsigned long local_prev = 0;
    for (;;) {
        unsigned int cur = __atomic_load_n(&turn, __ATOMIC_ACQUIRE);
        if (cur >= ROUNDS) {
            break;
        }
        if ((cur & 1u) != parity) {
            // Stay live in guest blocks while the sibling takes its turn.
            continue;
        }
        unsigned long peer_prev = __atomic_load_n(&shared_prev, __ATOMIC_RELAXED);
        unsigned long now = rdtsc();
        if (now < local_prev) {
            record_fail(97);
            return;
        }
        if (now < peer_prev) {
            record_fail(98);
            return;
        }
        if ((now & (FLOOR_TICKS - 1)) == 0) {
            // Only the turn holder writes this.
            __atomic_store_n(&floor_reads, floor_reads + 1, __ATOMIC_RELAXED);
        }
        local_prev = now;
        __atomic_store_n(&shared_prev, now, __ATOMIC_RELAXED);
        __atomic_store_n(&turn, cur + 1u, __ATOMIC_RELEASE);
    }
}

static void child_entry(void) {
    __atomic_fetch_or(&apic_mask, 1u << current_apic_id(), __ATOMIC_RELAXED);
    __atomic_store_n(&ready_child, 1, __ATOMIC_RELEASE);
    run_turns(1u);
    __atomic_store_n(&done_flag, 1, __ATOMIC_RELEASE);
    sc(202, (long)&done_flag, 129, 1, 0, 0, 0);
    sc(60, 0, 0, 0, 0, 0, 0);
}

void _start(void) {
    __atomic_fetch_or(&apic_mask, 1u << current_apic_id(), __ATOMIC_RELAXED);
    unsigned long start_tsc = rdtsc();
    __atomic_store_n(&shared_prev, start_tsc, __ATOMIC_RELAXED);

    long stack = sc(9 /* mmap */, 0, 4096, 3 /* RW */, 0x22 /* PRIV|ANON */, -1, 0);
    if (stack < 0) sc(231, 91, 0, 0, 0, 0, 0);
    long sp = stack + 4096;
    long flags = 0x50f00; /* VM | FS | FILES | SIGHAND | THREAD | SYSVSEM */
    register long fn __asm__("r9") = (long)child_entry;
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
    if (tid < 0) sc(231, 92, 0, 0, 0, 0, 0);

    while (__atomic_load_n(&ready_child, __ATOMIC_ACQUIRE) == 0) {
        __asm__ volatile("pause");
    }

    run_turns(0u);

    while (__atomic_load_n(&done_flag, __ATOMIC_ACQUIRE) == 0) {
        long rc = sc(202, (long)&done_flag, 128, 0, 0, 0, 0);
        if (rc != 0 && rc != -11) sc(231, 94, 0, 0, 0, 0, 0);
    }

    int err = __atomic_load_n(&fail_code, __ATOMIC_ACQUIRE);
    if (err != 0) sc(231, err, 0, 0, 0, 0, 0);
    if (__atomic_load_n(&apic_mask, __ATOMIC_ACQUIRE) != 3u) sc(231, 93, 0, 0, 0, 0, 0);

    if (__atomic_load_n(&shared_prev, __ATOMIC_ACQUIRE) <= start_tsc) sc(231, 99, 0, 0, 0, 0, 0);
    // The witness is only as strong as the share of reads the block floor
    // decided; host time decides the rest.
    if (__atomic_load_n(&floor_reads, __ATOMIC_ACQUIRE) < ROUNDS / 2) sc(231, 90, 0, 0, 0, 0, 0);

    sc(1, 1, (long)"ok", 2, 0, 0, 0);
    sc(231, 7, 0, 0, 0, 0, 0);
}
