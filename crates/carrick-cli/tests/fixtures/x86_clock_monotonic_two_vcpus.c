// Two live threads on two soft vCPUs take strict turns reading
// clock_gettime(CLOCK_MONOTONIC) (#3955 / #2547).
//
// Thread 0 (parity 0) burns > CHAIN_QUANTUM (256) chained blocks before
// reading CLOCK_MONOTONIC and handing the turn over; thread 1 (parity 1)
// reads CLOCK_MONOTONIC immediately upon receiving its turn. That maximizes
// block-count asymmetry and minimizes handoff delay so an independent block
// floor can surface as a cross-CPU step back (exit 98).
//
// Pass `--2` (or compile with -DREQUIRE_VCPU_01) to assert that both vCPU 0
// and vCPU 1 (CPUID initial APIC IDs 0 and 1) executed turns (exit 93 if not).
// Compile with -DBLOCK_FLOOR_NS=<n> when the test clock steps in <n> ns per
// retired block. At least half the turn samples must land on that step's
// boundaries (exit 90 otherwise).
//
// Prints `clock=ok\n` and exits 7 on success.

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

struct timespec_raw {
    unsigned long sec;
    unsigned long nsec;
};

static int read_monotonic(struct timespec_raw *out) {
    long rc = sc(228 /* clock_gettime */, 1 /* CLOCK_MONOTONIC */, (long)out, 0, 0, 0, 0);
    return rc == 0 ? 0 : -1;
}

static int ts_lt(struct timespec_raw a, struct timespec_raw b) {
    return a.sec < b.sec || (a.sec == b.sec && a.nsec < b.nsec);
}

#ifdef BLOCK_FLOOR_NS
static unsigned long ts_to_ns(struct timespec_raw t) {
    return t.sec * 1000000000ul + t.nsec;
}
#endif

// Chained spin loop: > CHAIN_QUANTUM (256) blocks when iters >= 300 so the
// soft x86 runner executes through successor links and crosses per-launch
// TSC floor publication boundaries between CLOCK_MONOTONIC reads.
static void chained_spin(unsigned int iters) {
    unsigned int i = 0;
    __asm__ volatile(
        "1:\n"
        "add $1, %0\n"
        "cmp %1, %0\n"
        "jb 1b\n"
        : "+r"(i)
        : "r"(iters)
        : "cc");
}

#define ROUNDS 80u

static int ready_child = 0;
static int done_flag = 0;
static unsigned int apic_mask = 0;
static unsigned int turn = 0;
static unsigned long shared_sec = 0;
static unsigned long shared_nsec = 0;
static int fail_code = 0;
#ifdef BLOCK_FLOOR_NS
// The turn release publishes this tally to the next reader.
static unsigned int floor_reads = 0;
#endif

static void record_fail(int code) {
    int expected = 0;
    __atomic_compare_exchange_n(&fail_code, &expected, code, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
    __atomic_store_n(&turn, ROUNDS, __ATOMIC_RELEASE);
}

static void record_apic(void) {
    unsigned int apic = current_apic_id();
    if (apic < 32u) {
        __atomic_fetch_or(&apic_mask, 1u << apic, __ATOMIC_RELAXED);
    }
}

static void run_turns(unsigned int parity) {
    struct timespec_raw local_prev = {0, 0};
    int has_local = 0;
    for (;;) {
        unsigned int cur = __atomic_load_n(&turn, __ATOMIC_ACQUIRE);
        if (cur >= ROUNDS) {
            break;
        }
        if ((cur & 1u) != parity) {
            if (parity == 0u) {
                chained_spin(32);
            } else {
                __asm__ volatile("pause");
            }
            continue;
        }
        record_apic();
        struct timespec_raw peer_prev = {
            __atomic_load_n(&shared_sec, __ATOMIC_RELAXED),
            __atomic_load_n(&shared_nsec, __ATOMIC_RELAXED),
        };
        if (parity == 0u) {
            chained_spin(300);
        }
        struct timespec_raw now = {0, 0};
        if (read_monotonic(&now) != 0) {
            record_fail(96);
            return;
        }
        if (has_local && ts_lt(now, local_prev)) {
            record_fail(97);
            return;
        }
        if (ts_lt(now, peer_prev)) {
            record_fail(98);
            return;
        }
#ifdef BLOCK_FLOOR_NS
        if (ts_to_ns(now) % BLOCK_FLOOR_NS == 0) {
            ++floor_reads;
        }
#endif
        local_prev = now;
        has_local = 1;
        __atomic_store_n(&shared_sec, now.sec, __ATOMIC_RELAXED);
        __atomic_store_n(&shared_nsec, now.nsec, __ATOMIC_RELAXED);
        __atomic_store_n(&turn, cur + 1u, __ATOMIC_RELEASE);
    }
}

static void child_entry(void) {
    __atomic_store_n(&ready_child, 1, __ATOMIC_RELEASE);
    run_turns(1u);
    __atomic_store_n(&done_flag, 1, __ATOMIC_RELEASE);
    sc(202, (long)&done_flag, 129, 1, 0, 0, 0);
    sc(60, 0, 0, 0, 0, 0, 0);
}

void start_c(long *sp) {
    long argc = sp[0];
    int require_vcpu_01 = 0;
#ifdef REQUIRE_VCPU_01
    require_vcpu_01 = 1;
#endif
    if (argc > 1) {
        const char *arg1 = (const char *)sp[2];
        if (arg1 && arg1[0] == '-' && arg1[1] == '-' && arg1[2] == '2' && arg1[3] == '\0') {
            require_vcpu_01 = 1;
        }
    }

    struct timespec_raw start_ts = {0, 0};
    if (read_monotonic(&start_ts) != 0) sc(231, 95, 0, 0, 0, 0, 0);
    __atomic_store_n(&shared_sec, start_ts.sec, __ATOMIC_RELAXED);
    __atomic_store_n(&shared_nsec, start_ts.nsec, __ATOMIC_RELAXED);

    long stack = sc(9 /* mmap */, 0, 65536, 3 /* RW */, 0x22 /* PRIV|ANON */, -1, 0);
    if (stack < 0) sc(231, 91, 0, 0, 0, 0, 0);
    long sp_child = stack + 65536;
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
        : "D"(flags), "S"(sp_child), "r"(fn)
        : "rcx", "rdx", "r8", "r10", "r11", "memory");
    if (tid < 0) sc(231, 92, 0, 0, 0, 0, 0);

    while (__atomic_load_n(&ready_child, __ATOMIC_ACQUIRE) == 0) {
        chained_spin(16);
    }

    run_turns(0u);

    while (__atomic_load_n(&done_flag, __ATOMIC_ACQUIRE) == 0) {
        long rc = sc(202, (long)&done_flag, 128, 0, 0, 0, 0);
        if (rc != 0 && rc != -11) sc(231, 94, 0, 0, 0, 0, 0);
    }

    int err = __atomic_load_n(&fail_code, __ATOMIC_ACQUIRE);
    if (err != 0) sc(231, err, 0, 0, 0, 0, 0);
    if (require_vcpu_01 && __atomic_load_n(&apic_mask, __ATOMIC_ACQUIRE) != 3u) {
        sc(231, 93, 0, 0, 0, 0, 0);
    }

    struct timespec_raw end_ts = {
        __atomic_load_n(&shared_sec, __ATOMIC_ACQUIRE),
        __atomic_load_n(&shared_nsec, __ATOMIC_ACQUIRE),
    };
    if (!ts_lt(start_ts, end_ts)) sc(231, 99, 0, 0, 0, 0, 0);
#ifdef BLOCK_FLOOR_NS
    if (floor_reads < ROUNDS / 2) {
        sc(231, 90, 0, 0, 0, 0, 0);
    }
#endif

    sc(1, 1, (long)"clock=ok\n", 9, 0, 0, 0);
    sc(231, 7, 0, 0, 0, 0, 0);
}

__asm__(".globl _start\n_start:\n mov %rsp,%rdi\n and $-16,%rsp\n call start_c\n hlt\n");
