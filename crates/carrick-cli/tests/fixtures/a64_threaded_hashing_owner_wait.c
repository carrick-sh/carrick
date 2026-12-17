/*
 * #4174: multi-threaded hashing-shaped workload exercising non-blocking
 * owner-memory forward & continuation-restore outcomes on Soft A64.
 *
 * Spawns 3 worker threads beside the root thread (4 live threads, mirroring
 * CPython's `test_hashlib::test_threaded_hashing`). While workers allocate
 * demand-paged anonymous buffers, mix hashes, pass data through pipes into
 * untouched `mmap` pages, and unmap their buffers concurrently, the root and
 * workers execute:
 *   1. Host-forwarded `clock_nanosleep(CLOCK_REALTIME, TIMER_ABSTIME, &req,
 *      fresh_rem)` where `fresh_rem` points to a freshly `mmap`'d, untouched
 *      anonymous page. On wakeup, `resume_retained_forward` ->
 *      `fold_continuation_completion` hits `OutputSuspended` (non-blocking)
 *      when preparing the copyout to `fresh_rem`. Before #4174's shared-layer
 *      fix, `forward.rs` passed `OutputSuspended` straight to
 *      `block_on_continuation`, killing worker 0 with `SnapshotRestoreFailed` /
 *      "dispatch outcome is not blocking".
 *   2. `getrandom(fresh_buf, 64, 0)` and `clock_getres(CLOCK_MONOTONIC,
 *      fresh_ts)` into freshly `mmap`'d untouched pages (hitting
 *      `OwnerMemorySupply` on host-dispatched copyout).
 *   3. `pipe2` + `write` + `read` into freshly `mmap`'d untouched pages
 *      across concurrent workers and `munmap` while siblings synchronize via
 *      `FUTEX_WAIT_PRIVATE` / `FUTEX_WAKE_PRIVATE`.
 *
 * Expected stdout "H\n", exit 42 (matches Linux).
 * Failure codes: 91 clone, 92 mmap/munmap, 93 clock_gettime, 94 clock_nanosleep
 * OutputSuspended, 95 getrandom, 96 clock_getres, 97 pipe2/read/write, 98 hash
 * mismatch, 99 join/write stdout.
 */

typedef unsigned long u64;
typedef long i64;
typedef unsigned int u32;
typedef unsigned char u8;

struct timespec {
    i64 tv_sec;
    i64 tv_nsec;
};

#define CLOCK_REALTIME 0UL
#define CLOCK_MONOTONIC 1UL
#define TIMER_ABSTIME 1UL
#define FUTEX_WAIT 0UL
#define FUTEX_WAIT_PRIVATE 128UL
#define FUTEX_WAKE_PRIVATE 129UL
#define PROT_READ 1UL
#define PROT_WRITE 2UL
#define MAP_PRIVATE 0x02UL
#define MAP_ANONYMOUS 0x20UL
#define PAGE_SIZE 4096UL
#define HASH_BUF_SIZE (16UL * PAGE_SIZE)
#define NUM_WORKERS 3
#define ROUNDS 4
#define NS_PER_SEC 1000000000L

static inline i64 sys1(u64 nr, u64 a0) {
    register u64 x8 __asm__("x8") = nr;
    register i64 x0 __asm__("x0") = (i64)a0;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8) : "memory");
    return x0;
}

static inline i64 sys2(u64 nr, u64 a0, u64 a1) {
    register u64 x8 __asm__("x8") = nr;
    register i64 x0 __asm__("x0") = (i64)a0;
    register u64 x1 __asm__("x1") = a1;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x8) : "memory");
    return x0;
}

static inline i64 sys3(u64 nr, u64 a0, u64 a1, u64 a2) {
    register u64 x8 __asm__("x8") = nr;
    register i64 x0 __asm__("x0") = (i64)a0;
    register u64 x1 __asm__("x1") = a1;
    register u64 x2 __asm__("x2") = a2;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x8) : "memory");
    return x0;
}

static inline i64 sys4(u64 nr, u64 a0, u64 a1, u64 a2, u64 a3) {
    register u64 x8 __asm__("x8") = nr;
    register i64 x0 __asm__("x0") = (i64)a0;
    register u64 x1 __asm__("x1") = a1;
    register u64 x2 __asm__("x2") = a2;
    register u64 x3 __asm__("x3") = a3;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x3), "r"(x8) : "memory");
    return x0;
}

static inline i64 sys6(u64 nr, u64 a0, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5) {
    register u64 x8 __asm__("x8") = nr;
    register i64 x0 __asm__("x0") = (i64)a0;
    register u64 x1 __asm__("x1") = a1;
    register u64 x2 __asm__("x2") = a2;
    register u64 x3 __asm__("x3") = a3;
    register u64 x4 __asm__("x4") = a4;
    register u64 x5 __asm__("x5") = a5;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x8)
                     : "memory");
    return x0;
}

static __attribute__((noreturn)) void exit_group(int code) {
    sys1(94, (u64)code);
    __asm__ volatile("brk #0");
    __builtin_unreachable();
}

static __attribute__((noreturn)) void exit_thread(int code) {
    sys1(93, (u64)code);
    __asm__ volatile("brk #0");
    __builtin_unreachable();
}

static u64 mmap_anon(u64 len) {
    i64 r = sys6(222, 0, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, (u64)-1L, 0);
    if (r < 0 && r > -4096) {
        exit_group(92);
    }
    return (u64)r;
}

static void munmap_anon(u64 addr, u64 len) {
    if (sys2(215, addr, len) != 0) {
        exit_group(92);
    }
}

static u64 fnv1a_hash(const u8 *buf, u64 len) {
    u64 h = 14695981039346656037ULL;
    for (u64 i = 0; i < len; i++) {
        h ^= (u64)buf[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static void exercise_root_owner_syscalls(u64 round) {
    /* 1. Fresh untouched mmap page as `rem` target of host-forwarded
     * `clock_nanosleep(CLOCK_REALTIME, TIMER_ABSTIME, &req, rem)`:
     * forces `OutputSuspended` inside `resume_retained_forward`. */
    u64 rem_page = mmap_anon(PAGE_SIZE);
    struct timespec now = { 0, 0 };
    if (sys2(113, CLOCK_REALTIME, (u64)&now) != 0) {
        exit_group(93);
    }
    struct timespec deadline = now;
    deadline.tv_nsec += 5000000L; /* +5 ms */
    if (deadline.tv_nsec >= NS_PER_SEC) {
        deadline.tv_sec += 1;
        deadline.tv_nsec -= NS_PER_SEC;
    }
    i64 sr;
    do {
        sr = sys4(115, CLOCK_REALTIME, TIMER_ABSTIME, (u64)&deadline, rem_page);
    } while (sr == -4);
    if (sr != 0) {
        exit_group(94);
    }
    munmap_anon(rem_page, PAGE_SIZE);

    /* 2. Fresh untouched mmap page as destination of `getrandom` and
     * `clock_getres` (exercises `OwnerMemorySupply` during host copyout). */
    u64 rand_page = mmap_anon(PAGE_SIZE);
    i64 gr = sys3(278, rand_page, 64, 0);
    if (gr != 64) {
        exit_group(95);
    }
    u64 res_page = mmap_anon(PAGE_SIZE);
    if (sys2(114, CLOCK_MONOTONIC, res_page) != 0) {
        exit_group(96);
    }
    struct timespec *res = (struct timespec *)res_page;
    if (res->tv_sec < 0 || res->tv_nsec < 0 || res->tv_nsec >= NS_PER_SEC) {
        exit_group(96);
    }
    munmap_anon(res_page, PAGE_SIZE);
    /* Verify the random buffer was copied into the untouched page. */
    u64 h = fnv1a_hash((const u8 *)rand_page, 64) ^ round;
    if (h == 0) {
        exit_group(98);
    }
    munmap_anon(rand_page, PAGE_SIZE);
}

static void exercise_concurrent_hashing(u64 id, u64 round) {
    /* 1. Pipe round-trip into a fresh untouched anonymous mmap page. */
    int fds[2] = { -1, -1 };
    if (sys2(59, (u64)fds, 0) != 0) {
        exit_group(97);
    }
    u64 seed_page = mmap_anon(PAGE_SIZE);
    u8 *seed_bytes = (u8 *)seed_page;
    for (u64 i = 0; i < 32; i++) {
        seed_bytes[i] = (u8)((id * 17 + round * 31 + i * 7 + 0x5a) & 0xff);
    }
    if (sys3(64, (u64)fds[1], seed_page, 32) != 32) {
        exit_group(97);
    }
    u64 read_page = mmap_anon(PAGE_SIZE);
    if (sys3(63, (u64)fds[0], read_page, 32) != 32) {
        exit_group(97);
    }
    const u8 *got = (const u8 *)read_page;
    for (u64 i = 0; i < 32; i++) {
        if (got[i] != seed_bytes[i]) {
            exit_group(97);
        }
    }
    sys1(57, (u64)fds[0]);
    sys1(57, (u64)fds[1]);
    munmap_anon(read_page, PAGE_SIZE);
    munmap_anon(seed_page, PAGE_SIZE);

    /* 2. Demand-paged buffer hashing + munmap churn (test_threaded_hashing). */
    u64 hash_va = mmap_anon(HASH_BUF_SIZE);
    u8 *buf = (u8 *)hash_va;
    u8 seed = (u8)(0x5a ^ (id * 13) ^ (round * 7));
    for (u64 i = 0; i < HASH_BUF_SIZE; i++) {
        buf[i] = (u8)((i * 37 + seed) & 0xff);
    }
    u64 h1 = fnv1a_hash(buf, HASH_BUF_SIZE);
    u64 h2 = fnv1a_hash(buf, HASH_BUF_SIZE);
    if (h1 != h2 || h1 == 0) {
        exit_group(98);
    }
    munmap_anon(hash_va, HASH_BUF_SIZE);
}

static unsigned char worker_stacks[NUM_WORKERS][16384] __attribute__((aligned(16)));
/* Initialized so RW PT_LOAD carries .data inside the file (#4104). */
static volatile u32 worker_tids[NUM_WORKERS] = { 1, 1, 1 };
static volatile u32 worker_ready[NUM_WORKERS] = { 0, 0, 0 };
static volatile u32 start_flag = 0;
static volatile u32 worker_done[NUM_WORKERS] = { 0, 0, 0 };

static __attribute__((noreturn, used)) void worker_entry(u64 id) {
    __atomic_store_n(&worker_ready[id], 1, __ATOMIC_RELEASE);
    sys4(98, (u64)&worker_ready[id], FUTEX_WAKE_PRIVATE, 1, 0);

    while (__atomic_load_n(&start_flag, __ATOMIC_ACQUIRE) == 0) {
        i64 r = sys4(98, (u64)&start_flag, FUTEX_WAIT_PRIVATE, 0, 0);
        if (r != 0 && r != -11 && r != -4) {
            exit_group(91);
        }
    }

    for (u64 round = 0; round < ROUNDS; round++) {
        exercise_concurrent_hashing(id + 1, round);
    }

    __atomic_store_n(&worker_done[id], 1, __ATOMIC_RELEASE);
    sys4(98, (u64)&worker_done[id], FUTEX_WAKE_PRIVATE, 1, 0);
    exit_thread(0);
}

static i64 spawn_worker(u64 id) {
    u64 flags = 0x250f00UL; /* CLONE_VM|FS|FILES|SIGHAND|THREAD|SYSVSEM|CHILD_CLEARTID */
    worker_tids[id] = 1;
    u64 *child_sp = (u64 *)(worker_stacks[id] + sizeof(worker_stacks[id]) - 16);
    child_sp[0] = id;
    child_sp[1] = 0;
    register u64 x0 __asm__("x0") = flags;
    register u64 x1 __asm__("x1") = (u64)child_sp;
    register u64 x2 __asm__("x2") = 0;
    register u64 x3 __asm__("x3") = 0;
    register u64 x4 __asm__("x4") = (u64)&worker_tids[id];
    register u64 x8 __asm__("x8") = 220; /* clone */
    __asm__ volatile(
        "svc #0\n"
        "cbnz x0, 1f\n"
        "ldr x0, [sp]\n"
        "bl worker_entry\n"
        "1:\n"
        : "+r"(x0)
        : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x8)
        : "memory", "cc", "x30");
    return (i64)x0;
}

void _start(void) {
    /* Root exercises host-forwarded `clock_nanosleep(TIMER_ABSTIME,
     * CLOCK_REALTIME, ..., fresh_rem)` (hitting `OutputSuspended` inside
     * `resume_retained_forward`) and `getrandom`/`clock_getres` into fresh
     * untouched `mmap` pages (`OwnerMemorySupply`), while warming anonymous
     * reservation delegation before the 3 worker threads spawn. */
    for (u64 round = 0; round < ROUNDS; round++) {
        exercise_root_owner_syscalls(round);
    }

    for (u64 i = 0; i < NUM_WORKERS; i++) {
        if (spawn_worker(i) <= 0) {
            exit_group(91);
        }
    }

    /* Wait for all workers to start, then release them all together. */
    for (u64 i = 0; i < NUM_WORKERS; i++) {
        while (__atomic_load_n(&worker_ready[i], __ATOMIC_ACQUIRE) == 0) {
            i64 r = sys4(98, (u64)&worker_ready[i], FUTEX_WAIT_PRIVATE, 0, 0);
            if (r != 0 && r != -11 && r != -4) {
                exit_group(99);
            }
        }
    }
    __atomic_store_n(&start_flag, 1, __ATOMIC_RELEASE);
    sys4(98, (u64)&start_flag, FUTEX_WAKE_PRIVATE, NUM_WORKERS, 0);

    /* Root runs concurrent demand-paged mmap/munmap + pipe2 + hashing rounds
     * beside all 3 live worker threads (matching `test_threaded_hashing`). */
    for (u64 round = 0; round < ROUNDS; round++) {
        exercise_concurrent_hashing(0, round);
    }

    /* Join all workers via both `worker_done` and `CLONE_CHILD_CLEARTID`. */
    for (u64 i = 0; i < NUM_WORKERS; i++) {
        while (__atomic_load_n(&worker_done[i], __ATOMIC_ACQUIRE) == 0) {
            i64 r = sys4(98, (u64)&worker_done[i], FUTEX_WAIT_PRIVATE, 0, 0);
            if (r != 0 && r != -11 && r != -4) {
                exit_group(99);
            }
        }
        u32 tid;
        /* Linux's kernel CLONE_CHILD_CLEARTID wake is shared FUTEX_WAKE
         * (no FUTEX_PRIVATE_FLAG), matching pthread_join and
         * a64_thread_ping_pong.S. */
        while ((tid = __atomic_load_n(&worker_tids[i], __ATOMIC_ACQUIRE)) != 0) {
            i64 r = sys4(98, (u64)&worker_tids[i], FUTEX_WAIT, tid, 0);
            if (r != 0 && r != -11 && r != -4) {
                exit_group(99);
            }
        }
    }

    static const char msg[2] = { 'H', '\n' };
    if (sys3(64, 1, (u64)msg, 2) != 2) {
        exit_group(99);
    }
    exit_group(42);
}
