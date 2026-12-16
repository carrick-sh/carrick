/*
 * #4118 Go arena high-VA MAP_FIXED + MADV_DONTNEED + ring-born sibling
 * getrandom witness.
 *
 * Reproduces the exact Go allocator (`sysReserveOS` / `sysMapOS` /
 * `sysUnusedOS`) + `crypto/rand` sequence that returned `-EFAULT` (`-14`) on
 * soft AArch64 when `MAP_FIXED` demoted a high-VA root reservation to an
 * opaque `MapHostAlias` row:
 *   1. Root reserves 64 MiB `PROT_NONE` at `0x14000000000` (`sysReserveOS`).
 *   2. Root commits 4 MiB `PROT_READ|PROT_WRITE` with `MAP_FIXED` at
 *      `0x14000000000` (`sysMapOS`).
 *   3. Root writes to `0x140000f6040` and discards its page via
 *      `madvise(0x140000f6000, 4096, MADV_DONTNEED)` (`sysUnusedOS`).
 *   4. Ring-born `CLONE_THREAD` sibling runs:
 *      a) `getrandom((void *)0x140000f6040, 32, 0)` on the `MADV_DONTNEED`-
 *         discarded page BEFORE any EL0 store -> must return 32 (not -14).
 *      b) `getrandom((void *)0x140000f8040, 32, 0)` on a never-touched page
 *         in the `MAP_FIXED` chunk -> must return 32 (not -14).
 *      c) EL0 store/load on another `MADV_DONTNEED`-discarded page
 *         (`0x140000f9000`) -> must fault-resolve cleanly.
 *      d) `mmap(0x14000400000, 4 MiB, RW, MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED)`
 *         from the ring-born sibling itself -> must succeed without
 *         `SeatUnserved(HostAlias)`, followed by `getrandom` at
 *         `0x14000401040` returning 32.
 *
 * Expected stdout "G\n", exit 42.
 * Failure codes: 91 reserve mmap, 92 fixed mmap, 93 madvise, 94 clone,
 * 95 sibling getrandom on MADV_DONTNEED page failed, 96 sibling getrandom on
 * untouched page failed, 97 sibling EL0 store/load failed, 98 sibling
 * MAP_FIXED or getrandom failed, 99 join/write failed.
 */

typedef unsigned long u64;
typedef long i64;
typedef unsigned int u32;

#define PROT_NONE 0UL
#define PROT_RW 3UL
#define MAP_PRIVATE 0x02UL
#define MAP_FIXED 0x10UL
#define MAP_ANONYMOUS 0x20UL
#define MADV_DONTNEED 4UL

#define ARENA_BASE 0x14000000000UL
#define ARENA_LEN (64UL * 1024UL * 1024UL)
#define CHUNK_LEN (4UL * 1024UL * 1024UL)
#define DISCARDED_PAGE (ARENA_BASE + 0xf6000UL)
#define UNTOUCHED_PAGE (ARENA_BASE + 0xf8000UL)
#define EL0_DISCARDED_PAGE (ARENA_BASE + 0xf9000UL)
#define SIBLING_CHUNK (ARENA_BASE + CHUNK_LEN)

static inline i64 sys1(u64 nr, u64 a0) {
    register u64 x8 __asm__("x8") = nr;
    register i64 x0 __asm__("x0") = (i64)a0;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8) : "memory");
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

static unsigned char worker_stack[16384] __attribute__((aligned(16)));
static volatile u32 worker_tidword = 1;

static int any_nonzero(const unsigned char *buf, int len) {
    unsigned char acc = 0;
    for (int i = 0; i < len; i++) {
        acc |= buf[i];
    }
    return acc != 0;
}

static __attribute__((noreturn, used)) void worker_entry(void) {
    /* (a) getrandom directly into MADV_DONTNEED-discarded Go heap page. */
    i64 got = sys3(278, DISCARDED_PAGE + 0x40UL, 32, 0);
    if (got != 32 || !any_nonzero((const unsigned char *)(DISCARDED_PAGE + 0x40UL), 32)) {
        exit_group(95);
    }

    /* (b) getrandom directly into a never-touched page inside MAP_FIXED chunk. */
    got = sys3(278, UNTOUCHED_PAGE + 0x40UL, 32, 0);
    if (got != 32 || !any_nonzero((const unsigned char *)(UNTOUCHED_PAGE + 0x40UL), 32)) {
        exit_group(96);
    }

    /* (c) EL0 store/load on another MADV_DONTNEED-discarded page. */
    volatile u64 *el0_ptr = (volatile u64 *)(EL0_DISCARDED_PAGE + 0x10UL);
    if (*el0_ptr != 0UL) {
        exit_group(97);
    }
    *el0_ptr = 0xdeadbeefcafebabeUL;
    if (*el0_ptr != 0xdeadbeefcafebabeUL) {
        exit_group(97);
    }

    /* (d) Ring-born sibling commits a second 4 MiB MAP_FIXED sub-range and calls getrandom. */
    i64 mapped = sys6(222, SIBLING_CHUNK, CHUNK_LEN, PROT_RW,
                      MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, (u64)-1L, 0);
    if (mapped != (i64)SIBLING_CHUNK) {
        exit_group(98);
    }
    got = sys3(278, SIBLING_CHUNK + 0x1040UL, 32, 0);
    if (got != 32 || !any_nonzero((const unsigned char *)(SIBLING_CHUNK + 0x1040UL), 32)) {
        exit_group(98);
    }

    exit_thread(0);
}

static i64 spawn_worker(void) {
    u64 flags = 0x250f00UL;
    u64 stack_top = (u64)(worker_stack + sizeof(worker_stack));
    register u64 x0 __asm__("x0") = flags;
    register u64 x1 __asm__("x1") = stack_top;
    register u64 x2 __asm__("x2") = 0;
    register u64 x3 __asm__("x3") = 0;
    register u64 x4 __asm__("x4") = (u64)&worker_tidword;
    register u64 x8 __asm__("x8") = 220;
    __asm__ volatile(
        "svc #0\n"
        "cbnz x0, 1f\n"
        "bl worker_entry\n"
        "1:\n"
        : "+r"(x0)
        : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x8)
        : "memory", "x30"
    );
    return (i64)x0;
}

void _start(void) {
    if (sys6(222, ARENA_BASE, ARENA_LEN, PROT_NONE,
             MAP_PRIVATE | MAP_ANONYMOUS, (u64)-1L, 0) != (i64)ARENA_BASE) {
        exit_group(91);
    }
    if (sys6(222, ARENA_BASE, CHUNK_LEN, PROT_RW,
             MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, (u64)-1L, 0) != (i64)ARENA_BASE) {
        exit_group(92);
    }

    /* Touch two pages, then discard them via MADV_DONTNEED like Go's scavenger. */
    *(volatile u64 *)(DISCARDED_PAGE + 0x40UL) = 0x1122334455667788UL;
    *(volatile u64 *)(EL0_DISCARDED_PAGE + 0x10UL) = 0x8877665544332211UL;
    if (sys3(233, DISCARDED_PAGE, 4096, MADV_DONTNEED) != 0) {
        exit_group(93);
    }
    if (sys3(233, EL0_DISCARDED_PAGE, 4096, MADV_DONTNEED) != 0) {
        exit_group(93);
    }

    if (spawn_worker() < 0) {
        exit_group(94);
    }
    while (__atomic_load_n(&worker_tidword, __ATOMIC_ACQUIRE) != 0) {
        u32 cur = __atomic_load_n(&worker_tidword, __ATOMIC_ACQUIRE);
        if (cur == 0) {
            break;
        }
        (void)sys4(98, (u64)&worker_tidword, 0 /* FUTEX_WAIT */, cur, 0);
    }

    const char ok[2] = { 'G', '\n' };
    if (sys3(64, 1, (u64)ok, 2) != 2) {
        exit_group(99);
    }
    exit_group(42);
}
