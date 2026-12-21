/*
 * Two-process non-private (MAP_SHARED) futex conformance witness (#4275).
 *
 * Freestanding (-nostdlib -static -no-pie), portable across x86_64 and aarch64.
 * Exercises:
 *   1. MAP_SHARED | MAP_ANONYMOUS wait/wake in both directions (child waits /
 *      parent wakes, parent waits / child wakes).
 *   2. MAP_SHARED regular file mapping at DIFFERENT virtual addresses and
 *      DIFFERENT mapping offsets (same file offset) in both directions.
 *   3. Different file/page offset wake must not wake the waiter (ETIMEDOUT).
 *   4. Different backing object mapped at the SAME virtual address must not
 *      wake the waiter (ETIMEDOUT).
 *   5. FUTEX_WAIT_PRIVATE vs non-private FUTEX_WAKE (and vice versa) on the
 *      same MAP_SHARED page must stay disjoint (ETIMEDOUT).
 *   6. Relative FUTEX_WAIT timeout returns ETIMEDOUT.
 *   7. FUTEX_WAIT_BITSET absolute CLOCK_MONOTONIC: past expiry returns
 *      ETIMEDOUT, non-matching bitset does not wake, matching bitset wakes.
 *   8. FUTEX_WAIT_BITSET | FUTEX_CLOCK_REALTIME absolute CLOCK_REALTIME: past
 *      expiry returns ETIMEDOUT, non-matching bitset does not wake, matching
 *      bitset wakes.
 *
 * Synchronization uses pipes and FUTEX_WAKE probes without mutating the futex
 * word (so a late waiter still observes *word == 0 and returns 0, never
 * EAGAIN). No sleeps are used for ordering.
 *
 * Exits 7 when every check passes.
 */

typedef long i64;
typedef unsigned long u64;
typedef unsigned char u8;

#define PAGE_SIZE_BYTES 4096UL
#define WORD_OFF 64UL

#define NULL ((void *)0)
#define AT_FDCWD (-100L)
#define O_RDWR 2L
#define O_CREAT 0100L
#define O_TRUNC 01000L
#define O_CLOEXEC 02000000L
#define O_NONBLOCK 04000L
#define F_GETFL 3L
#define F_SETFL 4L
#define PROT_READ 1L
#define PROT_WRITE 2L
#define MAP_SHARED 0x01L
#define MAP_PRIVATE 0x02L
#define MAP_FIXED 0x10L
#define MAP_ANONYMOUS 0x20L
#define SIGCHLD 17L
#define EINTR 4
#define ETIMEDOUT 110
#define CLOCK_REALTIME 0
#define CLOCK_MONOTONIC 1

#define FUTEX_WAIT 0
#define FUTEX_WAKE 1
#define FUTEX_WAIT_BITSET 9
#define FUTEX_WAKE_BITSET 10
#define FUTEX_PRIVATE_FLAG 128
#define FUTEX_CLOCK_REALTIME 256
#define FUTEX_WAIT_PRIVATE (FUTEX_WAIT | FUTEX_PRIVATE_FLAG)
#define FUTEX_WAKE_PRIVATE (FUTEX_WAKE | FUTEX_PRIVATE_FLAG)
#define FUTEX_BITSET_MATCH_ANY (-1)

#if defined(__x86_64__)
enum {
    NR_READ = 0,
    NR_WRITE = 1,
    NR_CLOSE = 3,
    NR_MMAP = 9,
    NR_MUNMAP = 11,
    NR_SCHED_YIELD = 24,
    NR_FCNTL = 72,
    NR_FTRUNCATE = 77,
    NR_WAIT4 = 61,
    NR_CLONE = 56,
    NR_EXIT_GROUP = 231,
    NR_FUTEX = 202,
    NR_CLOCK_GETTIME = 228,
    NR_OPENAT = 257,
    NR_UNLINKAT = 263,
    NR_PIPE2 = 293,
};

static inline i64 sc6(i64 n, i64 a0, i64 a1, i64 a2, i64 a3, i64 a4, i64 a5) {
    register i64 r10 __asm__("r10") = a3;
    register i64 r8 __asm__("r8") = a4;
    register i64 r9 __asm__("r9") = a5;
    i64 ret;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(n), "D"(a0), "S"(a1), "d"(a2), "r"(r10), "r"(r8), "r"(r9)
                     : "rcx", "r11", "memory");
    return ret;
}

static inline i64 sys_fork(void) {
    return sc6(NR_CLONE, SIGCHLD, 0, 0, 0, 0, 0);
}
#elif defined(__aarch64__)
enum {
    NR_READ = 63,
    NR_WRITE = 64,
    NR_CLOSE = 57,
    NR_MMAP = 222,
    NR_MUNMAP = 215,
    NR_SCHED_YIELD = 124,
    NR_FCNTL = 25,
    NR_FTRUNCATE = 46,
    NR_WAIT4 = 260,
    NR_CLONE = 220,
    NR_EXIT_GROUP = 94,
    NR_FUTEX = 98,
    NR_CLOCK_GETTIME = 113,
    NR_OPENAT = 56,
    NR_UNLINKAT = 35,
    NR_PIPE2 = 59,
};

static inline i64 sc6(i64 n, i64 a0, i64 a1, i64 a2, i64 a3, i64 a4, i64 a5) {
    register i64 x8 __asm__("x8") = n;
    register i64 x0 __asm__("x0") = a0;
    register i64 x1 __asm__("x1") = a1;
    register i64 x2 __asm__("x2") = a2;
    register i64 x3 __asm__("x3") = a3;
    register i64 x4 __asm__("x4") = a4;
    register i64 x5 __asm__("x5") = a5;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x8)
                     : "memory");
    return x0;
}

static inline i64 sys_fork(void) {
    return sc6(NR_CLONE, SIGCHLD, 0, 0, 0, 0, 0);
}
#else
#error "unsupported architecture"
#endif

static inline i64 sc0(i64 n) { return sc6(n, 0, 0, 0, 0, 0, 0); }
static inline i64 sc1(i64 n, i64 a0) { return sc6(n, a0, 0, 0, 0, 0, 0); }
static inline i64 sc2(i64 n, i64 a0, i64 a1) { return sc6(n, a0, a1, 0, 0, 0, 0); }
static inline i64 sc3(i64 n, i64 a0, i64 a1, i64 a2) { return sc6(n, a0, a1, a2, 0, 0, 0); }
static inline i64 sc4(i64 n, i64 a0, i64 a1, i64 a2, i64 a3) {
    return sc6(n, a0, a1, a2, a3, 0, 0);
}

static __attribute__((noreturn)) void sys_exit(int code) {
    sc1(NR_EXIT_GROUP, code);
    __builtin_unreachable();
}

static int is_map_err(i64 r) { return r < 0 && r > -4096; }

struct timespec {
    i64 tv_sec;
    i64 tv_nsec;
};

struct raw_res {
    i64 ret;
    i64 err;
};

static struct raw_res to_res(i64 r) {
    struct raw_res out;
    if (r < 0 && r > -4096) {
        out.ret = -1;
        out.err = -r;
    } else {
        out.ret = r;
        out.err = 0;
    }
    return out;
}

static struct raw_res sys_futex(volatile int *addr, int op, int val,
                                const struct timespec *ts, volatile int *addr2,
                                int val3) {
    return to_res(sc6(NR_FUTEX, (i64)addr, (i64)op, (i64)val, (i64)ts, (i64)addr2, (i64)val3));
}

static i64 now_ns(int clk) {
    struct timespec ts = { 0, 0 };
    if (sc2(NR_CLOCK_GETTIME, (i64)clk, (i64)&ts) != 0) {
        sys_exit(90);
    }
    return ts.tv_sec * 1000000000LL + ts.tv_nsec;
}

static struct timespec ns_to_ts(i64 ns) {
    struct timespec ts;
    ts.tv_sec = ns / 1000000000LL;
    ts.tv_nsec = ns % 1000000000LL;
    return ts;
}

static void write_all(int fd, const void *buf, u64 len) {
    const u8 *p = (const u8 *)buf;
    u64 off = 0;
    while (off < len) {
        i64 n = sc3(NR_WRITE, (i64)fd, (i64)(p + off), (i64)(len - off));
        if (n < 0) {
            if (n == -EINTR) continue;
            sys_exit(90);
        }
        off += (u64)n;
    }
}

static void read_all(int fd, void *buf, u64 len) {
    u8 *p = (u8 *)buf;
    u64 off = 0;
    while (off < len) {
        i64 n = sc3(NR_READ, (i64)fd, (i64)(p + off), (i64)(len - off));
        if (n < 0) {
            if (n == -EINTR) continue;
            sys_exit(90);
        }
        if (n == 0) {
            sys_exit(90);
        }
        off += (u64)n;
    }
}

static void write_byte(int fd, char b) { write_all(fd, &b, 1); }

static void read_byte(int fd) {
    char b = 0;
    read_all(fd, &b, 1);
}

static void put_str(const char *s) {
    u64 len = 0;
    while (s[len]) {
        __asm__ volatile("" : "+r"(len));
        len++;
    }
    write_all(1, s, len);
}

static void put_i64(i64 v) {
    char buf[32];
    int i = 0;
    u64 u;
    if (v < 0) {
        write_all(1, "-", 1);
        u = (u64)(-(v + 1)) + 1;
    } else {
        u = (u64)v;
    }
    if (u == 0) {
        write_all(1, "0", 1);
        return;
    }
    while (u > 0) {
        buf[i++] = (char)('0' + (u % 10));
        u /= 10;
    }
    char out[32];
    for (int j = 0; j < i; j++) out[j] = buf[i - 1 - j];
    write_all(1, out, (u64)i);
}

static void put_kv(const char *k, i64 v) {
    put_str(" ");
    put_str(k);
    put_str("=");
    put_i64(v);
}

static void put_row_result(const char *name, int ok) {
    put_str(name);
    put_str(ok ? "=1" : "=0");
}

static int sys_pipe(int fds[2]) {
    return (int)sc2(NR_PIPE2, (i64)fds, 0);
}

static void sys_close(int fd) { (void)sc1(NR_CLOSE, (i64)fd); }

static void sys_munmap(void *p, u64 len) { (void)sc2(NR_MUNMAP, (i64)p, (i64)len); }

static void sys_unlink(const char *path) { (void)sc3(NR_UNLINKAT, AT_FDCWD, (i64)path, 0); }

static void wait_child_ok(i64 pid, const char *name) {
    int st = 0;
    i64 w;
    do {
        w = sc4(NR_WAIT4, pid, (i64)&st, 0, 0);
    } while (w == -EINTR);
    if (w != pid || (st & 0xff) != 0) {
        put_str(name);
        put_str("_child_ok=0 status=");
        put_i64((i64)st);
        put_str("\n");
        sys_exit(1);
    }
}

/* Probe FUTEX_WAKE without changing *word until one waiter wakes or deadline. */
static struct raw_res wake_until_one(volatile int *word, int op, int bitset, i64 budget_ms) {
    i64 deadline = now_ns(CLOCK_MONOTONIC) + budget_ms * 1000000LL;
    struct raw_res last = { 0, 0 };
    while (now_ns(CLOCK_MONOTONIC) < deadline) {
        last = sys_futex(word, op, 1, NULL, NULL, bitset);
        if (last.ret != 0 || last.err != 0) {
            return last;
        }
        (void)sc0(NR_SCHED_YIELD);
    }
    return last;
}

static int test_child_waits_parent_wakes(const char *name, volatile int *parent_word,
                                         volatile int *child_word, int wait_op, int wake_op,
                                         int wait_bitset, int wake_bitset, int clk,
                                         int abs_timeout, int check_wrong_bitset,
                                         int wrong_bitset) {
    int ready[2], res[2];
    if (sys_pipe(ready) != 0 || sys_pipe(res) != 0) {
        return 0;
    }
    __atomic_store_n(parent_word, 0, __ATOMIC_SEQ_CST);
    i64 pid = sys_fork();
    if (pid < 0) return 0;
    if (pid == 0) {
        sys_close(ready[0]);
        sys_close(res[0]);
        struct timespec ts = abs_timeout ? ns_to_ts(now_ns(clk) + 3000000000LL)
                                         : ns_to_ts(3000000000LL);
        write_byte(ready[1], 'R');
        struct raw_res r = sys_futex(child_word, wait_op, 0, &ts, NULL, wait_bitset);
        write_all(res[1], &r, sizeof(r));
        sys_exit(0);
    }
    sys_close(ready[1]);
    sys_close(res[1]);
    read_byte(ready[0]);
    int wrong_ok = 1;
    if (check_wrong_bitset) {
        struct raw_res bad = sys_futex(parent_word, wake_op, 1, NULL, NULL, wrong_bitset);
        wrong_ok = (bad.ret == 0 && bad.err == 0);
    }
    struct raw_res kr = wake_until_one(parent_word, wake_op, wake_bitset, 2500);
    struct raw_res wr = { -1, -1 };
    read_all(res[0], &wr, sizeof(wr));
    wait_child_ok(pid, name);
    sys_close(ready[0]);
    sys_close(res[0]);
    int ok = wrong_ok && wr.ret == 0 && wr.err == 0 && kr.ret == 1 && kr.err == 0;
    put_row_result(name, ok);
    put_kv("wait_ret", wr.ret);
    put_kv("wait_err", wr.err);
    put_kv("wake_ret", kr.ret);
    put_kv("wake_err", kr.err);
    put_kv("wrong_ok", wrong_ok);
    put_str("\n");
    return ok;
}

static int test_parent_waits_child_wakes(const char *name, volatile int *parent_word,
                                         volatile int *child_word, int wait_op, int wake_op,
                                         int wait_bitset, int wake_bitset) {
    int ready[2], res[2];
    if (sys_pipe(ready) != 0 || sys_pipe(res) != 0) return 0;
    __atomic_store_n(parent_word, 0, __ATOMIC_SEQ_CST);
    i64 pid = sys_fork();
    if (pid < 0) return 0;
    if (pid == 0) {
        sys_close(ready[1]);
        sys_close(res[0]);
        read_byte(ready[0]);
        struct raw_res kr = wake_until_one(child_word, wake_op, wake_bitset, 2500);
        write_all(res[1], &kr, sizeof(kr));
        sys_exit(0);
    }
    sys_close(ready[0]);
    sys_close(res[1]);
    struct timespec ts = ns_to_ts(3000000000LL);
    write_byte(ready[1], 'R');
    struct raw_res wr = sys_futex(parent_word, wait_op, 0, &ts, NULL, wait_bitset);
    struct raw_res kr = { -1, -1 };
    read_all(res[0], &kr, sizeof(kr));
    wait_child_ok(pid, name);
    sys_close(ready[1]);
    sys_close(res[0]);
    int ok = wr.ret == 0 && wr.err == 0 && kr.ret == 1 && kr.err == 0;
    put_row_result(name, ok);
    put_kv("wait_ret", wr.ret);
    put_kv("wait_err", wr.err);
    put_kv("wake_ret", kr.ret);
    put_kv("wake_err", kr.err);
    put_str("\n");
    return ok;
}

/* Negative case: parent repeatedly wakes parent_word while child waits 150ms. */
static int test_no_wake_case(const char *name, volatile int *parent_word,
                             volatile int *child_word, int wait_op, int wake_op,
                             int wait_bitset, int wake_bitset) {
    int ready[2], done[2];
    if (sys_pipe(ready) != 0 || sys_pipe(done) != 0) return 0;
    i64 fl = sc2(NR_FCNTL, (i64)done[0], F_GETFL);
    if (fl < 0 || sc3(NR_FCNTL, (i64)done[0], F_SETFL, fl | O_NONBLOCK) != 0) return 0;
    __atomic_store_n(parent_word, 0, __ATOMIC_SEQ_CST);
    i64 pid = sys_fork();
    if (pid < 0) return 0;
    if (pid == 0) {
        sys_close(ready[0]);
        sys_close(done[0]);
        struct timespec ts = ns_to_ts(150000000LL);
        write_byte(ready[1], 'R');
        struct raw_res wr = sys_futex(child_word, wait_op, 0, &ts, NULL, wait_bitset);
        write_all(done[1], &wr, sizeof(wr));
        sys_exit(0);
    }
    sys_close(ready[1]);
    sys_close(done[1]);
    read_byte(ready[0]);
    i64 total_woken = 0;
    i64 wake_err = 0;
    i64 deadline = now_ns(CLOCK_MONOTONIC) + 3000000000LL;
    struct raw_res wr = { -1, -1 };
    int got = 0;
    while (now_ns(CLOCK_MONOTONIC) < deadline) {
        struct raw_res kr = sys_futex(parent_word, wake_op, 1, NULL, NULL, wake_bitset);
        if (kr.ret > 0) total_woken += kr.ret;
        if (kr.err != 0) wake_err = kr.err;
        u8 first = 0;
        i64 n = sc3(NR_READ, (i64)done[0], (i64)&first, 1);
        if (n == 1) {
            u8 *p = (u8 *)&wr;
            p[0] = first;
            (void)sc3(NR_FCNTL, (i64)done[0], F_SETFL, fl);
            read_all(done[0], p + 1, sizeof(wr) - 1);
            got = 1;
            break;
        }
        (void)sc0(NR_SCHED_YIELD);
    }
    wait_child_ok(pid, name);
    sys_close(ready[0]);
    sys_close(done[0]);
    int ok = got && wr.ret == -1 && wr.err == ETIMEDOUT && total_woken == 0 && wake_err == 0;
    put_row_result(name, ok);
    put_kv("wait_ret", wr.ret);
    put_kv("wait_err", wr.err);
    put_kv("total_woken", total_woken);
    put_kv("wake_err", wake_err);
    put_str("\n");
    return ok;
}

static int test_file_diff_va(const char *path, int child_waits) {
    const char *name = child_waits ? "file_diff_va_child_wait_parent_wake"
                                   : "file_diff_va_parent_wait_child_wake";
    i64 fd = sc4(NR_OPENAT, AT_FDCWD, (i64)path, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0 || sc2(NR_FTRUNCATE, fd, (i64)(2 * PAGE_SIZE_BYTES)) != 0) {
        put_row_result(name, 0);
        put_kv("setup_errno", fd < 0 ? -fd : 1);
        put_str("\n");
        if (fd >= 0) sys_close((int)fd);
        return 0;
    }
    /* Parent maps file offset 0x1000 (1 page). Word is at file offset 0x1040. */
    i64 map_a_raw = sc6(NR_MMAP, 0, (i64)PAGE_SIZE_BYTES, PROT_READ | PROT_WRITE,
                        MAP_SHARED, fd, (i64)PAGE_SIZE_BYTES);
    sys_close((int)fd);
    if (is_map_err(map_a_raw)) {
        return 0;
    }
    u8 *map_a = (u8 *)map_a_raw;
    volatile int *word_a = (volatile int *)(map_a + WORD_OFF);
    __atomic_store_n(word_a, 0, __ATOMIC_SEQ_CST);

    int ready[2], res[2];
    if (sys_pipe(ready) != 0 || sys_pipe(res) != 0) {
        sys_munmap(map_a, PAGE_SIZE_BYTES);
        return 0;
    }
    i64 pid = sys_fork();
    if (pid < 0) {
        sys_munmap(map_a, PAGE_SIZE_BYTES);
        return 0;
    }
    if (pid == 0) {
        sys_close(ready[child_waits ? 0 : 1]);
        sys_close(res[0]);
        /* Unmap inherited mapping and reopen + map at offset 0 so word_b
         * lives at a different VA and different mapping offset than word_a. */
        sys_munmap(map_a, PAGE_SIZE_BYTES);
        (void)sc6(NR_MMAP, 0, (i64)PAGE_SIZE_BYTES, PROT_READ,
                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        i64 cfd = sc4(NR_OPENAT, AT_FDCWD, (i64)path, O_RDWR | O_CLOEXEC, 0);
        if (cfd < 0) sys_exit(90);
        i64 map_b_raw = sc6(NR_MMAP, 0, (i64)(2 * PAGE_SIZE_BYTES), PROT_READ | PROT_WRITE,
                            MAP_SHARED, cfd, 0);
        sys_close((int)cfd);
        if (is_map_err(map_b_raw)) sys_exit(90);
        u8 *map_b = (u8 *)map_b_raw;
        volatile int *word_b = (volatile int *)(map_b + PAGE_SIZE_BYTES + WORD_OFF);
        if ((u64)word_b == (u64)word_a) sys_exit(93);
        struct raw_res r;
        if (child_waits) {
            struct timespec ts = ns_to_ts(3000000000LL);
            write_byte(ready[1], 'R');
            r = sys_futex(word_b, FUTEX_WAIT, 0, &ts, NULL, 0);
        } else {
            read_byte(ready[0]);
            r = wake_until_one(word_b, FUTEX_WAKE, 0, 2500);
        }
        write_all(res[1], &r, sizeof(r));
        sys_exit(0);
    }
    sys_close(ready[child_waits ? 1 : 0]);
    sys_close(res[1]);
    struct raw_res wr, kr;
    if (child_waits) {
        read_byte(ready[0]);
        kr = wake_until_one(word_a, FUTEX_WAKE, 0, 2500);
        read_all(res[0], &wr, sizeof(wr));
    } else {
        struct timespec ts = ns_to_ts(3000000000LL);
        write_byte(ready[1], 'R');
        wr = sys_futex(word_a, FUTEX_WAIT, 0, &ts, NULL, 0);
        read_all(res[0], &kr, sizeof(kr));
    }
    wait_child_ok(pid, name);
    sys_close(ready[child_waits ? 0 : 1]);
    sys_close(res[0]);
    sys_munmap(map_a, PAGE_SIZE_BYTES);
    int ok = wr.ret == 0 && wr.err == 0 && kr.ret == 1 && kr.err == 0;
    put_row_result(name, ok);
    put_kv("wait_ret", wr.ret);
    put_kv("wait_err", wr.err);
    put_kv("wake_ret", kr.ret);
    put_kv("wake_err", kr.err);
    put_str("\n");
    return ok;
}

static int test_diff_object_same_va(const char *path_a, const char *path_b) {
    i64 fda = sc4(NR_OPENAT, AT_FDCWD, (i64)path_a, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    i64 fdb = sc4(NR_OPENAT, AT_FDCWD, (i64)path_b, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fda < 0 || fdb < 0 || sc2(NR_FTRUNCATE, fda, (i64)PAGE_SIZE_BYTES) != 0 ||
        sc2(NR_FTRUNCATE, fdb, (i64)PAGE_SIZE_BYTES) != 0) {
        put_row_result("diff_object_same_va_no_wake", 0);
        put_str("\n");
        if (fda >= 0) sys_close((int)fda);
        if (fdb >= 0) sys_close((int)fdb);
        return 0;
    }
    i64 map_a_raw = sc6(NR_MMAP, 0, (i64)PAGE_SIZE_BYTES, PROT_READ | PROT_WRITE,
                        MAP_SHARED, fda, 0);
    sys_close((int)fda);
    if (is_map_err(map_a_raw)) {
        sys_close((int)fdb);
        return 0;
    }
    u8 *map_a = (u8 *)map_a_raw;
    volatile int *word = (volatile int *)(map_a + WORD_OFF);
    __atomic_store_n(word, 0, __ATOMIC_SEQ_CST);

    int ready[2], done[2];
    if (sys_pipe(ready) != 0 || sys_pipe(done) != 0) {
        sys_close((int)fdb);
        sys_munmap(map_a, PAGE_SIZE_BYTES);
        return 0;
    }
    i64 fl = sc2(NR_FCNTL, (i64)done[0], F_GETFL);
    if (fl < 0 || sc3(NR_FCNTL, (i64)done[0], F_SETFL, fl | O_NONBLOCK) != 0) {
        sys_close((int)fdb);
        sys_munmap(map_a, PAGE_SIZE_BYTES);
        return 0;
    }
    i64 pid = sys_fork();
    if (pid < 0) {
        sys_close((int)fdb);
        sys_munmap(map_a, PAGE_SIZE_BYTES);
        return 0;
    }
    if (pid == 0) {
        sys_close(ready[0]);
        sys_close(done[0]);
        i64 map_b_raw = sc6(NR_MMAP, (i64)map_a, (i64)PAGE_SIZE_BYTES, PROT_READ | PROT_WRITE,
                            MAP_SHARED | MAP_FIXED, fdb, 0);
        sys_close((int)fdb);
        if (map_b_raw != (i64)map_a) sys_exit(90);
        __atomic_store_n(word, 0, __ATOMIC_SEQ_CST);
        struct timespec ts = ns_to_ts(150000000LL);
        write_byte(ready[1], 'R');
        struct raw_res wr = sys_futex(word, FUTEX_WAIT, 0, &ts, NULL, 0);
        write_all(done[1], &wr, sizeof(wr));
        sys_exit(0);
    }
    sys_close((int)fdb);
    sys_close(ready[1]);
    sys_close(done[1]);
    read_byte(ready[0]);
    i64 total_woken = 0;
    i64 wake_err = 0;
    i64 deadline = now_ns(CLOCK_MONOTONIC) + 3000000000LL;
    struct raw_res wr = { -1, -1 };
    int got = 0;
    while (now_ns(CLOCK_MONOTONIC) < deadline) {
        struct raw_res kr = sys_futex(word, FUTEX_WAKE, 1, NULL, NULL, 0);
        if (kr.ret > 0) total_woken += kr.ret;
        if (kr.err != 0) wake_err = kr.err;
        u8 first = 0;
        i64 n = sc3(NR_READ, (i64)done[0], (i64)&first, 1);
        if (n == 1) {
            u8 *p = (u8 *)&wr;
            p[0] = first;
            (void)sc3(NR_FCNTL, (i64)done[0], F_SETFL, fl);
            read_all(done[0], p + 1, sizeof(wr) - 1);
            got = 1;
            break;
        }
        (void)sc0(NR_SCHED_YIELD);
    }
    wait_child_ok(pid, "diff_object_same_va");
    sys_close(ready[0]);
    sys_close(done[0]);
    sys_munmap(map_a, PAGE_SIZE_BYTES);
    int ok = got && wr.ret == -1 && wr.err == ETIMEDOUT && total_woken == 0 && wake_err == 0;
    put_row_result("diff_object_same_va_no_wake", ok);
    put_kv("wait_ret", wr.ret);
    put_kv("wait_err", wr.err);
    put_kv("total_woken", total_woken);
    put_kv("wake_err", wake_err);
    put_str("\n");
    return ok;
}

static int test_timeout_case(const char *name, volatile int *word, int op, int clk,
                             int abs_timeout, i64 delta_ns) {
    __atomic_store_n(word, 0, __ATOMIC_SEQ_CST);
    struct timespec ts = abs_timeout ? ns_to_ts(now_ns(clk) + delta_ns) : ns_to_ts(delta_ns);
    struct raw_res wr = sys_futex(word, op, 0, &ts, NULL, FUTEX_BITSET_MATCH_ANY);
    int ok = wr.ret == -1 && wr.err == ETIMEDOUT;
    put_row_result(name, ok);
    put_kv("ret", wr.ret);
    put_kv("err", wr.err);
    put_str("\n");
    return ok;
}

static __attribute__((noreturn, used)) void sf_main(void) {
    const char *path_c = "/tmp/shared_futex_c";
    const char *path_p = "/tmp/shared_futex_p";
    const char *path_oa = "/tmp/shared_futex_oa";
    const char *path_ob = "/tmp/shared_futex_ob";

    i64 anon_raw = sc6(NR_MMAP, 0, (i64)PAGE_SIZE_BYTES, PROT_READ | PROT_WRITE,
                       MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (is_map_err(anon_raw)) {
        sys_exit(90);
    }
    u8 *anon = (u8 *)anon_raw;
    volatile int *aw = (volatile int *)(anon + WORD_OFF);
    volatile int *aw2 = (volatile int *)(anon + WORD_OFF + 4);
    __atomic_store_n(aw, 0, __ATOMIC_SEQ_CST);
    __atomic_store_n(aw2, 0, __ATOMIC_SEQ_CST);

    int ok = 1;
    ok &= test_child_waits_parent_wakes("anon_child_wait_parent_wake", aw, aw,
                                        FUTEX_WAIT, FUTEX_WAKE, 0, 0,
                                        CLOCK_MONOTONIC, 0, 0, 0);
    ok &= test_parent_waits_child_wakes("anon_parent_wait_child_wake", aw, aw,
                                        FUTEX_WAIT, FUTEX_WAKE, 0, 0);
    ok &= test_file_diff_va(path_c, 1);
    ok &= test_file_diff_va(path_p, 0);
    ok &= test_no_wake_case("anon_diff_offset_no_wake", aw2, aw,
                            FUTEX_WAIT, FUTEX_WAKE, 0, 0);
    ok &= test_diff_object_same_va(path_oa, path_ob);
    ok &= test_no_wake_case("private_wait_shared_wake_disjoint", aw, aw,
                            FUTEX_WAIT_PRIVATE, FUTEX_WAKE, 0, 0);
    ok &= test_no_wake_case("shared_wait_private_wake_disjoint", aw, aw,
                            FUTEX_WAIT, FUTEX_WAKE_PRIVATE, 0, 0);
    ok &= test_timeout_case("anon_timed_rel_etimedout", aw, FUTEX_WAIT,
                            CLOCK_MONOTONIC, 0, 100000000LL);
    ok &= test_timeout_case("bitset_mono_abs_past_etimedout", aw, FUTEX_WAIT_BITSET,
                            CLOCK_MONOTONIC, 1, -10000000LL);
    ok &= test_child_waits_parent_wakes("bitset_mono_abs_wake", aw, aw,
                                        FUTEX_WAIT_BITSET, FUTEX_WAKE_BITSET,
                                        0x4, 0x4, CLOCK_MONOTONIC, 1, 1, 0x2);
    ok &= test_timeout_case("bitset_real_abs_past_etimedout", aw,
                            FUTEX_WAIT_BITSET | FUTEX_CLOCK_REALTIME,
                            CLOCK_REALTIME, 1, -10000000LL);
    ok &= test_child_waits_parent_wakes("bitset_real_abs_wake", aw, aw,
                                        FUTEX_WAIT_BITSET | FUTEX_CLOCK_REALTIME,
                                        FUTEX_WAKE_BITSET, 0x8, 0x8,
                                        CLOCK_REALTIME, 1, 1, 0x1);

    sys_unlink(path_c);
    sys_unlink(path_p);
    sys_unlink(path_oa);
    sys_unlink(path_ob);
    sys_munmap(anon, PAGE_SIZE_BYTES);
    sys_exit(ok ? 7 : 1);
}

#if defined(__x86_64__)
__asm__(".global _start\n_start:\n\txor %rbp, %rbp\n\tandq $-16, %rsp\n\tcall sf_main\n");
#elif defined(__aarch64__)
__asm__(".global _start\n_start:\n\tmov x29, #0\n\tmov x30, #0\n\tmov x0, sp\n\tand x0, x0, #-16\n\tmov sp, x0\n\tbl sf_main\n");
#endif
