/*
 * Read-only MAP_SHARED file futex conformance witness (#4275 review P0).
 *
 * Freestanding (-nostdlib -static -no-pie), portable across x86_64 and aarch64.
 *
 * Parent opens a regular file O_RDWR and maps it MAP_SHARED | PROT_READ|PROT_WRITE.
 * Child opens the same file O_RDONLY, maps it MAP_SHARED | PROT_READ, and faults
 * the page (observing 0). Parent then stores 1 and calls FUTEX_WAKE(w, 1), and
 * signals the child over a pipe. The child calls FUTEX_WAIT(w, 0, &ts_2s).
 *
 * - Native Linux: child sees the live store 1 and returns -1 with EAGAIN (11).
 * - Carrick with private copied SHARED_READ_ONLY custody: must NEVER block;
 *   either unrouted (-1, ENOSYS = 38) or live-window (-1, EAGAIN = 11).
 *
 * Exits 7 after printing `ro_wait_ret=<r> ro_wait_err=<e>\n`.
 */

typedef long i64;
typedef unsigned long u64;
typedef unsigned char u8;

#define PAGE_SIZE_BYTES 4096UL
#define WORD_OFF 64UL

#define NULL ((void *)0)
#define AT_FDCWD (-100L)
#define O_RDONLY 0L
#define O_RDWR 2L
#define O_CREAT 0100L
#define O_TRUNC 01000L
#define O_CLOEXEC 02000000L
#define PROT_READ 1L
#define PROT_WRITE 2L
#define MAP_SHARED 0x01L
#define SIGCHLD 17L
#define FUTEX_WAIT 0
#define FUTEX_WAKE 1

#if defined(__x86_64__)
enum {
    NR_READ = 0,
    NR_WRITE = 1,
    NR_CLOSE = 3,
    NR_MMAP = 9,
    NR_MUNMAP = 11,
    NR_FTRUNCATE = 77,
    NR_WAIT4 = 61,
    NR_CLONE = 56,
    NR_EXIT_GROUP = 231,
    NR_FUTEX = 202,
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
    NR_FTRUNCATE = 46,
    NR_WAIT4 = 260,
    NR_CLONE = 220,
    NR_EXIT_GROUP = 94,
    NR_FUTEX = 98,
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

struct timespec {
    i64 tv_sec;
    i64 tv_nsec;
};

struct raw_res {
    i64 ret;
    i64 err;
};

static inline struct raw_res to_res(i64 r) {
    struct raw_res out;
    if (r < 0 && r >= -4095) {
        out.ret = -1;
        out.err = -r;
    } else {
        out.ret = r;
        out.err = 0;
    }
    return out;
}

static inline int is_map_err(i64 r) {
    return r < 0 && r >= -4095;
}

static inline __attribute__((noreturn)) void sys_exit(int code) {
    (void)sc6(NR_EXIT_GROUP, code, 0, 0, 0, 0, 0);
    __builtin_unreachable();
}

static void write_all(int fd, const void *buf, u64 len) {
    const u8 *p = (const u8 *)buf;
    u64 off = 0;
    while (off < len) {
        i64 n = sc6(NR_WRITE, fd, (i64)(p + off), (i64)(len - off), 0, 0, 0);
        if (n <= 0) {
            sys_exit(91);
        }
        off += (u64)n;
    }
}

static void read_all(int fd, void *buf, u64 len) {
    u8 *p = (u8 *)buf;
    u64 off = 0;
    while (off < len) {
        i64 n = sc6(NR_READ, fd, (i64)(p + off), (i64)(len - off), 0, 0, 0);
        if (n <= 0) {
            sys_exit(92);
        }
        off += (u64)n;
    }
}

static void put_str(const char *s) {
    u64 n = 0;
    while (s[n]) {
        __asm__ volatile("" : "+r"(n));
        n++;
    }
    write_all(1, s, n);
}

static void put_i64(i64 v) {
    char buf[32];
    int i = 0;
    u64 u;
    if (v < 0) {
        buf[i++] = '-';
        u = (u64)(-(v + 1)) + 1ULL;
    } else {
        u = (u64)v;
    }
    char rev[32];
    int r = 0;
    if (u == 0) {
        rev[r++] = '0';
    } else {
        while (u > 0) {
            rev[r++] = (char)('0' + (u % 10));
            u /= 10;
        }
    }
    while (r > 0) {
        buf[i++] = rev[--r];
    }
    write_all(1, buf, (u64)i);
}

static __attribute__((noreturn, used)) void ro_main(void) {
    const char *path = "/tmp/shared_ro_futex";
    i64 rw_fd = sc6(NR_OPENAT, AT_FDCWD, (i64)path, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0644, 0, 0);
    if (rw_fd < 0) sys_exit(90);
    if (sc6(NR_FTRUNCATE, rw_fd, (i64)PAGE_SIZE_BYTES, 0, 0, 0, 0) != 0) sys_exit(90);
    i64 rw_raw = sc6(NR_MMAP, 0, (i64)PAGE_SIZE_BYTES, PROT_READ | PROT_WRITE, MAP_SHARED, rw_fd, 0);
    if (is_map_err(rw_raw)) sys_exit(90);
    volatile int *rw_word = (volatile int *)((u8 *)rw_raw + WORD_OFF);
    __atomic_store_n(rw_word, 0, __ATOMIC_SEQ_CST);

    int ready[2];
    int go[2];
    int done[2];
    if (sc6(NR_PIPE2, (i64)ready, O_CLOEXEC, 0, 0, 0, 0) != 0) sys_exit(90);
    if (sc6(NR_PIPE2, (i64)go, O_CLOEXEC, 0, 0, 0, 0) != 0) sys_exit(90);
    if (sc6(NR_PIPE2, (i64)done, O_CLOEXEC, 0, 0, 0, 0) != 0) sys_exit(90);

    i64 pid = sys_fork();
    if (pid < 0) sys_exit(90);
    if (pid == 0) {
        (void)sc6(NR_CLOSE, rw_fd, 0, 0, 0, 0, 0);
        (void)sc6(NR_MUNMAP, rw_raw, (i64)PAGE_SIZE_BYTES, 0, 0, 0, 0);
        (void)sc6(NR_CLOSE, ready[0], 0, 0, 0, 0, 0);
        (void)sc6(NR_CLOSE, go[1], 0, 0, 0, 0, 0);
        (void)sc6(NR_CLOSE, done[0], 0, 0, 0, 0, 0);

        i64 ro_fd = sc6(NR_OPENAT, AT_FDCWD, (i64)path, O_RDONLY | O_CLOEXEC, 0, 0, 0);
        if (ro_fd < 0) sys_exit(93);
        i64 ro_raw = sc6(NR_MMAP, 0, (i64)PAGE_SIZE_BYTES, PROT_READ, MAP_SHARED, ro_fd, 0);
        (void)sc6(NR_CLOSE, ro_fd, 0, 0, 0, 0, 0);
        if (is_map_err(ro_raw)) sys_exit(94);
        volatile const int *ro_word = (volatile const int *)((u8 *)ro_raw + WORD_OFF);
        /* Fault the read-only mapping so a copied snapshot freezes word == 0. */
        int seen = __atomic_load_n(ro_word, __ATOMIC_SEQ_CST);
        if (seen != 0) sys_exit(95);

        u8 b = 'R';
        write_all(ready[1], &b, 1);
        read_all(go[0], &b, 1);

        struct timespec ts = { 2, 0 };
        struct raw_res wr = to_res(sc6(NR_FUTEX, (i64)ro_word, FUTEX_WAIT, 0, (i64)&ts, 0, 0));
        write_all(done[1], &wr, sizeof(wr));
        sys_exit(0);
    }

    (void)sc6(NR_CLOSE, ready[1], 0, 0, 0, 0, 0);
    (void)sc6(NR_CLOSE, go[0], 0, 0, 0, 0, 0);
    (void)sc6(NR_CLOSE, done[1], 0, 0, 0, 0, 0);

    u8 b = 0;
    read_all(ready[0], &b, 1);
    __atomic_store_n(rw_word, 1, __ATOMIC_SEQ_CST);
    (void)sc6(NR_FUTEX, (i64)rw_word, FUTEX_WAKE, 1, 0, 0, 0);
    b = 'G';
    write_all(go[1], &b, 1);

    struct raw_res wr = { -1, -1 };
    read_all(done[0], &wr, sizeof(wr));
    int status = -1;
    i64 w = sc6(NR_WAIT4, pid, (i64)&status, 0, 0, 0, 0);
    (void)sc6(NR_CLOSE, ready[0], 0, 0, 0, 0, 0);
    (void)sc6(NR_CLOSE, go[1], 0, 0, 0, 0, 0);
    (void)sc6(NR_CLOSE, done[0], 0, 0, 0, 0, 0);
    (void)sc6(NR_MUNMAP, rw_raw, (i64)PAGE_SIZE_BYTES, 0, 0, 0, 0);
    (void)sc6(NR_CLOSE, rw_fd, 0, 0, 0, 0, 0);
    (void)sc6(NR_UNLINKAT, AT_FDCWD, (i64)path, 0, 0, 0, 0);

    if (w != pid || status != 0) sys_exit(96);
    put_str("ro_wait_ret=");
    put_i64(wr.ret);
    put_str(" ro_wait_err=");
    put_i64(wr.err);
    put_str("\n");
    sys_exit(7);
}

#if defined(__x86_64__)
__asm__(".global _start\n_start:\n\txor %rbp, %rbp\n\tandq $-16, %rsp\n\tcall ro_main\n");
#elif defined(__aarch64__)
__asm__(".global _start\n_start:\n\tmov x29, #0\n\tmov x30, #0\n\tmov x0, sp\n\tand x0, x0, #-16\n\tmov sp, x0\n\tbl ro_main\n");
#endif
