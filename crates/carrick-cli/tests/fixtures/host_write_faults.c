/*
 * Minimal Item 4 repro on origin/main (ca4e3ca57): ONLY the W12 child write
 * into an untouched RW anonymous mmap page inherited across fork() (#3415).
 */
typedef unsigned long u64;
typedef long i64;

#define PAGE 4096UL
#define PROT_READ 1
#define PROT_WRITE 2
#define MAP_PRIVATE 0x02
#define MAP_ANONYMOUS 0x20
#define EINTR 4
#define SIGCHLD 17

#if defined(__aarch64__)
#define NR_CLOSE 57
#define NR_PIPE2 59
#define NR_READ 63
#define NR_WRITE 64
#define NR_EXIT_GROUP 94
#define NR_CLONE 220
#define NR_MMAP 222
#define NR_WAIT4 260

static inline i64 sc6(u64 nr, u64 a0, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5) {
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
static inline i64 sys_fork(void) {
    return sc6(NR_CLONE, SIGCHLD, 0, 0, 0, 0, 0);
}
#else
#error "aarch64 only"
#endif

static inline i64 sys_read(int fd, void *buf, u64 len) {
    return sc6(NR_READ, (u64)(i64)fd, (u64)buf, len, 0, 0, 0);
}
static inline i64 sys_write(int fd, const void *buf, u64 len) {
    return sc6(NR_WRITE, (u64)(i64)fd, (u64)buf, len, 0, 0, 0);
}
static inline i64 sys_close(int fd) {
    return sc6(NR_CLOSE, (u64)(i64)fd, 0, 0, 0, 0, 0);
}
static inline i64 sys_pipe2(int fds[2]) {
    return sc6(NR_PIPE2, (u64)fds, 0, 0, 0, 0, 0);
}
static inline i64 sys_mmap(u64 len, int prot) {
    return sc6(NR_MMAP, 0, len, (u64)prot, MAP_PRIVATE | MAP_ANONYMOUS, (u64)(i64)-1, 0);
}
static inline i64 sys_wait4(i64 pid, int *status) {
    i64 r;
    do {
        r = sc6(NR_WAIT4, (u64)pid, (u64)status, 0, 0, 0, 0);
    } while (r == -EINTR);
    return r;
}
__attribute__((noreturn)) static inline void sys_exit(int code) {
    sc6(NR_EXIT_GROUP, (u64)(i64)code, 0, 0, 0, 0, 0);
    for (;;) {
    }
}
static void puts_fd(int fd, const char *s) {
    u64 n = 0;
    while (s[n]) {
        n++;
    }
    (void)sys_write(fd, s, n);
}
static void fill_bytes(unsigned char *dst, u64 len, unsigned char val) {
    volatile unsigned char *p = dst;
    for (u64 i = 0; i < len; i++) {
        p[i] = val;
    }
}
static void put_i64(int fd, i64 v) {
    char buf[32];
    int i = 0;
    u64 u;
    if (v < 0) {
        buf[i++] = '-';
        u = (u64)(-(v + 1)) + 1;
    } else {
        u = (u64)v;
    }
    char digits[24];
    int d = 0;
    if (u == 0) {
        digits[d++] = '0';
    } else {
        while (u > 0) {
            digits[d++] = (char)('0' + (u % 10));
            u /= 10;
        }
    }
    while (d > 0) {
        buf[i++] = digits[--d];
    }
    (void)sys_write(fd, buf, (u64)i);
}
__attribute__((noreturn)) static void fail(int code, const char *tag, i64 got, i64 want) {
    puts_fd(2, "FAIL ");
    puts_fd(2, tag);
    puts_fd(2, " got=");
    put_i64(2, got);
    puts_fd(2, " want=");
    put_i64(2, want);
    puts_fd(2, "\n");
    sys_exit(code);
}
void _start(void) {
    i64 fu_raw = sys_mmap(PAGE, PROT_READ | PROT_WRITE);
    if (fu_raw < 0 && fu_raw > -4096) {
        fail(33, "mmap_fu", fu_raw, 0);
    }
    unsigned char *fu_buf = (unsigned char *)fu_raw;

    int c2p[2];
    if (sys_pipe2(c2p) != 0) {
        fail(29, "pipe2", -1, 0);
    }
    i64 pid = sys_fork();
    if (pid < 0) {
        fail(30, "fork", pid, 0);
    }
    if (pid == 0) {
        (void)sys_close(c2p[0]);
        /* W12 child write into an untouched RW anonymous mmap page across fork. */
        fill_bytes(fu_buf, 64, 'K');
        unsigned char rch = 'R';
        if (sys_write(c2p[1], &rch, 1) != 1) {
            fail(12, "W12_child_ready", -1, 1);
        }
        sys_exit(0);
    }
    (void)sys_close(c2p[1]);
    unsigned char ch = 0;
    i64 r;
    do {
        r = sys_read(c2p[0], &ch, 1);
    } while (r == -EINTR);
    if (r != 1 || ch != 'R') {
        fail(12, "W12_parent_wait_ready", r == 1 ? (i64)ch : r, 'R');
    }
    int status = -1;
    r = sys_wait4(pid, &status);
    if (r != pid || status != 0) {
        fail(12, "W12_wait4", status, 0);
    }
    puts_fd(1, "HOST_WRITE_FAULTS_OK\n");
    sys_exit(0);
}
