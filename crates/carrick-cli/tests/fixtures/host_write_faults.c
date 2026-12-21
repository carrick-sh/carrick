/*
 * Host-forwarded write/read/writev/pwrite partial-fault and fork memory-
 * ownership reuse witness (#4281).
 *
 * Freestanding (-nostdlib -static -no-pie) so the exact same checks run on
 * Linux arm64 (native oracle + soft-a64) and Linux x86_64 (native oracle +
 * KVM).
 *
 * Checks (each failure prints its tag + values and exits with its code):
 *   1  W1_unmap_4093:       write(fd, [RW][munmap]+3, 4093+64) == 4093, exact bytes
 *   2  W1b_short_unmap_4:   write(fd, [RW][munmap]+4092, 4+64) == 4, exact bytes
 *   3  W2_protnone_4093:    write(fd, [RW][PROT_NONE]+3, 4093+64) == 4093, exact bytes
 *   4  W2b_zero_anon_4157:  write(fd, [RW][untouched]+3, 4093+64) == 4157, zeros tail
 *   5  W3_first_unmap:      write(fd, [munmap], 64) == -EFAULT
 *   6  W4_first_protnone:   write(fd, [PROT_NONE], 64) == -EFAULT
 *   7  W5_writev_span_u:    writev(fd, [{[RW][munmap]+3, 4093+64}], 1) == 4093
 *   8  W6_writev_span_p:    writev(fd, [{[RW][PROT_NONE]+3, 4093+64}], 1) == 4093
 *   9  W7_writev_two_u:     writev(fd, [{[RW]+3, 4093}, {[munmap], 64}], 2) == 4093
 *  10  W8_pwrite_unmap:     pwrite64(fd, [RW][munmap]+3, 4093+64, 0) == 4093
 *  11  W9_read_unmap_4093:  read(fd, [RW][munmap]+3, 4093+64) == 4093, offset == 4093
 *  12  W10_fork_reuse:      two live processes; child munmaps page 1, parent writes
 *                           'P' into page 1 + a newly mapped page while both live;
 *                           child write(fd, buf+3, 4093+64) == 4093 with only 'C'
 *  13  W11a_read_untouched: read(fd, untouched RW mmap page, 64) == 64, exact 'D'
 *  14  W11b_read_ro_fault:  read(fd, untouched PROT_READ mmap page, 64) == -EFAULT
 *  15  W12_fork_untouched:  two live processes; parent leaves page untouched across
 *                           fork, child writes 'K', parent write(fd, page, 64) is all 0
 */

typedef unsigned long u64;
typedef long i64;
typedef unsigned int u32;

#define PAGE 4096UL
#define AT_FDCWD ((u64)(i64)-100)
#define O_RDWR 2
#define O_CREAT 0100
#define O_TRUNC 01000
#define PROT_NONE 0
#define PROT_READ 1
#define PROT_WRITE 2
#define MAP_PRIVATE 0x02
#define MAP_ANONYMOUS 0x20
#define SEEK_SET 0
#define SEEK_CUR 1
#define EEXIST 17
#define EFAULT 14
#define EINTR 4
#define SIGCHLD 17

struct iovec {
    void *iov_base;
    u64 iov_len;
};

#if defined(__aarch64__)

#define NR_MKDIRAT 34
#define NR_UNLINKAT 35
#define NR_FTRUNCATE 46
#define NR_OPENAT 56
#define NR_CLOSE 57
#define NR_PIPE2 59
#define NR_LSEEK 62
#define NR_READ 63
#define NR_WRITE 64
#define NR_WRITEV 66
#define NR_PREAD64 67
#define NR_PWRITE64 68
#define NR_EXIT_GROUP 94
#define NR_CLONE 220
#define NR_MUNMAP 215
#define NR_MMAP 222
#define NR_MPROTECT 226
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

static inline i64 sys_mkdir_tmp(void) {
    return sc6(NR_MKDIRAT, AT_FDCWD, (u64)"/tmp", 0777, 0, 0, 0);
}
static inline i64 sys_unlink_path(const char *path) {
    return sc6(NR_UNLINKAT, AT_FDCWD, (u64)path, 0, 0, 0, 0);
}
static inline i64 sys_fork(void) {
    return sc6(NR_CLONE, SIGCHLD, 0, 0, 0, 0, 0);
}

#elif defined(__x86_64__)

#define NR_READ 0
#define NR_WRITE 1
#define NR_CLOSE 3
#define NR_LSEEK 8
#define NR_MMAP 9
#define NR_MPROTECT 10
#define NR_MUNMAP 11
#define NR_PREAD64 17
#define NR_PWRITE64 18
#define NR_WRITEV 20
#define NR_WAIT4 61
#define NR_FTRUNCATE 77
#define NR_MKDIR 83
#define NR_UNLINK 87
#define NR_EXIT_GROUP 231
#define NR_OPENAT 257
#define NR_PIPE2 293
#define NR_FORK 57

static inline i64 sc6(u64 nr, u64 a0, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5) {
    i64 ret;
    register u64 r10 __asm__("r10") = a3;
    register u64 r8 __asm__("r8") = a4;
    register u64 r9 __asm__("r9") = a5;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(nr), "D"(a0), "S"(a1), "d"(a2), "r"(r10), "r"(r8), "r"(r9)
                     : "rcx", "r11", "memory");
    return ret;
}

static inline i64 sys_mkdir_tmp(void) {
    return sc6(NR_MKDIR, (u64)"/tmp", 0777, 0, 0, 0, 0);
}
static inline i64 sys_unlink_path(const char *path) {
    return sc6(NR_UNLINK, (u64)path, 0, 0, 0, 0, 0);
}
static inline i64 sys_fork(void) {
    return sc6(NR_FORK, 0, 0, 0, 0, 0, 0);
}

#else
#error "unsupported architecture"
#endif

static inline i64 sys_read(int fd, void *buf, u64 len) {
    return sc6(NR_READ, (u64)(i64)fd, (u64)buf, len, 0, 0, 0);
}
static inline i64 sys_write(int fd, const void *buf, u64 len) {
    return sc6(NR_WRITE, (u64)(i64)fd, (u64)buf, len, 0, 0, 0);
}
static inline i64 sys_writev(int fd, const struct iovec *iov, u64 cnt) {
    return sc6(NR_WRITEV, (u64)(i64)fd, (u64)iov, cnt, 0, 0, 0);
}
static inline i64 sys_pread(int fd, void *buf, u64 len, i64 off) {
    return sc6(NR_PREAD64, (u64)(i64)fd, (u64)buf, len, (u64)off, 0, 0);
}
static inline i64 sys_pwrite(int fd, const void *buf, u64 len, i64 off) {
    return sc6(NR_PWRITE64, (u64)(i64)fd, (u64)buf, len, (u64)off, 0, 0);
}
static inline i64 sys_open(const char *path, int flags, int mode) {
    return sc6(NR_OPENAT, AT_FDCWD, (u64)path, (u64)flags, (u64)mode, 0, 0);
}
static inline i64 sys_close(int fd) {
    return sc6(NR_CLOSE, (u64)(i64)fd, 0, 0, 0, 0, 0);
}
static inline i64 sys_lseek(int fd, i64 off, int whence) {
    return sc6(NR_LSEEK, (u64)(i64)fd, (u64)off, (u64)whence, 0, 0, 0);
}
static inline i64 sys_ftruncate(int fd, i64 len) {
    return sc6(NR_FTRUNCATE, (u64)(i64)fd, (u64)len, 0, 0, 0, 0);
}
static inline i64 sys_pipe2(int fds[2]) {
    return sc6(NR_PIPE2, (u64)fds, 0, 0, 0, 0, 0);
}
static inline i64 sys_mmap(u64 len, int prot) {
    return sc6(NR_MMAP, 0, len, (u64)prot, MAP_PRIVATE | MAP_ANONYMOUS, (u64)(i64)-1, 0);
}
static inline i64 sys_munmap(void *addr, u64 len) {
    return sc6(NR_MUNMAP, (u64)addr, len, 0, 0, 0, 0);
}
static inline i64 sys_mprotect(void *addr, u64 len, int prot) {
    return sc6(NR_MPROTECT, (u64)addr, len, (u64)prot, 0, 0, 0);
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

static u64 str_len(const char *s) {
    u64 n = 0;
    while (((const volatile char *)s)[n]) {
        n++;
    }
    return n;
}

static void puts_fd(int fd, const char *s) {
    (void)sys_write(fd, s, str_len(s));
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

static void fill_bytes(unsigned char *dst, u64 len, unsigned char val) {
    volatile unsigned char *p = dst;
    for (u64 i = 0; i < len; i++) {
        p[i] = val;
    }
}

static void reset_file(int fd, int code) {
    i64 r = sys_ftruncate(fd, 0);
    if (r != 0) {
        fail(code, "ftruncate", r, 0);
    }
    r = sys_lseek(fd, 0, SEEK_SET);
    if (r != 0) {
        fail(code, "lseek0", r, 0);
    }
}

static void verify_file(int fd, unsigned char *verify, u64 want_len,
                        unsigned char fill, u64 tail_zero_len,
                        int code, const char *tag) {
    i64 got = sys_pread(fd, verify, 4200, 0);
    if (got != (i64)want_len) {
        fail(code, tag, got, (i64)want_len);
    }
    u64 head = want_len - tail_zero_len;
    for (u64 i = 0; i < head; i++) {
        if (verify[i] != fill) {
            fail(code, tag, (i64)verify[i], (i64)fill);
        }
    }
    for (u64 i = head; i < want_len; i++) {
        if (verify[i] != 0) {
            fail(code, tag, (i64)verify[i], 0);
        }
    }
}

static void read_exact_byte(int fd, unsigned char want, int code, const char *tag) {
    unsigned char ch = 0;
    i64 r;
    do {
        r = sys_read(fd, &ch, 1);
    } while (r == -EINTR);
    if (r != 1 || ch != want) {
        fail(code, tag, r == 1 ? (i64)ch : r, (i64)want);
    }
}

static void write_exact_byte(int fd, unsigned char val, int code, const char *tag) {
    i64 r = sys_write(fd, &val, 1);
    if (r != 1) {
        fail(code, tag, r, 1);
    }
}

static void run_main(void) {
    unsigned char verify_buf[4200];
    i64 r = sys_mkdir_tmp();
    if (r != 0 && r != -EEXIST) {
        fail(20, "mkdir_tmp", r, 0);
    }
    (void)sys_unlink_path("/tmp/hwf_main.bin");
    (void)sys_unlink_path("/tmp/hwf_child.bin");
    (void)sys_unlink_path("/tmp/hwf_parent.bin");

    int fd = (int)sys_open("/tmp/hwf_main.bin", O_RDWR | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) {
        fail(21, "open_main", fd, 0);
    }

    /*
     * Map all test regions BEFORE unmapping u+PAGE or protecting p+PAGE,
     * so a bottom-up first-fit mmap allocator cannot hand u+PAGE out to any
     * other region while W1..W9 expect u+PAGE to stay unmapped.
     */
    i64 u_raw = sys_mmap(2 * PAGE, PROT_READ | PROT_WRITE);
    if (u_raw < 0 && u_raw > -4096) {
        fail(22, "mmap_u", u_raw, 0);
    }
    i64 p_raw = sys_mmap(2 * PAGE, PROT_READ | PROT_WRITE);
    if (p_raw < 0 && p_raw > -4096) {
        fail(24, "mmap_p", p_raw, 0);
    }
    i64 z_raw = sys_mmap(2 * PAGE, PROT_READ | PROT_WRITE);
    if (z_raw < 0 && z_raw > -4096) {
        fail(26, "mmap_z", z_raw, 0);
    }
    i64 src_raw = sys_mmap(2 * PAGE, PROT_READ | PROT_WRITE);
    if (src_raw < 0 && src_raw > -4096) {
        fail(27, "mmap_src", src_raw, 0);
    }
    i64 r_raw = sys_mmap(PAGE, PROT_READ | PROT_WRITE);
    if (r_raw < 0 && r_raw > -4096) {
        fail(31, "mmap_r", r_raw, 0);
    }
    i64 ro_raw = sys_mmap(PAGE, PROT_READ | PROT_WRITE);
    if (ro_raw < 0 && ro_raw > -4096) {
        fail(32, "mmap_ro", ro_raw, 0);
    }
    i64 fu_raw = sys_mmap(PAGE, PROT_READ | PROT_WRITE);
    if (fu_raw < 0 && fu_raw > -4096) {
        fail(33, "mmap_fu", fu_raw, 0);
    }

    unsigned char *u = (unsigned char *)u_raw;
    unsigned char *p = (unsigned char *)p_raw;
    unsigned char *z = (unsigned char *)z_raw;
    unsigned char *src = (unsigned char *)src_raw;
    unsigned char *r_buf = (unsigned char *)r_raw;
    unsigned char *ro_buf = (unsigned char *)ro_raw;
    unsigned char *fu_buf = (unsigned char *)fu_raw;
    u64 u_hole = (u64)(u + PAGE);
    if ((u_hole >= (u64)p && u_hole < (u64)p + 2 * PAGE)
        || (u_hole >= (u64)z && u_hole < (u64)z + 2 * PAGE)
        || (u_hole >= (u64)src && u_hole < (u64)src + 2 * PAGE)
        || (u_hole >= (u64)r_buf && u_hole < (u64)r_buf + PAGE)
        || (u_hole >= (u64)ro_buf && u_hole < (u64)ro_buf + PAGE)
        || (u_hole >= (u64)fu_buf && u_hole < (u64)fu_buf + PAGE)) {
        fail(23, "u_hole_overlaps_live", (i64)u_hole, 0);
    }

    fill_bytes(u, PAGE, 'A');
    fill_bytes(u + PAGE, PAGE, 'X');
    r = sys_munmap(u + PAGE, PAGE);
    if (r != 0) {
        fail(23, "munmap_u", r, 0);
    }

    fill_bytes(p, PAGE, 'B');
    fill_bytes(p + PAGE, PAGE, 'Y');
    r = sys_mprotect(p + PAGE, PAGE, PROT_NONE);
    if (r != 0) {
        fail(25, "mprotect_p", r, 0);
    }

    fill_bytes(z, PAGE, 'Z');
    fill_bytes(src, 4157, 'D');

    /* W1: write(fd, [RW][munmap]+3, 4093+64) */
    reset_file(fd, 1);
    r = sys_write(fd, u + 3, 4093 + 64);
    if (r != 4093) {
        fail(1, "W1_unmap_4093", r, 4093);
    }
    verify_file(fd, verify_buf, 4093, 'A', 0, 1, "W1_unmap_4093_bytes");

    /* W1b: <= 4096 byte write crossing RW -> munmap */
    reset_file(fd, 2);
    r = sys_write(fd, u + 4092, 4 + 64);
    if (r != 4) {
        fail(2, "W1b_short_unmap_4", r, 4);
    }
    verify_file(fd, verify_buf, 4, 'A', 0, 2, "W1b_short_unmap_4_bytes");

    /* W2: write(fd, [RW][PROT_NONE]+3, 4093+64) */
    reset_file(fd, 3);
    r = sys_write(fd, p + 3, 4093 + 64);
    if (r != 4093) {
        fail(3, "W2_protnone_4093", r, 4093);
    }
    verify_file(fd, verify_buf, 4093, 'B', 0, 3, "W2_protnone_4093_bytes");

    /* W2b: write(fd, [RW][untouched anon]+3, 4093+64) */
    reset_file(fd, 4);
    r = sys_write(fd, z + 3, 4093 + 64);
    if (r != 4157) {
        i64 sr = sys_lseek(fd, 0, SEEK_SET);
        i64 r11a = sys_read(fd, r_buf, 64);
        i64 mp = sys_mprotect(ro_buf, PAGE, PROT_READ);
        i64 r11b = sys_read(fd, ro_buf, 64);
        puts_fd(2, "DIAG z=");
        put_i64(2, (i64)(u64)z);
        puts_fd(2, " r_buf=");
        put_i64(2, (i64)(u64)r_buf);
        puts_fd(2, " ro_buf=");
        put_i64(2, (i64)(u64)ro_buf);
        puts_fd(2, " sr=");
        put_i64(2, sr);
        puts_fd(2, " r11a=");
        put_i64(2, r11a);
        puts_fd(2, " b0=");
        put_i64(2, (i64)r_buf[0]);
        puts_fd(2, " mp=");
        put_i64(2, mp);
        puts_fd(2, " r11b=");
        put_i64(2, r11b);
        puts_fd(2, "\n");
        fail(4, "W2b_zero_anon_4157", r, 4157);
    }
    verify_file(fd, verify_buf, 4157, 'Z', 64, 4, "W2b_zero_anon_4157_bytes");

    /* W3: first page unmapped */
    r = sys_write(fd, u + PAGE, 64);
    if (r != -EFAULT) {
        fail(5, "W3_first_unmap", r, -EFAULT);
    }

    /* W4: first page PROT_NONE */
    r = sys_write(fd, p + PAGE, 64);
    if (r != -EFAULT) {
        fail(6, "W4_first_protnone", r, -EFAULT);
    }

    /* W5: single spanning writev over [RW][munmap] */
    reset_file(fd, 7);
    struct iovec iov1_u = { u + 3, 4093 + 64 };
    r = sys_writev(fd, &iov1_u, 1);
    if (r != 4093) {
        fail(7, "W5_writev_span_u", r, 4093);
    }
    verify_file(fd, verify_buf, 4093, 'A', 0, 7, "W5_writev_span_u_bytes");

    /* W6: single spanning writev over [RW][PROT_NONE] */
    reset_file(fd, 8);
    struct iovec iov1_p = { p + 3, 4093 + 64 };
    r = sys_writev(fd, &iov1_p, 1);
    if (r != 4093) {
        fail(8, "W6_writev_span_p", r, 4093);
    }
    verify_file(fd, verify_buf, 4093, 'B', 0, 8, "W6_writev_span_p_bytes");

    /* W7: two iovecs [{RW, 4093}, {munmap, 64}] */
    reset_file(fd, 9);
    struct iovec iov2_u[2] = { { u + 3, 4093 }, { u + PAGE, 64 } };
    r = sys_writev(fd, iov2_u, 2);
    if (r != 4093) {
        fail(9, "W7_writev_two_u", r, 4093);
    }
    verify_file(fd, verify_buf, 4093, 'A', 0, 9, "W7_writev_two_u_bytes");

    /* W8: pwrite64(fd, [RW][munmap]+3, 4093+64, 0) */
    reset_file(fd, 10);
    r = sys_pwrite(fd, u + 3, 4093 + 64, 0);
    if (r != 4093) {
        fail(10, "W8_pwrite_unmap", r, 4093);
    }
    verify_file(fd, verify_buf, 4093, 'A', 0, 10, "W8_pwrite_unmap_bytes");

    /* W9: read(fd, [RW][munmap]+3, 4093+64) */
    reset_file(fd, 11);
    r = sys_write(fd, src, 4157);
    if (r != 4157) {
        fail(11, "W9_seed", r, 4157);
    }
    r = sys_lseek(fd, 0, SEEK_SET);
    if (r != 0) {
        fail(11, "W9_seek", r, 0);
    }
    fill_bytes(u, PAGE, 0);
    r = sys_read(fd, u + 3, 4093 + 64);
    if (r != 4093) {
        fail(11, "W9_read_unmap_4093", r, 4093);
    }
    for (u64 i = 0; i < 4093; i++) {
        if (u[3 + i] != 'D') {
            fail(11, "W9_read_bytes", (i64)u[3 + i], 'D');
        }
    }
    r = sys_lseek(fd, 0, SEEK_CUR);
    if (r != 4093) {
        fail(11, "W9_read_offset", r, 4093);
    }

    /* W11a: host read(2) into an untouched, freshly mmap'd RW page */
    r = sys_lseek(fd, 0, SEEK_SET);
    if (r != 0) {
        fail(13, "W11a_seek", r, 0);
    }
    r = sys_read(fd, r_buf, 64);
    if (r != 64) {
        fail(13, "W11a_read_untouched", r, 64);
    }
    for (u64 i = 0; i < 64; i++) {
        if (r_buf[i] != 'D') {
            fail(13, "W11a_read_untouched_bytes", (i64)r_buf[i], 'D');
        }
    }

    /* W11b: host read(2) into an untouched PROT_READ page fails with EFAULT */
    r = sys_mprotect(ro_buf, PAGE, PROT_READ);
    if (r != 0) {
        fail(14, "W11b_mprotect_ro", r, 0);
    }
    r = sys_read(fd, ro_buf, 64);
    if (r != -EFAULT) {
        fail(14, "W11b_read_ro_fault", r, -EFAULT);
    }
    (void)sys_munmap(r_buf, PAGE);
    (void)sys_munmap(ro_buf, PAGE);
    (void)sys_close(fd);
    /* Avoid pre-existing x86 KVM #3194 (forking a live PROT_NONE page). */
    (void)sys_munmap(p, 2 * PAGE);

    /* W10: two live processes, child munmaps page 1 while parent holds/reuses 'P' */
    i64 f_raw = sys_mmap(2 * PAGE, PROT_READ | PROT_WRITE);
    if (f_raw < 0 && f_raw > -4096) {
        fail(28, "mmap_f", f_raw, 0);
    }
    unsigned char *shared_va = (unsigned char *)f_raw;
    fill_bytes(shared_va, PAGE, 'C');
    fill_bytes(shared_va + PAGE, PAGE, 'X');

    int c2p[2], p2c[2];
    if (sys_pipe2(c2p) != 0 || sys_pipe2(p2c) != 0) {
        fail(29, "pipe2", -1, 0);
    }

    i64 pid = sys_fork();
    if (pid < 0) {
        fail(30, "fork", pid, 0);
    }
    if (pid == 0) {
        (void)sys_close(c2p[0]);
        (void)sys_close(p2c[1]);
        r = sys_munmap(shared_va + PAGE, PAGE);
        if (r != 0) {
            fail(12, "W10_child_munmap", r, 0);
        }
        /* W12: child writes 'K' into a page the parent left untouched across fork. */
        fill_bytes(fu_buf, 64, 'K');
        write_exact_byte(c2p[1], 'R', 12, "W10_child_ready");
        read_exact_byte(p2c[0], 'G', 12, "W10_child_go");
        int cfd = (int)sys_open("/tmp/hwf_child.bin", O_RDWR | O_CREAT | O_TRUNC, 0600);
        if (cfd < 0) {
            fail(12, "W10_child_open", cfd, 0);
        }
        r = sys_write(cfd, shared_va + 3, 4093 + 64);
        if (r != 4093) {
            fail(12, "W10_fork_reuse", r, 4093);
        }
        verify_file(cfd, verify_buf, 4093, 'C', 0, 12, "W10_fork_reuse_bytes");
        (void)sys_close(cfd);
        write_exact_byte(c2p[1], 'D', 12, "W10_child_done");
        sys_exit(0);
    }

    (void)sys_close(c2p[1]);
    (void)sys_close(p2c[0]);
    read_exact_byte(c2p[0], 'R', 12, "W10_parent_wait_ready");
    /* W12: while both live, parent's untouched private page must still read all zeros. */
    int pfd = (int)sys_open("/tmp/hwf_parent.bin", O_RDWR | O_CREAT | O_TRUNC, 0600);
    if (pfd < 0) {
        fail(15, "W12_parent_open", pfd, 0);
    }
    r = sys_write(pfd, fu_buf, 64);
    if (r != 64) {
        fail(15, "W12_fork_untouched", r, 64);
    }
    verify_file(pfd, verify_buf, 64, 0, 64, 15, "W12_fork_untouched_bytes");
    (void)sys_close(pfd);
    fill_bytes(shared_va + PAGE, PAGE, 'P');
    i64 reuse_raw = sys_mmap(PAGE, PROT_READ | PROT_WRITE);
    if (reuse_raw < 0 && reuse_raw > -4096) {
        fail(12, "W10_parent_reuse_mmap", reuse_raw, 0);
    }
    fill_bytes((unsigned char *)reuse_raw, PAGE, 'P');
    write_exact_byte(p2c[1], 'G', 12, "W10_parent_go");
    read_exact_byte(c2p[0], 'D', 12, "W10_parent_wait_done");
    for (u64 i = 0; i < PAGE; i++) {
        if (shared_va[PAGE + i] != 'P') {
            fail(12, "W10_parent_intact", (i64)shared_va[PAGE + i], 'P');
        }
    }
    int status = -1;
    r = sys_wait4(pid, &status);
    if (r != pid || status != 0) {
        fail(12, "W10_wait4", status, 0);
    }

    (void)sys_unlink_path("/tmp/hwf_main.bin");
    (void)sys_unlink_path("/tmp/hwf_child.bin");
    (void)sys_unlink_path("/tmp/hwf_parent.bin");
    puts_fd(1, "HOST_WRITE_FAULTS_OK\n");
    sys_exit(0);
}

void _start(void) {
    run_main();
}
