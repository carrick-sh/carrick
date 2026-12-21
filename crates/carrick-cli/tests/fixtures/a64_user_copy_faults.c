/*
 * Production ARM64 guarded user-copy fault-path witness (#4189, #4271).
 *
 * Exercises both the bulk page-run path (AT S1E0{R,W} + PAN=0 LDP/STP,
 * chunk > 16 bytes) and the small LDTR/STTR path (chunk <= 16 bytes),
 * covering both page orders (fault on page 1 and on page 2), unaligned
 * starts/lengths, and both unmapped and PROT_NONE / PROT_READ pages:
 *
 *   W1-W8: pipe write() — [RW(4096)][unmapped|PROT_NONE(64|8)] returns exact
 *          short count 4096 with first page bytes intact; 1st-page faults
 *          (aligned & unaligned +3, bulk 32 & small 8) return -EFAULT; valid
 *          unaligned bulk (33) and small (7) writes still succeed after EFAULT.
 *   F1-F5: regular file write() — unaligned [RW(4093)][unmap|PROT_NONE(64)],
 *          [RW(19)][unmap|PROT_NONE(33)], and [RW(8)][unmap|PROT_NONE(8)] return
 *          exact short counts with first page bytes written; 1st-page faults
 *          (aligned & unaligned +3, bulk 32 & small 8) return -EFAULT leaving
 *          file size 0.
 *   R1-R5: pipe read() — 1st-page PROT_READ (aligned & unaligned +3, bulk 32
 *          & small 8) and unmapped/PROT_NONE return -EFAULT; [RW(4096)][RO(64)]
 *          returns exact short count 4096 with first page bytes intact and
 *          the remaining 104 bytes readable afterwards (unaligned 33 + 7 + 64).
 *   S1-S4: signal frame delivery/return on 8 KiB sigaltstack (>= 5120 arm64
 *          MINSIGSTKSZ, 4,720-byte RtSigframe crosses the page boundary):
 *          - S1: valid control (handler runs and rt_sigreturn exits 0).
 *          - S2: lower page unmapped (copy_to_user page 1 fault -> SIGSEGV).
 *          - S3: upper page PROT_NONE (copy_to_user page 2 fault -> SIGSEGV).
 *          - S4: handler mprotects upper page PROT_NONE before rt_sigreturn
 *                (copy_from_user page 2 fault -> SIGSEGV; kills a mutant that
 *                drops the page-boundary AT S1E0R re-probe because ARM
 *                PROT_NONE leaves remain AP_PRIV_RO, readable by EL1 LDP).
 *
 * Expected stdout: "UCF_OK\n", exit status 42 (matches native arm64 Linux).
 * On failure, writes a short diagnostic tag to stderr and exits non-zero.
 * Uses /tmp/a64_user_copy_faults.bin (removed before exiting).
 */

typedef unsigned long u64;
typedef long i64;
typedef unsigned int u32;
typedef unsigned char u8;

#define PAGE_SIZE 4096UL

#define NR_UNLINKAT 35
#define NR_FTRUNCATE 46
#define NR_OPENAT 56
#define NR_CLOSE 57
#define NR_PIPE2 59
#define NR_LSEEK 62
#define NR_READ 63
#define NR_WRITE 64
#define NR_EXIT_GROUP 94
#define NR_TGKILL 131
#define NR_SIGALTSTACK 132
#define NR_RT_SIGACTION 134
#define NR_GETPID 172
#define NR_GETTID 178
#define NR_MUNMAP 215
#define NR_CLONE 220
#define NR_MMAP 222
#define NR_MPROTECT 226
#define NR_WAIT4 260

#define AT_FDCWD ((u64)-100)
#define O_RDWR 2UL
#define O_CREAT 0x40UL
#define O_TRUNC 0x200UL
#define O_NONBLOCK 0x800UL

#define PROT_NONE 0UL
#define PROT_READ 1UL
#define PROT_WRITE 2UL
#define MAP_PRIVATE 2UL
#define MAP_ANONYMOUS 0x20UL

#define SEEK_SET 0UL
#define SEEK_END 2UL

#define EAGAIN 11
#define EFAULT 14

#define SIGUSR1 10
#define SIGSEGV 11
#define SIGCHLD 17

#define SA_SIGINFO 0x4UL
#define SA_RESTORER 0x04000000UL
#define SA_ONSTACK 0x08000000UL

struct kernel_sigaction {
    u64 sa_handler;
    u64 sa_flags;
    u64 sa_restorer;
    u64 sa_mask;
};

struct kernel_stack_t {
    void *ss_sp;
    int ss_flags;
    int _pad;
    u64 ss_size;
};

static inline i64 sys0(u64 nr) {
    register u64 x8 __asm__("x8") = nr;
    register i64 x0 __asm__("x0");
    __asm__ volatile("svc #0" : "=r"(x0) : "r"(x8) : "memory");
    return x0;
}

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

static inline i64 sys5(u64 nr, u64 a0, u64 a1, u64 a2, u64 a3, u64 a4) {
    register u64 x8 __asm__("x8") = nr;
    register i64 x0 __asm__("x0") = (i64)a0;
    register u64 x1 __asm__("x1") = a1;
    register u64 x2 __asm__("x2") = a2;
    register u64 x3 __asm__("x3") = a3;
    register u64 x4 __asm__("x4") = a4;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x8)
                     : "memory");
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

static __attribute__((noreturn)) void die(u64 code) {
    sys1(NR_EXIT_GROUP, code);
    for (;;) {
        __asm__ volatile("brk #0");
    }
}

static u64 str_len(const char *s) {
    u64 n = 0;
    while (s[n] != '\0') {
        n++;
    }
    return n;
}

static void write_stderr(const char *s) {
    sys3(NR_WRITE, 2, (u64)s, str_len(s));
}

static void write_i64_stderr(i64 val) {
    char buf[32];
    int i = 0;
    u64 mag;
    if (val < 0) {
        write_stderr("-");
        mag = (u64)(-(val + 1)) + 1UL;
    } else {
        mag = (u64)val;
    }
    if (mag == 0) {
        write_stderr("0");
        return;
    }
    while (mag != 0) {
        buf[i++] = (char)('0' + (mag % 10UL));
        mag /= 10UL;
    }
    char out[32];
    for (int j = 0; j < i; j++) {
        out[j] = buf[i - 1 - j];
    }
    sys3(NR_WRITE, 2, (u64)out, (u64)i);
}

static __attribute__((noreturn)) void fail_val(const char *tag, u64 code, i64 got, i64 want) {
    write_stderr("FAIL ");
    write_stderr(tag);
    write_stderr(" got=");
    write_i64_stderr(got);
    write_stderr(" want=");
    write_i64_stderr(want);
    write_stderr("\n");
    die(code);
}

static void check_eq(const char *tag, u64 code, i64 got, i64 want) {
    if (got != want) {
        fail_val(tag, code, got, want);
    }
}

static u8 pat(u64 i, u8 seed) {
    return (u8)((i * 37UL + seed) & 0xffUL);
}

static void check_bytes(const char *tag, u64 code, const u8 *got, const u8 *want, u64 len) {
    for (u64 i = 0; i < len; i++) {
        if (got[i] != want[i]) {
            fail_val(tag, code, (i64)got[i], (i64)want[i]);
        }
    }
}

static u8 *map_two_pages(void) {
    i64 addr = sys6(NR_MMAP, 0, PAGE_SIZE * 2UL, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS, (u64)-1, 0);
    if (addr < 0) {
        fail_val("mmap", 10, addr, 0);
    }
    return (u8 *)addr;
}

static void assert_pipe_empty(const char *tag, u64 code, int rfd) {
    u8 tmp[16];
    i64 n = sys3(NR_READ, (u64)rfd, (u64)tmp, sizeof(tmp));
    check_eq(tag, code, n, -EAGAIN);
}

static void read_exact_pipe(const char *tag, u64 code, int rfd, u8 *dst, u64 len) {
    u64 got = 0;
    while (got < len) {
        i64 n = sys3(NR_READ, (u64)rfd, (u64)(dst + got), len - got);
        if (n <= 0) {
            fail_val(tag, code, n, (i64)(len - got));
        }
        got += (u64)n;
    }
}

static void check_file_short_write(
    const char *tag,
    u64 code,
    int fd,
    const u8 *src,
    u64 total,
    u64 expected_short,
    u8 *scratch
) {
    check_eq(tag, code, sys2(NR_FTRUNCATE, (u64)fd, 0), 0);
    check_eq(tag, code, sys3(NR_LSEEK, (u64)fd, 0, SEEK_SET), 0);
    i64 n = sys3(NR_WRITE, (u64)fd, (u64)src, total);
    check_eq(tag, code, n, (i64)expected_short);
    check_eq(tag, code, sys3(NR_LSEEK, (u64)fd, 0, SEEK_END), (i64)expected_short);
    check_eq(tag, code, sys3(NR_LSEEK, (u64)fd, 0, SEEK_SET), 0);
    for (u64 i = 0; i < expected_short; i++) {
        scratch[i] = 0xa5;
    }
    i64 rn = sys3(NR_READ, (u64)fd, (u64)scratch, expected_short);
    check_eq(tag, code, rn, (i64)expected_short);
    check_bytes(tag, code, scratch, src, expected_short);
}

static void check_file_efault_write(
    const char *tag,
    u64 code,
    int fd,
    const u8 *src,
    u64 len
) {
    check_eq(tag, code, sys2(NR_FTRUNCATE, (u64)fd, 0), 0);
    check_eq(tag, code, sys3(NR_LSEEK, (u64)fd, 0, SEEK_SET), 0);
    i64 n = sys3(NR_WRITE, (u64)fd, (u64)src, len);
    check_eq(tag, code, n, -EFAULT);
    check_eq(tag, code, sys3(NR_LSEEK, (u64)fd, 0, SEEK_END), 0);
}

extern void sig_restorer(void);
__asm__(
    ".global sig_restorer\n"
    "sig_restorer:\n"
    "  mov x8, #139\n"
    "  svc #0\n"
    "  brk #0\n"
);

static volatile u32 sig_entered = 0;
static volatile u64 protect_target = 0;

static void sig_handler_ok(int sig, void *info, void *uc) {
    (void)info;
    (void)uc;
    if (sig != SIGUSR1) {
        die(79);
    }
    __atomic_store_n(&sig_entered, 1U, __ATOMIC_RELEASE);
}

static void sig_handler_unexpected(int sig, void *info, void *uc) {
    (void)sig;
    (void)info;
    (void)uc;
    die(84);
}

static void sig_handler_protect_upper(int sig, void *info, void *uc) {
    (void)info;
    if (sig != SIGUSR1) {
        die(80);
    }
    u64 target = __atomic_load_n(&protect_target, __ATOMIC_ACQUIRE);
    /* Verify the frame spans into target (ucontext starts on lower page). */
    if ((u64)uc >= target) {
        die(81);
    }
    __atomic_store_n(&sig_entered, 1U, __ATOMIC_RELEASE);
    /*
     * Our own handler stack sits below new_sp on the writable lower page;
     * protecting the upper page leaves the handler runnable while forcing
     * rt_sigreturn's multi-page copy_from_user_guarded to cross from the
     * readable lower page into a PROT_NONE upper page.
     */
    if (sys3(NR_MPROTECT, target, PAGE_SIZE, PROT_NONE) != 0) {
        die(82);
    }
}

static void install_sigusr1(void (*handler)(int, void *, void *)) {
    struct kernel_sigaction act;
    act.sa_handler = (u64)handler;
    act.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_RESTORER;
    act.sa_restorer = (u64)&sig_restorer;
    act.sa_mask = 0;
    check_eq("rt_sigaction", 70, sys4(NR_RT_SIGACTION, SIGUSR1, (u64)&act, 0, 8), 0);
}

static void install_altstack(u8 *ss) {
    struct kernel_stack_t st;
    st.ss_sp = ss;
    st.ss_flags = 0;
    st._pad = 0;
    st.ss_size = PAGE_SIZE * 2UL;
    check_eq("sigaltstack", 71, sys2(NR_SIGALTSTACK, (u64)&st, 0), 0);
}

static void send_self_sigusr1(void) {
    i64 pid = sys0(NR_GETPID);
    i64 tid = sys0(NR_GETTID);
    if (pid <= 0 || tid <= 0) {
        die(72);
    }
    check_eq("tgkill", 73, sys3(NR_TGKILL, (u64)pid, (u64)tid, SIGUSR1), 0);
}

static int run_child_status(const char *tag, u64 code, void (*child_fn)(void)) {
    i64 pid = sys5(NR_CLONE, SIGCHLD, 0, 0, 0, 0);
    if (pid < 0) {
        fail_val(tag, code, pid, 0);
    }
    if (pid == 0) {
        child_fn();
        die(89);
    }
    int status = 0;
    i64 waited = sys4(NR_WAIT4, (u64)pid, (u64)&status, 0, 0);
    check_eq(tag, code, waited, pid);
    return status;
}

static void child_s1_valid_altstack(void) {
    u8 *ss = map_two_pages();
    ss[0] = 1;
    ss[PAGE_SIZE] = 1;
    __atomic_store_n(&sig_entered, 0U, __ATOMIC_RELEASE);
    install_altstack(ss);
    install_sigusr1(sig_handler_ok);
    send_self_sigusr1();
    if (__atomic_load_n(&sig_entered, __ATOMIC_ACQUIRE) != 1U) {
        die(78);
    }
    die(0);
}

static void child_s2_lower_unmapped(void) {
    u8 *ss = map_two_pages();
    ss[0] = 1;
    ss[PAGE_SIZE] = 1;
    check_eq("S2_munmap", 74, sys2(NR_MUNMAP, (u64)ss, PAGE_SIZE), 0);
    install_altstack(ss);
    install_sigusr1(sig_handler_unexpected);
    send_self_sigusr1();
    die(85);
}

static void child_s3_upper_prot_none(void) {
    u8 *ss = map_two_pages();
    ss[0] = 1;
    ss[PAGE_SIZE] = 1;
    check_eq("S3_mprotect", 75, sys3(NR_MPROTECT, (u64)(ss + PAGE_SIZE), PAGE_SIZE, PROT_NONE), 0);
    install_altstack(ss);
    install_sigusr1(sig_handler_unexpected);
    send_self_sigusr1();
    die(86);
}

static void child_s4_sigreturn_upper_prot_none(void) {
    u8 *ss = map_two_pages();
    ss[0] = 1;
    ss[PAGE_SIZE] = 1;
    __atomic_store_n(&sig_entered, 0U, __ATOMIC_RELEASE);
    __atomic_store_n(&protect_target, (u64)(ss + PAGE_SIZE), __ATOMIC_RELEASE);
    install_altstack(ss);
    install_sigusr1(sig_handler_protect_upper);
    send_self_sigusr1();
    /* Reaching here means rt_sigreturn read the PROT_NONE upper page. */
    die(83);
}

void _start(void) {
    u8 *buf_unmap = map_two_pages();
    u8 *buf_pnone = map_two_pages();
    u8 *buf_ro = map_two_pages();
    u8 *scratch = map_two_pages();
    u8 *pipe_src = map_two_pages();

    for (u64 i = 0; i < PAGE_SIZE; i++) {
        buf_unmap[i] = pat(i, 0x11);
        buf_pnone[i] = pat(i, 0x22);
        buf_ro[i] = 0x55;
        buf_ro[PAGE_SIZE + i] = 0x55;
        buf_pnone[PAGE_SIZE + i] = 0xee;
    }
    buf_unmap[PAGE_SIZE] = 0xcc;
    for (u64 i = 0; i < 4200UL; i++) {
        pipe_src[i] = pat(i, 0x5a);
    }

    check_eq("munmap_buf", 11, sys2(NR_MUNMAP, (u64)(buf_unmap + PAGE_SIZE), PAGE_SIZE), 0);
    check_eq("mprotect_pnone", 12,
             sys3(NR_MPROTECT, (u64)(buf_pnone + PAGE_SIZE), PAGE_SIZE, PROT_NONE), 0);
    check_eq("mprotect_ro", 13,
             sys3(NR_MPROTECT, (u64)(buf_ro + PAGE_SIZE), PAGE_SIZE, PROT_READ), 0);

    int pfd[2];
    check_eq("pipe2", 14, sys2(NR_PIPE2, (u64)pfd, O_NONBLOCK), 0);

    /* W1: pipe write [RW(4096)][unmapped(64)] -> 4096, first page intact. */
    check_eq("W1_write", 20, sys3(NR_WRITE, (u64)pfd[1], (u64)buf_unmap, PAGE_SIZE + 64UL),
             (i64)PAGE_SIZE);
    read_exact_pipe("W1_read", 20, pfd[0], scratch, PAGE_SIZE);
    check_bytes("W1_bytes", 20, scratch, buf_unmap, PAGE_SIZE);
    assert_pipe_empty("W1_empty", 20, pfd[0]);

    /* W2: pipe write [RW(4096)][PROT_NONE(64)] -> 4096, first page intact. */
    check_eq("W2_write", 21, sys3(NR_WRITE, (u64)pfd[1], (u64)buf_pnone, PAGE_SIZE + 64UL),
             (i64)PAGE_SIZE);
    read_exact_pipe("W2_read", 21, pfd[0], scratch, PAGE_SIZE);
    check_bytes("W2_bytes", 21, scratch, buf_pnone, PAGE_SIZE);
    assert_pipe_empty("W2_empty", 21, pfd[0]);

    /* W3: pipe write [RW(4096)][unmapped(8)] (2nd chunk <= 16 old path). */
    check_eq("W3_write", 22, sys3(NR_WRITE, (u64)pfd[1], (u64)buf_unmap, PAGE_SIZE + 8UL),
             (i64)PAGE_SIZE);
    read_exact_pipe("W3_read", 22, pfd[0], scratch, PAGE_SIZE);
    check_bytes("W3_bytes", 22, scratch, buf_unmap, PAGE_SIZE);
    assert_pipe_empty("W3_empty", 22, pfd[0]);

    /* W4-W7: pipe write fault on 1st page (unmapped & PROT_NONE, aligned & +3, 32 & 8). */
    check_eq("W4_unmap_32", 23,
             sys3(NR_WRITE, (u64)pfd[1], (u64)(buf_unmap + PAGE_SIZE), 32UL), -EFAULT);
    check_eq("W4_unmap_u32", 23,
             sys3(NR_WRITE, (u64)pfd[1], (u64)(buf_unmap + PAGE_SIZE + 3UL), 32UL), -EFAULT);
    check_eq("W5_unmap_8", 24,
             sys3(NR_WRITE, (u64)pfd[1], (u64)(buf_unmap + PAGE_SIZE), 8UL), -EFAULT);
    check_eq("W5_unmap_u8", 24,
             sys3(NR_WRITE, (u64)pfd[1], (u64)(buf_unmap + PAGE_SIZE + 3UL), 8UL), -EFAULT);
    check_eq("W6_pnone_32", 25,
             sys3(NR_WRITE, (u64)pfd[1], (u64)(buf_pnone + PAGE_SIZE), 32UL), -EFAULT);
    check_eq("W6_pnone_u32", 25,
             sys3(NR_WRITE, (u64)pfd[1], (u64)(buf_pnone + PAGE_SIZE + 3UL), 32UL), -EFAULT);
    check_eq("W7_pnone_8", 26,
             sys3(NR_WRITE, (u64)pfd[1], (u64)(buf_pnone + PAGE_SIZE), 8UL), -EFAULT);
    check_eq("W7_pnone_u8", 26,
             sys3(NR_WRITE, (u64)pfd[1], (u64)(buf_pnone + PAGE_SIZE + 3UL), 8UL), -EFAULT);
    assert_pipe_empty("W7_empty", 26, pfd[0]);

    /* W8: valid unaligned bulk (33) and small (7) writes still work after EFAULTs. */
    check_eq("W8_bulk", 27, sys3(NR_WRITE, (u64)pfd[1], (u64)(buf_unmap + 3UL), 33UL), 33);
    check_eq("W8_small", 27, sys3(NR_WRITE, (u64)pfd[1], (u64)(buf_unmap + 5UL), 7UL), 7);
    read_exact_pipe("W8_read", 27, pfd[0], scratch, 40UL);
    check_bytes("W8_bytes_bulk", 27, scratch, buf_unmap + 3UL, 33UL);
    check_bytes("W8_bytes_small", 27, scratch + 33UL, buf_unmap + 5UL, 7UL);
    assert_pipe_empty("W8_empty", 27, pfd[0]);

    /* F1-F5: regular file write() exact short counts including unaligned crossings. */
    const char *path = "/tmp/a64_user_copy_faults.bin";
    sys3(NR_UNLINKAT, AT_FDCWD, (u64)path, 0);
    i64 fd = sys4(NR_OPENAT, AT_FDCWD, (u64)path, O_CREAT | O_RDWR | O_TRUNC, 0600UL);
    if (fd < 0) {
        fail_val("open_tmp", 30, fd, 0);
    }

    check_file_short_write("F1_unmap_4093", 31, (int)fd, buf_unmap + 3UL, 4093UL + 64UL, 4093UL,
                           scratch);
    check_file_short_write("F2_pnone_4093", 32, (int)fd, buf_pnone + 3UL, 4093UL + 64UL, 4093UL,
                           scratch);
    check_file_short_write("F3_unmap_19", 33, (int)fd, buf_unmap + PAGE_SIZE - 19UL, 19UL + 33UL,
                           19UL, scratch);
    check_file_short_write("F3_pnone_19", 33, (int)fd, buf_pnone + PAGE_SIZE - 19UL, 19UL + 33UL,
                           19UL, scratch);
    check_file_short_write("F4_unmap_8", 34, (int)fd, buf_unmap + PAGE_SIZE - 8UL, 8UL + 8UL,
                           8UL, scratch);
    check_file_short_write("F4_pnone_8", 34, (int)fd, buf_pnone + PAGE_SIZE - 8UL, 8UL + 8UL,
                           8UL, scratch);

    check_file_efault_write("F5_unmap_32", 35, (int)fd, buf_unmap + PAGE_SIZE, 32UL);
    check_file_efault_write("F5_unmap_u32", 35, (int)fd, buf_unmap + PAGE_SIZE + 3UL, 32UL);
    check_file_efault_write("F5_unmap_8", 35, (int)fd, buf_unmap + PAGE_SIZE, 8UL);
    check_file_efault_write("F5_unmap_u8", 35, (int)fd, buf_unmap + PAGE_SIZE + 3UL, 8UL);
    check_file_efault_write("F5_pnone_32", 36, (int)fd, buf_pnone + PAGE_SIZE, 32UL);
    check_file_efault_write("F5_pnone_u32", 36, (int)fd, buf_pnone + PAGE_SIZE + 3UL, 32UL);
    check_file_efault_write("F5_pnone_8", 36, (int)fd, buf_pnone + PAGE_SIZE, 8UL);
    check_file_efault_write("F5_pnone_u8", 36, (int)fd, buf_pnone + PAGE_SIZE + 3UL, 8UL);

    sys1(NR_CLOSE, (u64)fd);
    sys3(NR_UNLINKAT, AT_FDCWD, (u64)path, 0);

    /* R1-R5: pipe read() into RO / unmapped / PROT_NONE pages and [RW][RO]. */
    check_eq("R0_fill", 40, sys3(NR_WRITE, (u64)pfd[1], (u64)pipe_src, 4200UL), 4200);

    check_eq("R1_ro_32", 41, sys3(NR_READ, (u64)pfd[0], (u64)(buf_ro + PAGE_SIZE), 32UL), -EFAULT);
    check_eq("R1_ro_u32", 41,
             sys3(NR_READ, (u64)pfd[0], (u64)(buf_ro + PAGE_SIZE + 3UL), 32UL), -EFAULT);
    check_eq("R2_ro_8", 42, sys3(NR_READ, (u64)pfd[0], (u64)(buf_ro + PAGE_SIZE), 8UL), -EFAULT);
    check_eq("R2_ro_u8", 42,
             sys3(NR_READ, (u64)pfd[0], (u64)(buf_ro + PAGE_SIZE + 3UL), 8UL), -EFAULT);
    check_eq("R3_unmap_32", 43,
             sys3(NR_READ, (u64)pfd[0], (u64)(buf_unmap + PAGE_SIZE), 32UL), -EFAULT);
    check_eq("R3_unmap_8", 43,
             sys3(NR_READ, (u64)pfd[0], (u64)(buf_unmap + PAGE_SIZE), 8UL), -EFAULT);
    check_eq("R3_pnone_32", 44,
             sys3(NR_READ, (u64)pfd[0], (u64)(buf_pnone + PAGE_SIZE), 32UL), -EFAULT);
    check_eq("R3_pnone_8", 44,
             sys3(NR_READ, (u64)pfd[0], (u64)(buf_pnone + PAGE_SIZE), 8UL), -EFAULT);

    /* R4: [RW(4096)][RO(64)] returns 4096 with first page bytes intact. */
    check_eq("R4_rw_ro", 45, sys3(NR_READ, (u64)pfd[0], (u64)buf_ro, PAGE_SIZE + 64UL),
             (i64)PAGE_SIZE);
    check_bytes("R4_bytes", 45, buf_ro, pipe_src, PAGE_SIZE);

    /* R5: remaining 104 bytes stay intact; read unaligned bulk (33), small (7), rest (64). */
    check_eq("R5_u33", 46, sys3(NR_READ, (u64)pfd[0], (u64)(scratch + 3UL), 33UL), 33);
    check_eq("R5_u7", 46, sys3(NR_READ, (u64)pfd[0], (u64)(scratch + 37UL), 7UL), 7);
    check_eq("R5_64", 46, sys3(NR_READ, (u64)pfd[0], (u64)(scratch + 44UL), 64UL), 64);
    check_bytes("R5_b1", 46, scratch + 3UL, pipe_src + PAGE_SIZE, 33UL);
    check_bytes("R5_b2", 46, scratch + 37UL, pipe_src + PAGE_SIZE + 33UL, 7UL);
    check_bytes("R5_b3", 46, scratch + 44UL, pipe_src + PAGE_SIZE + 40UL, 64UL);
    assert_pipe_empty("R5_empty", 46, pfd[0]);

    sys1(NR_CLOSE, (u64)pfd[0]);
    sys1(NR_CLOSE, (u64)pfd[1]);

    /* S1: valid sigaltstack control. */
    int st1 = run_child_status("S1_valid", 50, child_s1_valid_altstack);
    if ((st1 & 0x7f) != 0 || ((st1 >> 8) & 0xff) != 0) {
        fail_val("S1_status", 50, st1, 0);
    }

    /* S2: sigaltstack lower page unmapped -> SIGSEGV (page 1 copy_to_user fault). */
    int st2 = run_child_status("S2_lower_unmap", 51, child_s2_lower_unmapped);
    if ((st2 & 0x7f) != SIGSEGV) {
        fail_val("S2_status", 51, st2, SIGSEGV);
    }

    /* S3: sigaltstack upper page PROT_NONE -> SIGSEGV (page 2 copy_to_user fault). */
    int st3 = run_child_status("S3_upper_pnone", 52, child_s3_upper_prot_none);
    if ((st3 & 0x7f) != SIGSEGV) {
        fail_val("S3_status", 52, st3, SIGSEGV);
    }

    /* S4: rt_sigreturn upper page PROT_NONE -> SIGSEGV (page 2 copy_from_user fault). */
    int st4 = run_child_status("S4_sigret_pnone", 53, child_s4_sigreturn_upper_prot_none);
    if ((st4 & 0x7f) != SIGSEGV) {
        fail_val("S4_status", 53, st4, SIGSEGV);
    }

    const char ok[] = "UCF_OK\n";
    check_eq("final_write", 60, sys3(NR_WRITE, 1, (u64)ok, sizeof(ok) - 1UL), (i64)(sizeof(ok) - 1UL));
    die(42);
}
