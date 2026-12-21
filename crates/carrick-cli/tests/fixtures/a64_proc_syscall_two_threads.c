// Red-first witness for #4269: /proc/<pid>/task/<tid>/syscall reports the
// blocked syscall number, six arguments, SP, and PC in Linux proc(5) format
// for two live threads on AArch64 (one parked in futex, one parked in pipe read).
//
// No libc: each worker is a raw CLONE_THREAD clone on a static stack.
// Prints `proc_syscall=ok\n` and exits 7 on success.
// Exit codes:
//   91: pipe2 failed
//   92: clone failed
//   93: ready handshake failed
//   94: futex worker syscall file missing, malformed, or mismatched
//   95: pipe worker syscall file missing, malformed, or mismatched
//   96: worker join failed

typedef unsigned long u64;
typedef long i64;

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

#define NR_OPENAT 56
#define NR_CLOSE 57
#define NR_PIPE2 59
#define NR_READ 63
#define NR_WRITE 64
#define NR_EXIT 93
#define NR_EXIT_GROUP 94
#define NR_FUTEX 98
#define NR_CLOCK_GETTIME 113
#define NR_SCHED_YIELD 124
#define NR_GETPID 172
#define NR_GETTID 178
#define NR_CLONE 220

#define AT_FDCWD ((u64)(i64)(-100))
#define O_RDONLY 0
#define CLONE_THREAD_FLAGS 0x250f00UL /* VM|FS|FILES|SIGHAND|THREAD|SYSVSEM|CHILD_CLEARTID */
#define FUTEX_WAIT_PRIVATE 128
#define FUTEX_WAKE_PRIVATE 129
#define CLOCK_MONOTONIC 1

static int ready_pipe[2];
static int wake_pipe[2];
static int futex_word;
static int futex_tidword;
static int pipe_tidword;
static volatile int futex_tid;
static volatile int pipe_tid;
static char pipe_byte;

static unsigned char futex_stack[65536] __attribute__((aligned(16)));
static unsigned char pipe_stack[65536] __attribute__((aligned(16)));

static void write_str(const char *s) {
    u64 len = 0;
    while (s[len]) len++;
    (void)sys3(NR_WRITE, 1, (u64)s, len);
}

static i64 now_ns(void) {
    i64 ts[2];
    if (sys2(NR_CLOCK_GETTIME, CLOCK_MONOTONIC, (u64)ts) != 0) {
        return -1;
    }
    return ts[0] * 1000000000L + ts[1];
}

static char *append_str(char *p, const char *s) {
    while (*s) *p++ = *s++;
    return p;
}

static char *append_dec(char *p, u64 v) {
    char tmp[24];
    int n = 0;
    if (v == 0) {
        *p++ = '0';
        return p;
    }
    while (v != 0) {
        tmp[n++] = (char)('0' + (v % 10));
        v /= 10;
    }
    while (n > 0) *p++ = tmp[--n];
    return p;
}

static void build_proc_path(char *buf, int pid, int tid, const char *file) {
    char *p = buf;
    p = append_str(p, "/proc/");
    p = append_dec(p, (u64)pid);
    p = append_str(p, "/task/");
    p = append_dec(p, (u64)tid);
    p = append_str(p, "/");
    p = append_str(p, file);
    *p = '\0';
}

static i64 read_proc_file(const char *path, char *buf, i64 cap) {
    i64 fd = sys4(NR_OPENAT, AT_FDCWD, (u64)path, O_RDONLY, 0);
    if (fd < 0) return fd;
    i64 n = sys3(NR_READ, (u64)fd, (u64)buf, (u64)(cap - 1));
    (void)sys1(NR_CLOSE, (u64)fd);
    if (n >= 0) buf[n] = '\0';
    return n;
}

static int parse_hex_word(const char **pp, u64 *out) {
    const char *p = *pp;
    if (p[0] != '0' || p[1] != 'x') return 0;
    p += 2;
    if (*p == '\0' || *p == ' ' || *p == '\n') return 0;
    u64 val = 0;
    for (;;) {
        char c = *p;
        u64 digit;
        if (c >= '0' && c <= '9') {
            digit = (u64)(c - '0');
        } else if (c >= 'a' && c <= 'f') {
            digit = (u64)(c - 'a' + 10);
        } else {
            break;
        }
        val = (val << 4) | digit;
        p++;
    }
    *out = val;
    *pp = p;
    return 1;
}

static int parse_syscall_line(const char *buf, u64 *nr_out, u64 words_out[8]) {
    const char *p = buf;
    if (*p < '0' || *p > '9') return 0;
    u64 nr = 0;
    while (*p >= '0' && *p <= '9') {
        nr = nr * 10 + (u64)(*p - '0');
        p++;
    }
    for (int i = 0; i < 8; i++) {
        if (*p++ != ' ') return 0;
        if (!parse_hex_word(&p, &words_out[i])) return 0;
    }
    if (*p != '\n' || p[1] != '\0') return 0;
    *nr_out = nr;
    return 1;
}

static char *append_i64(char *p, i64 v) {
    if (v < 0) {
        *p++ = '-';
        return append_dec(p, (u64)(-v));
    }
    return append_dec(p, (u64)v);
}

static void write_kv_i64(const char *k, i64 v) {
    char buf[64];
    char *p = append_str(buf, k);
    p = append_i64(p, v);
    *p++ = '\n';
    *p = '\0';
    write_str(buf);
}

static void probe_path(const char *label, const char *path) {
    char buf[256];
    i64 fd = sys4(NR_OPENAT, AT_FDCWD, (u64)path, O_RDONLY, 0);
    write_str(label);
    write_str(" ");
    write_str(path);
    write_str(" open=");
    char num[32];
    char *p = append_i64(num, fd);
    *p = '\0';
    write_str(num);
    if (fd >= 0) {
        i64 n = sys3(NR_READ, (u64)fd, (u64)buf, (u64)(sizeof(buf) - 1));
        (void)sys1(NR_CLOSE, (u64)fd);
        write_str(" read=");
        p = append_i64(num, n);
        *p = '\0';
        write_str(num);
        if (n > 0) {
            buf[n] = '\0';
            write_str(" body=");
            write_str(buf);
            if (buf[n - 1] != '\n') write_str("\n");
            return;
        }
    }
    write_str("\n");
}

static int wait_blocked_syscall(
    int pid,
    int tid,
    u64 want_nr,
    u64 want_a0,
    u64 want_a1,
    u64 want_a2,
    const char *label,
    char *last_buf
) {
    char stat_path[96];
    char syscall_path[96];
    build_proc_path(stat_path, pid, tid, "stat");
    build_proc_path(syscall_path, pid, tid, "syscall");
    i64 deadline = now_ns() + 2000000000L;
    char last_stat[256];
    i64 last_sn = 0;
    i64 last_n = 0;
    last_stat[0] = '\0';
    last_buf[0] = '\0';
    while (now_ns() < deadline) {
        last_sn = read_proc_file(stat_path, last_stat, (i64)sizeof(last_stat));
        if (last_sn > 0) {
            const char *rp = 0;
            for (i64 i = 0; i < last_sn; i++) {
                if (last_stat[i] == ')') rp = &last_stat[i];
            }
            if (rp && rp[1] == ' ' && rp[2] == 'S') {
                last_n = read_proc_file(syscall_path, last_buf, 192);
                if (last_n < 0) {
                    write_str(label);
                    write_str(" open/read failed\n");
                    return 0;
                }
                u64 nr = 0;
                u64 words[8] = {0};
                if (parse_syscall_line(last_buf, &nr, words)) {
                    if (nr == want_nr &&
                        words[0] == want_a0 &&
                        words[1] == want_a1 &&
                        words[2] == want_a2 &&
                        words[6] != 0 &&
                        words[7] != 0) {
                        return 1;
                    }
                }
            }
        }
        (void)sys1(NR_SCHED_YIELD, 0);
    }
    write_str(label);
    write_str(" last_stat=");
    write_str(last_stat[0] ? last_stat : "(empty)\n");
    write_str(label);
    write_str(" last=");
    write_str(last_buf);
    if (last_buf[0] == '\0') write_str("(empty)\n");
    write_kv_i64("diag_pid=", pid);
    write_kv_i64("diag_tid=", tid);
    write_kv_i64("diag_last_sn=", last_sn);
    write_kv_i64("diag_last_n=", last_n);
    probe_path("diag_stat", stat_path);
    probe_path("diag_sys", syscall_path);
    char alt[96];
    char *p = append_str(alt, "/proc/self/task/");
    p = append_dec(p, (u64)tid);
    p = append_str(p, "/syscall");
    *p = '\0';
    probe_path("diag_self_task_sys", alt);
    p = append_str(alt, "/proc/");
    p = append_dec(p, (u64)pid);
    p = append_str(p, "/stat");
    *p = '\0';
    probe_path("diag_pid_stat", alt);
    p = append_str(alt, "/proc/");
    p = append_dec(p, (u64)tid);
    p = append_str(p, "/syscall");
    *p = '\0';
    probe_path("diag_tid_sys", alt);
    probe_path("diag_self_sys", "/proc/self/syscall");
    return 0;
}

static __attribute__((noreturn, used)) void futex_worker_entry(void) {
    __atomic_store_n(&futex_tid, (int)sys1(NR_GETTID, 0), __ATOMIC_RELEASE);
    char b = 'F';
    (void)sys3(NR_WRITE, (u64)ready_pipe[1], (u64)&b, 1);
    (void)sys6(NR_FUTEX, (u64)&futex_word, FUTEX_WAIT_PRIVATE, 0, 0, 0, 0);
    (void)sys1(NR_EXIT, 0);
    __builtin_unreachable();
}

static __attribute__((noreturn, used)) void pipe_worker_entry(void) {
    __atomic_store_n(&pipe_tid, (int)sys1(NR_GETTID, 0), __ATOMIC_RELEASE);
    char b = 'P';
    (void)sys3(NR_WRITE, (u64)ready_pipe[1], (u64)&b, 1);
    (void)sys3(NR_READ, (u64)wake_pipe[0], (u64)&pipe_byte, 1);
    (void)sys1(NR_EXIT, 0);
    __builtin_unreachable();
}

static i64 spawn_futex_worker(void) {
    register u64 x0 __asm__("x0") = CLONE_THREAD_FLAGS;
    register u64 x1 __asm__("x1") = (u64)(futex_stack + sizeof(futex_stack));
    register u64 x2 __asm__("x2") = 0;
    register u64 x3 __asm__("x3") = 0;
    register u64 x4 __asm__("x4") = (u64)&futex_tidword;
    register u64 x8 __asm__("x8") = NR_CLONE;
    __asm__ volatile(
        "svc #0\n"
        "cbnz x0, 1f\n"
        "bl futex_worker_entry\n"
        "1:\n"
        : "+r"(x0)
        : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x8)
        : "memory", "x30");
    return (i64)x0;
}

static i64 spawn_pipe_worker(void) {
    register u64 x0 __asm__("x0") = CLONE_THREAD_FLAGS;
    register u64 x1 __asm__("x1") = (u64)(pipe_stack + sizeof(pipe_stack));
    register u64 x2 __asm__("x2") = 0;
    register u64 x3 __asm__("x3") = 0;
    register u64 x4 __asm__("x4") = (u64)&pipe_tidword;
    register u64 x8 __asm__("x8") = NR_CLONE;
    __asm__ volatile(
        "svc #0\n"
        "cbnz x0, 1f\n"
        "bl pipe_worker_entry\n"
        "1:\n"
        : "+r"(x0)
        : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x8)
        : "memory", "x30");
    return (i64)x0;
}

static int join_tid(int *ctid) {
    i64 deadline = now_ns() + 2000000000L;
    i64 tick[2] = {0, 100000000L};
    for (;;) {
        int val = __atomic_load_n(ctid, __ATOMIC_ACQUIRE);
        if (val == 0) return 1;
        if (now_ns() >= deadline) return 0;
        (void)sys6(NR_FUTEX, (u64)ctid, FUTEX_WAIT_PRIVATE, (u64)val, (u64)tick, 0, 0);
    }
}

void _start(void) {
    if (sys2(NR_PIPE2, (u64)ready_pipe, 0) != 0 ||
        sys2(NR_PIPE2, (u64)wake_pipe, 0) != 0) {
        (void)sys1(NR_EXIT_GROUP, 91);
    }
    if (spawn_futex_worker() < 0 || spawn_pipe_worker() < 0) {
        (void)sys1(NR_EXIT_GROUP, 92);
    }
    char ready[2];
    for (int i = 0; i < 2; i++) {
        if (sys3(NR_READ, (u64)ready_pipe[0], (u64)&ready[i], 1) != 1) {
            (void)sys1(NR_EXIT_GROUP, 93);
        }
    }
    int pid = (int)sys1(NR_GETPID, 0);
    int ftid = __atomic_load_n(&futex_tid, __ATOMIC_ACQUIRE);
    int ptid = __atomic_load_n(&pipe_tid, __ATOMIC_ACQUIRE);
    char last[192];
    if (!wait_blocked_syscall(
            pid,
            ftid,
            NR_FUTEX,
            (u64)&futex_word,
            FUTEX_WAIT_PRIVATE,
            0,
            "futex_syscall:",
            last)) {
        (void)sys1(NR_EXIT_GROUP, 94);
    }
    if (!wait_blocked_syscall(
            pid,
            ptid,
            NR_READ,
            (u64)wake_pipe[0],
            (u64)&pipe_byte,
            1,
            "pipe_syscall:",
            last)) {
        (void)sys1(NR_EXIT_GROUP, 95);
    }

    __atomic_store_n(&futex_word, 1, __ATOMIC_RELEASE);
    (void)sys6(NR_FUTEX, (u64)&futex_word, FUTEX_WAKE_PRIVATE, 1, 0, 0, 0);
    char wake = 'W';
    (void)sys3(NR_WRITE, (u64)wake_pipe[1], (u64)&wake, 1);

    if (!join_tid(&futex_tidword) || !join_tid(&pipe_tidword)) {
        (void)sys1(NR_EXIT_GROUP, 96);
    }
    write_str("proc_syscall=ok\n");
    (void)sys1(NR_EXIT_GROUP, 7);
}
