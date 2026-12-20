// Red-first witness for #4269: /proc/<pid>/task/<tid>/syscall reports the
// blocked syscall number, six arguments, SP, and PC in Linux proc(5) format
// for two live threads (one parked in futex, one parked in pipe read).
//
// No libc: each worker is a raw CLONE_THREAD clone on a mapped stack.
// Prints `proc_syscall=ok\n` and exits 7 on success.
// Exit codes:
//   91: pipe creation failed
//   92: mmap or clone failed
//   93: ready handshake failed
//   94: futex worker syscall file missing, malformed, or mismatched
//   95: pipe worker syscall file missing, malformed, or mismatched
//   96: worker join failed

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

// rdi: clone flags; rsi: top of new stack holding (arg, fn); rdx: ctid ptr.
long thread_spawn_ctid(long flags, void *stack, int *ctid);
__asm__(".globl thread_spawn_ctid\n"
        "thread_spawn_ctid:\n"
        " mov $56,%eax\n"
        " mov %rdx,%r10\n"
        " xor %edx,%edx\n"
        " xor %r8d,%r8d\n"
        " syscall\n"
        " test %rax,%rax\n"
        " jnz 1f\n"
        " pop %rdi\n"
        " pop %rax\n"
        " call *%rax\n"
        " mov $60,%eax\n"
        " xor %edi,%edi\n"
        " syscall\n"
        "1: ret\n");

#define NR_READ 0
#define NR_WRITE 1
#define NR_CLOSE 3
#define NR_MMAP 9
#define NR_SCHED_YIELD 24
#define NR_GETPID 39
#define NR_GETTID 186
#define NR_FUTEX 202
#define NR_CLOCK_GETTIME 228
#define NR_EXIT_GROUP 231
#define NR_OPENAT 257
#define NR_PIPE2 293

#define AT_FDCWD (-100)
#define O_RDONLY 0
#define CLONE_THREAD_FLAGS 0x250f00L /* VM|FS|FILES|SIGHAND|THREAD|SYSVSEM|CHILD_CLEARTID */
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

static void write_str(const char *s) {
    long len = 0;
    while (s[len]) len++;
    sc(NR_WRITE, 1, (long)s, len, 0, 0, 0);
}

static long now_ns(void) {
    long ts[2];
    if (sc(NR_CLOCK_GETTIME, CLOCK_MONOTONIC, (long)ts, 0, 0, 0, 0) != 0) {
        return -1;
    }
    return ts[0] * 1000000000L + ts[1];
}

static char *append_str(char *p, const char *s) {
    while (*s) *p++ = *s++;
    return p;
}

static char *append_dec(char *p, unsigned long v) {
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
    p = append_dec(p, (unsigned long)pid);
    p = append_str(p, "/task/");
    p = append_dec(p, (unsigned long)tid);
    p = append_str(p, "/");
    p = append_str(p, file);
    *p = '\0';
}

static long read_proc_file(const char *path, char *buf, long cap) {
    long fd = sc(NR_OPENAT, AT_FDCWD, (long)path, O_RDONLY, 0, 0, 0);
    if (fd < 0) return fd;
    long n = sc(NR_READ, fd, (long)buf, cap - 1, 0, 0, 0);
    sc(NR_CLOSE, fd, 0, 0, 0, 0, 0);
    if (n >= 0) buf[n] = '\0';
    return n;
}

static int parse_hex_word(const char **pp, unsigned long *out) {
    const char *p = *pp;
    if (p[0] != '0' || p[1] != 'x') return 0;
    p += 2;
    if (*p == '\0' || *p == ' ' || *p == '\n') return 0;
    unsigned long val = 0;
    for (;;) {
        char c = *p;
        unsigned long digit;
        if (c >= '0' && c <= '9') {
            digit = (unsigned long)(c - '0');
        } else if (c >= 'a' && c <= 'f') {
            digit = (unsigned long)(c - 'a' + 10);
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

static int parse_syscall_line(const char *buf, unsigned long *nr_out, unsigned long words_out[8]) {
    const char *p = buf;
    if (*p < '0' || *p > '9') return 0;
    unsigned long nr = 0;
    while (*p >= '0' && *p <= '9') {
        nr = nr * 10 + (unsigned long)(*p - '0');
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

static void write_err(const char *label, const char *what, long rv) {
    char tmp[32];
    char *p = tmp;
    if (rv < 0) {
        *p++ = '-';
        p = append_dec(p, (unsigned long)(-rv));
    } else {
        p = append_dec(p, (unsigned long)rv);
    }
    *p++ = '\n';
    *p = '\0';
    write_str(label);
    write_str(" ");
    write_str(what);
    write_str("=");
    write_str(tmp);
}

static int wait_blocked_syscall(
    int pid,
    int tid,
    unsigned long want_nr,
    unsigned long want_a0,
    unsigned long want_a1,
    unsigned long want_a2,
    const char *label,
    char *last_buf
) {
    char stat_path[96];
    char syscall_path[96];
    build_proc_path(stat_path, pid, tid, "stat");
    build_proc_path(syscall_path, pid, tid, "syscall");
    long deadline = now_ns() + 2000000000L;
    char last_stat[256];
    long last_sn = 0;
    long last_n = 0;
    last_stat[0] = '\0';
    last_buf[0] = '\0';
    while (now_ns() < deadline) {
        last_sn = read_proc_file(stat_path, last_stat, (long)sizeof(last_stat));
        if (last_sn > 0) {
            const char *rp = 0;
            for (long i = 0; i < last_sn; i++) {
                if (last_stat[i] == ')') rp = &last_stat[i];
            }
            if (rp && rp[1] == ' ' && rp[2] == 'S') {
                last_n = read_proc_file(syscall_path, last_buf, 192);
                if (last_n < 0) {
                    write_err(label, "syscall_rv", last_n);
                    return 0;
                }
                unsigned long nr = 0;
                unsigned long words[8] = {0};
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
        sc(NR_SCHED_YIELD, 0, 0, 0, 0, 0, 0);
    }
    write_err(label, "stat_rv", last_sn);
    write_str(label);
    write_str(" stat_path=");
    write_str(stat_path);
    write_str("\n");
    write_str(label);
    write_str(" last_stat=");
    write_str(last_stat[0] ? last_stat : "(empty)\n");
    last_n = read_proc_file(syscall_path, last_buf, 192);
    write_err(label, "syscall_rv", last_n);
    write_str(label);
    write_str(" last=");
    write_str(last_buf[0] ? last_buf : "(empty)\n");
    return 0;
}

static void futex_worker(void *unused) {
    (void)unused;
    __atomic_store_n(&futex_tid, (int)sc(NR_GETTID, 0, 0, 0, 0, 0, 0), __ATOMIC_RELEASE);
    char b = 'F';
    sc(NR_WRITE, ready_pipe[1], (long)&b, 1, 0, 0, 0);
    sc(NR_FUTEX, (long)&futex_word, FUTEX_WAIT_PRIVATE, 0, 0, 0, 0);
}

static void pipe_worker(void *unused) {
    (void)unused;
    __atomic_store_n(&pipe_tid, (int)sc(NR_GETTID, 0, 0, 0, 0, 0, 0), __ATOMIC_RELEASE);
    char b = 'P';
    sc(NR_WRITE, ready_pipe[1], (long)&b, 1, 0, 0, 0);
    sc(NR_READ, wake_pipe[0], (long)&pipe_byte, 1, 0, 0, 0);
}

static long spawn_worker(void (*entry)(void *), int *ctid) {
    long stack = sc(NR_MMAP, 0, 65536, 3, 0x22, -1, 0);
    if (stack < 0 && stack > -4096) return -1;
    long *top = (long *)(stack + 65536) - 2;
    top[0] = 0;
    top[1] = (long)entry;
    return thread_spawn_ctid(CLONE_THREAD_FLAGS, top, ctid);
}

static int join_tid(int *ctid) {
    long deadline = now_ns() + 2000000000L;
    long tick[2] = {0, 100000000L};
    for (;;) {
        int val = __atomic_load_n(ctid, __ATOMIC_ACQUIRE);
        if (val == 0) return 1;
        if (now_ns() >= deadline) return 0;
        sc(NR_FUTEX, (long)ctid, FUTEX_WAIT_PRIVATE, val, (long)tick, 0, 0);
    }
}

void start_c(long *sp) {
    (void)sp;
    if (sc(NR_PIPE2, (long)ready_pipe, 0, 0, 0, 0, 0) != 0 ||
        sc(NR_PIPE2, (long)wake_pipe, 0, 0, 0, 0, 0) != 0) {
        sc(NR_EXIT_GROUP, 91, 0, 0, 0, 0, 0);
    }
    if (spawn_worker(futex_worker, &futex_tidword) < 0 ||
        spawn_worker(pipe_worker, &pipe_tidword) < 0) {
        sc(NR_EXIT_GROUP, 92, 0, 0, 0, 0, 0);
    }
    char ready[2];
    for (int i = 0; i < 2; i++) {
        if (sc(NR_READ, ready_pipe[0], (long)&ready[i], 1, 0, 0, 0) != 1) {
            sc(NR_EXIT_GROUP, 93, 0, 0, 0, 0, 0);
        }
    }
    int pid = (int)sc(NR_GETPID, 0, 0, 0, 0, 0, 0);
    int ftid = __atomic_load_n(&futex_tid, __ATOMIC_ACQUIRE);
    int ptid = __atomic_load_n(&pipe_tid, __ATOMIC_ACQUIRE);
    char last[192];
    if (!wait_blocked_syscall(
            pid,
            ftid,
            NR_FUTEX,
            (unsigned long)&futex_word,
            FUTEX_WAIT_PRIVATE,
            0,
            "futex_syscall:",
            last)) {
        sc(NR_EXIT_GROUP, 94, 0, 0, 0, 0, 0);
    }
    if (!wait_blocked_syscall(
            pid,
            ptid,
            NR_READ,
            (unsigned long)wake_pipe[0],
            (unsigned long)&pipe_byte,
            1,
            "pipe_syscall:",
            last)) {
        sc(NR_EXIT_GROUP, 95, 0, 0, 0, 0, 0);
    }

    __atomic_store_n(&futex_word, 1, __ATOMIC_RELEASE);
    sc(NR_FUTEX, (long)&futex_word, FUTEX_WAKE_PRIVATE, 1, 0, 0, 0);
    char wake = 'W';
    sc(NR_WRITE, wake_pipe[1], (long)&wake, 1, 0, 0, 0);

    if (!join_tid(&futex_tidword) || !join_tid(&pipe_tidword)) {
        sc(NR_EXIT_GROUP, 96, 0, 0, 0, 0, 0);
    }
    write_str("proc_syscall=ok\n");
    sc(NR_EXIT_GROUP, 7, 0, 0, 0, 0, 0);
}

__asm__(".globl _start\n_start:\n mov %rsp,%rdi\n and $-16,%rsp\n call start_c\n hlt\n");
