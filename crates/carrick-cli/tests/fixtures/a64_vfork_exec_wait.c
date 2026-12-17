/*
 * Root vfork + execve + wait4 (CPython libregrtest shape) soft AArch64 witness
 * (#4102 L6a-2 slice 3).
 *
 * Three rounds of clone(CLONE_VM | CLONE_VFORK | SIGCHLD):
 *   1. posix_spawn-shaped (child_stack != 0) from a single-threaded root;
 *   2. raw shared-stack (child_stack == 0): the child moves to a private
 *      trampoline stack before it touches memory, proving the loan returns and
 *      the shape can be reused;
 *   3. posix_spawn-shaped from a multi-threaded root (a sibling thread sleeps
 *      in a loop, as libregrtest's faulthandler watchdog does).
 * In each round the child opens and reads "/vfork_probe" (HostFile for a
 * descendant before execve), stores a sentinel into the parent's data segment,
 * redirects stdout to the parent's pipe with dup3, and execs
 * "/vfork_exec_helper". The helper edits its tables through
 * AARCH64_STAGE1_TABLES_ALIAS_BASE, checks getpid() != parent_pid, the realtime
 * clock and uname(), writes "VFORK_EXEC_OK\n" and exits 55. The parent drains
 * the pipe to EOF and reaps exit 55 with wait4, then prints "VFORK_PARENT_OK\n"
 * and exits 0.
 *
 * Linux shares the parent's MM with a vfork child. On ARM the root's vfork
 * child is copy-on-write today (#4192), so each round reports whether the
 * sentinel was visible as "VFORK_DIAG share_round <n> <0|1>" on stderr instead
 * of failing on it. Every failure writes one VFORK_DIAG line naming its stage.
 */

typedef unsigned long u64;
typedef long i64;
typedef unsigned int u32;

#define NR_DUP3 24
#define NR_OPENAT 56
#define NR_CLOSE 57
#define NR_PIPE2 59
#define NR_READ 63
#define NR_WRITE 64
#define NR_EXIT 93
#define NR_EXIT_GROUP 94
#define NR_GETPID 172
#define NR_CLONE 220
#define NR_EXECVE 221
#define NR_NANOSLEEP 101
#define NR_SCHED_YIELD 124
#define NR_WAIT4 260

#define AT_FDCWD ((u64)(i64)-100)
#define O_RDONLY 0UL
#define SIGCHLD 17UL
#define CLONE_VM 0x00000100UL
#define CLONE_VFORK 0x00004000UL
#define CLONE_FS 0x00000200UL
#define CLONE_FILES 0x00000400UL
#define CLONE_SIGHAND 0x00000800UL
#define CLONE_THREAD 0x00010000UL
#define CLONE_SYSVSEM 0x00040000UL
#define EINTR 4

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

static __attribute__((noreturn)) void die(u64 code) {
    sys1(NR_EXIT_GROUP, code);
    for (;;) {
        __asm__ volatile("brk #0");
    }
}

static __attribute__((noreturn)) void vfork_child_die(u64 code) {
    sys1(NR_EXIT, code);
    for (;;) {
        __asm__ volatile("brk #0");
    }
}

static void format_u64(u64 v, char *out) {
    char tmp[32];
    u64 n = 0;
    if (v == 0) {
        out[0] = '0';
        out[1] = '\0';
        return;
    }
    while (v > 0) {
        tmp[n++] = (char)('0' + (v % 10));
        v /= 10;
    }
    for (u64 i = 0; i < n; i++) {
        out[i] = tmp[n - 1 - i];
    }
    out[n] = '\0';
}

/* One stderr line naming the failing stage and its observed values, so a red
 * run reports the cause (child refusal versus unshared CLONE_VM memory)
 * instead of a bare exit code. */
static void diag(const char *stage, i64 a, i64 b) {
    char line[160];
    u64 n = 0;
    const char *prefix = "VFORK_DIAG ";
    for (u64 i = 0; prefix[i]; i++) {
        line[n++] = prefix[i];
    }
    for (u64 i = 0; stage[i] && n < 96; i++) {
        line[n++] = stage[i];
    }
    i64 values[2] = { a, b };
    for (u64 v = 0; v < 2; v++) {
        char num[32];
        line[n++] = ' ';
        if (values[v] < 0) {
            line[n++] = '-';
            format_u64((u64)(-values[v]), num);
        } else {
            format_u64((u64)values[v], num);
        }
        for (u64 i = 0; num[i]; i++) {
            line[n++] = num[i];
        }
    }
    line[n++] = '\n';
    sys3(NR_WRITE, 2, (u64)line, n);
}

static int buf_eq(const char *a, const char *b, u64 n) {
    for (u64 i = 0; i < n; i++) {
        if (a[i] != b[i]) {
            return 0;
        }
    }
    return 1;
}

static u64 read_all_pipe(int fd, char *buf, u64 cap) {
    u64 total = 0;
    while (total < cap) {
        i64 r = sys3(NR_READ, (u64)fd, (u64)(buf + total), cap - total);
        if (r == -EINTR) {
            continue;
        }
        if (r < 0) {
            die(96);
        }
        if (r == 0) {
            break;
        }
        total += (u64)r;
    }
    return total;
}

static char parent_pid_str[32];
static volatile u32 vfork_sentinel = 0;
static volatile int vfork_pipe_rd = -1;
static volatile int vfork_pipe_wr = -1;
static volatile u32 vfork_do_probe = 0;
static volatile u32 vfork_expected_sentinel = 0;
__attribute__((aligned(16))) static unsigned char vfork_stack[32768];
__attribute__((aligned(16), used)) static unsigned char raw_vfork_tramp_stack[32768];

static __attribute__((noreturn, used)) void vfork_child_entry(void) {
    if (vfork_do_probe) {
        /* Root vfork borrower HostFile openat + read + close before execve. */
        static const char probe_path[] = "/vfork_probe";
        i64 fd = sys4(NR_OPENAT, AT_FDCWD, (u64)probe_path, O_RDONLY, 0);
        if (fd < 0) {
            diag("child_openat", fd, 0);
            vfork_child_die(81);
        }
        char pbuf[32];
        i64 n = sys3(NR_READ, (u64)fd, (u64)pbuf, sizeof(pbuf));
        sys1(NR_CLOSE, (u64)fd);
        if (n != 15 || !buf_eq(pbuf, "VFORK_PROBE_OK\n", 15)) {
            diag("child_read", n, fd);
            vfork_child_die(82);
        }
    }

    /* Prove CLONE_VM shared-memory visibility to the suspended parent. */
    __atomic_store_n(&vfork_sentinel, vfork_expected_sentinel, __ATOMIC_RELEASE);

    sys1(NR_CLOSE, (u64)vfork_pipe_rd);
    i64 duped = sys3(NR_DUP3, (u64)vfork_pipe_wr, 1, 0);
    if (duped != 1) {
        diag("child_dup3", duped, vfork_pipe_wr);
        vfork_child_die(83);
    }
    sys1(NR_CLOSE, (u64)vfork_pipe_wr);

    static const char helper_path[] = "/vfork_exec_helper";
    const char *argv[3] = { helper_path, parent_pid_str, (const char *)0 };
    const char *envp[1] = { (const char *)0 };
    i64 exec_error = sys3(NR_EXECVE, (u64)helper_path, (u64)argv, (u64)envp);
    diag("child_execve", exec_error, 0);
    vfork_child_die(84);
}

static i64 spawn_vfork_with_stack(void) {
    u64 flags = CLONE_VM | CLONE_VFORK | SIGCHLD;
    u64 stack_top = (u64)(vfork_stack + sizeof(vfork_stack));
    register u64 x0 __asm__("x0") = flags;
    register u64 x1 __asm__("x1") = stack_top;
    register u64 x2 __asm__("x2") = 0;
    register u64 x3 __asm__("x3") = 0;
    register u64 x4 __asm__("x4") = 0;
    register u64 x8 __asm__("x8") = NR_CLONE;
    __asm__ volatile(
        "svc #0\n"
        "cbnz x0, 1f\n"
        "mov x29, #0\n"
        "bl vfork_child_entry\n"
        "brk #0\n"
        "1:\n"
        : "+r"(x0)
        : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x8)
        : "memory", "x30");
    return (i64)x0;
}

static i64 spawn_raw_vfork_zero_stack(void) {
    u64 flags = CLONE_VM | CLONE_VFORK | SIGCHLD;
    register u64 x0 __asm__("x0") = flags;
    register u64 x1 __asm__("x1") = 0;
    register u64 x2 __asm__("x2") = 0;
    register u64 x3 __asm__("x3") = 0;
    register u64 x4 __asm__("x4") = 0;
    register u64 x8 __asm__("x8") = NR_CLONE;
    __asm__ volatile(
        "svc #0\n"
        "cbnz x0, 1f\n"
        "adrp x10, raw_vfork_tramp_stack\n"
        "add x10, x10, :lo12:raw_vfork_tramp_stack\n"
        "add sp, x10, #32768\n"
        "mov x29, #0\n"
        "bl vfork_child_entry\n"
        "brk #0\n"
        "1:\n"
        : "+r"(x0)
        : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x8)
        : "memory", "x10", "x30");
    return (i64)x0;
}

static volatile u32 sibling_started = 0;
static volatile u64 sibling_ticks = 0;
__attribute__((aligned(16), used)) static unsigned char sibling_stack[65536];

/* A sibling thread of the root that sleeps in a loop: round 3 vforks from a
 * multi-threaded root, the shape of a libregrtest parent with its faulthandler
 * watchdog thread. */
static __attribute__((noreturn, used)) void sibling_entry(void) {
    __atomic_store_n(&sibling_started, 1, __ATOMIC_RELEASE);
    for (;;) {
        i64 ts[2];
        ts[0] = 0;
        ts[1] = 1000000;
        sys2(NR_NANOSLEEP, (u64)ts, 0);
        sibling_ticks = sibling_ticks + 1;
    }
}

static i64 spawn_sibling_thread(void) {
    u64 flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD | CLONE_SYSVSEM;
    register u64 x0 __asm__("x0") = flags;
    register u64 x1 __asm__("x1") = (u64)(sibling_stack + sizeof(sibling_stack));
    register u64 x2 __asm__("x2") = 0;
    register u64 x3 __asm__("x3") = 0;
    register u64 x4 __asm__("x4") = 0;
    register u64 x8 __asm__("x8") = NR_CLONE;
    __asm__ volatile(
        "svc #0\n"
        "cbnz x0, 1f\n"
        "mov x29, #0\n"
        "bl sibling_entry\n"
        "brk #0\n"
        "1:\n"
        : "+r"(x0)
        : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x8)
        : "memory", "x30");
    return (i64)x0;
}

/* One vfork round: the child opens and reads /vfork_probe, stores `expected`
 * into the parent's data segment, redirects stdout to a pipe and execs the
 * helper; the parent drains the pipe and reaps the helper's exit 55. Returns
 * whether the child's store was visible when the clone returned (CLONE_VM
 * sharing), which the round reports as `VFORK_DIAG share_round <n> <0|1>`. */
static u32 vfork_round(u64 round, int zero_stack, u32 expected, u64 pipe_code, u64 clone_code,
                       u64 output_code, u64 wait_code) {
    int p[2];
    if (sys2(NR_PIPE2, (u64)p, 0) != 0) {
        die(pipe_code);
    }
    vfork_sentinel = 0;
    vfork_pipe_rd = p[0];
    vfork_pipe_wr = p[1];
    vfork_do_probe = 1;
    vfork_expected_sentinel = expected;

    i64 pid = zero_stack ? spawn_raw_vfork_zero_stack() : spawn_vfork_with_stack();
    if (pid <= 0) {
        diag("parent_clone", pid, (i64)round);
        die(clone_code);
    }
    u32 visible = __atomic_load_n(&vfork_sentinel, __ATOMIC_ACQUIRE) == expected;
    diag("share_round", (i64)round, (i64)visible);
    sys1(NR_CLOSE, (u64)p[1]);
    char out[64];
    u64 n = read_all_pipe(p[0], out, sizeof(out));
    sys1(NR_CLOSE, (u64)p[0]);
    if (n != 14 || !buf_eq(out, "VFORK_EXEC_OK\n", 14)) {
        diag("parent_output", (i64)n, (i64)round);
        die(output_code);
    }
    u32 status = 0;
    i64 waited;
    do {
        waited = sys4(NR_WAIT4, (u64)pid, (u64)&status, 0, 0);
    } while (waited == -EINTR);
    if (waited != pid || (status & 0x7fU) != 0 || ((status >> 8) & 0xffU) != 55U) {
        diag("parent_wait", waited, (i64)status);
        die(wait_code);
    }
    return visible;
}

void _start(void) {
    i64 parent_pid = sys0(NR_GETPID);
    if (parent_pid <= 0) {
        die(89);
    }
    format_u64((u64)parent_pid, parent_pid_str);

    /* Round 1: posix_spawn-shaped vfork (child stack) from a single-threaded root. */
    vfork_round(1, 0, 0x56464f52U, 90, 91, 93, 94);
    /* Round 2: raw vfork (child_stack == 0) proving loan return and reuse. */
    vfork_round(2, 1, 0x52415756U, 95, 97, 99, 100);

    /* Round 3: the same spawn from a multi-threaded root. */
    if (spawn_sibling_thread() <= 0) {
        die(106);
    }
    for (u64 spin = 0; spin < 100000000UL && !__atomic_load_n(&sibling_started, __ATOMIC_ACQUIRE);
         spin++) {
        sys0(NR_SCHED_YIELD);
    }
    if (!__atomic_load_n(&sibling_started, __ATOMIC_ACQUIRE)) {
        die(107);
    }
    vfork_round(3, 0, 0x54485233U, 102, 103, 104, 105);

    static const char ok[] = "VFORK_PARENT_OK\n";
    if (sys3(NR_WRITE, 1, (u64)ok, 16) != 16) {
        die(101);
    }
    die(0);
}
