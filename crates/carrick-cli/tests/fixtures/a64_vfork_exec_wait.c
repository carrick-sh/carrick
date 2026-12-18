/*
 * Root vfork + execve + wait4 (CPython libregrtest shape) soft AArch64 witness
 * (#4102 L6a-2 slice 3).
 *
 * Exercises both Linux aarch64 vfork shapes end-to-end:
 *   1. posix_spawn-shaped vfork: clone(CLONE_VM | CLONE_VFORK | SIGCHLD, child_stack, ...):
 *      - Before execve, borrowing child opens/reads "/vfork_probe" (HostFile admission for
 *        a live root vfork borrower), writes a sentinel into parent's shared memory (CLONE_VM),
 *        redirects stdout to parent's pipe via dup3, and execve("/vfork_exec_helper").
 *      - Helper exercises mmap/mprotect/munmap/brk via AARCH64_STAGE1_TABLES_ALIAS_BASE,
 *        verifies isolated getpid() != parent_pid, verifies CLOCK_REALTIME and uname(),
 *        writes "VFORK_EXEC_OK\n" to the pipe, and exits 55.
 *      - Parent verifies shared-memory sentinel upon vfork return, drains pipe to EOF,
 *        and reaps exit 55 via wait4.
 *   2. Raw shared-stack vfork: clone(CLONE_VM | CLONE_VFORK | SIGCHLD, 0, ...):
 *      - Verifies child inherits parent's SP_EL0, transitions cleanly to a private trampoline
 *        stack without clobbering parent's frame, redirects stdout to pipe 2, and calls
 *        execve("/vfork_exec_helper"), proving vfork lifecycle loan return and reuse.
 *      - Parent verifies sentinel 2, drains pipe 2 to EOF, reaps exit 55 via wait4,
 *        prints "VFORK_PARENT_OK\n", and exits 0.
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
#define NR_WAIT4 260

#define AT_FDCWD ((u64)(i64)-100)
#define O_RDONLY 0UL
#define SIGCHLD 17UL
#define CLONE_VM 0x00000100UL
#define CLONE_VFORK 0x00004000UL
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

void _start(void) {
    i64 parent_pid = sys0(NR_GETPID);
    if (parent_pid <= 0) {
        die(89);
    }
    format_u64((u64)parent_pid, parent_pid_str);

    /* --- Round 1: posix_spawn-shaped vfork (non-zero stack) + HostFile + execve + wait4 --- */
    int p1[2];
    if (sys2(NR_PIPE2, (u64)p1, 0) != 0) {
        die(90);
    }
    vfork_sentinel = 0;
    vfork_pipe_rd = p1[0];
    vfork_pipe_wr = p1[1];
    vfork_do_probe = 1;
    vfork_expected_sentinel = 0x56464f52U;

    i64 pid1 = spawn_vfork_with_stack();
    if (pid1 <= 0) {
        die(91);
    }
    u32 seen1 = __atomic_load_n(&vfork_sentinel, __ATOMIC_ACQUIRE);
    if (seen1 != 0x56464f52U) {
        /* Reap the child to tell a refused child (its exit code) from a
         * child that ran on unshared memory (helper exit 55). */
        u32 diag_status = 0;
        i64 diag_waited = sys4(NR_WAIT4, (u64)pid1, (u64)&diag_status, 0, 0);
        diag("parent_sentinel", (i64)seen1, diag_waited);
        diag("parent_child_status", (i64)diag_status, (i64)pid1);
        die(92);
    }
    sys1(NR_CLOSE, (u64)p1[1]);
    char out1[64];
    u64 n1 = read_all_pipe(p1[0], out1, sizeof(out1));
    sys1(NR_CLOSE, (u64)p1[0]);
    if (n1 != 14 || !buf_eq(out1, "VFORK_EXEC_OK\n", 14)) {
        die(93);
    }
    u32 status1 = 0;
    i64 waited1;
    do {
        waited1 = sys4(NR_WAIT4, (u64)pid1, (u64)&status1, 0, 0);
    } while (waited1 == -EINTR);
    if (waited1 != pid1 || (status1 & 0x7fU) != 0 || ((status1 >> 8) & 0xffU) != 55U) {
        die(94);
    }

    /* --- Round 2: raw vfork (child_stack == 0) proving loan return and reuse --- */
    int p2[2];
    if (sys2(NR_PIPE2, (u64)p2, 0) != 0) {
        die(95);
    }
    vfork_sentinel = 0;
    vfork_pipe_rd = p2[0];
    vfork_pipe_wr = p2[1];
    vfork_do_probe = 1;
    vfork_expected_sentinel = 0x52415756U;

    i64 pid2 = spawn_raw_vfork_zero_stack();
    if (pid2 <= 0) {
        die(97);
    }
    u32 seen2 = __atomic_load_n(&vfork_sentinel, __ATOMIC_ACQUIRE);
    if (seen2 != 0x52415756U) {
        /* Reap the child to tell a refused child (its exit code) from a
         * child that ran on unshared memory (helper exit 55). */
        u32 diag_status = 0;
        i64 diag_waited = sys4(NR_WAIT4, (u64)pid2, (u64)&diag_status, 0, 0);
        diag("parent_sentinel", (i64)seen2, diag_waited);
        diag("parent_child_status", (i64)diag_status, (i64)pid2);
        die(98);
    }
    sys1(NR_CLOSE, (u64)p2[1]);
    char out2[64];
    u64 n2 = read_all_pipe(p2[0], out2, sizeof(out2));
    sys1(NR_CLOSE, (u64)p2[0]);
    if (n2 != 14 || !buf_eq(out2, "VFORK_EXEC_OK\n", 14)) {
        die(99);
    }
    u32 status2 = 0;
    i64 waited2;
    do {
        waited2 = sys4(NR_WAIT4, (u64)pid2, (u64)&status2, 0, 0);
    } while (waited2 == -EINTR);
    if (waited2 != pid2 || (status2 & 0x7fU) != 0 || ((status2 >> 8) & 0xffU) != 55U) {
        die(100);
    }

    static const char ok[] = "VFORK_PARENT_OK\n";
    if (sys3(NR_WRITE, 1, (u64)ok, 16) != 16) {
        die(101);
    }
    die(0);
}
