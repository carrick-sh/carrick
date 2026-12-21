// Witness for #4269 P0-1: /proc/<pid>/syscall enforces
// PTRACE_MODE_ATTACH_FSCREDS access checking and reports mode 0400 owned by
// the target's euid:egid on AArch64.
//
// No libc: raw Linux aarch64 syscalls.
// Prints `proc_syscall_access=ok\n` and exits 7 on success.
// Exit codes:
//   90: pipe2 or clone(SIGCHLD) failed
//   91: child /proc/<ppid>/syscall was not EACCES
//   92: child /proc/<ppid>/task/<ppid>/syscall was not EACCES
//   93: statx on /proc/<ppid>/syscall failed or wrong mode/uid/gid
//   94: statx or open/read on same-uid dumpable sibling /proc/<sib>/syscall failed
//   95: /proc/self or /proc/thread-self or /proc/self/task/<tid>/syscall failed
//   96: child or sibling setup/wait failed
//   97: root without CAP_SYS_PTRACE check failed (expected read=-EPERM with DAC, open=-EACCES without DAC)
//   98: same-uid non-dumpable sibling (PR_SET_DUMPABLE 0) failed (expected 0:0, open=-EACCES)
//   99: setfsuid FSCREDS flip failed (expected read=-EPERM at fsuid=0, ok at fsuid=1000)

typedef unsigned long u64;
typedef unsigned int u32;
typedef unsigned short u16;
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

static inline i64 sys5(u64 nr, u64 a0, u64 a1, u64 a2, u64 a3, u64 a4) {
    register u64 x8 __asm__("x8") = nr;
    register i64 x0 __asm__("x0") = (i64)a0;
    register u64 x1 __asm__("x1") = a1;
    register u64 x2 __asm__("x2") = a2;
    register u64 x3 __asm__("x3") = a3;
    register u64 x4 __asm__("x4") = a4;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x8) : "memory");
    return x0;
}

#define NR_OPENAT 56
#define NR_CLOSE 57
#define NR_PIPE2 59
#define NR_READ 63
#define NR_WRITE 64
#define NR_EXIT 93
#define NR_EXIT_GROUP 94
#define NR_CAPGET 90
#define NR_CAPSET 91
#define NR_SCHED_YIELD 124
#define NR_SETRESUID 147
#define NR_SETRESGID 149
#define NR_SETFSUID 151
#define NR_PRCTL 167
#define NR_GETPID 172
#define NR_GETTID 178
#define NR_CLONE 220
#define NR_WAIT4 260
#define NR_STATX 291

#define AT_FDCWD ((u64)-100L)
#define O_RDONLY 0
#define SIGCHLD 17
#define EPERM 1
#define EACCES 13
#define PR_SET_DUMPABLE 4
#define STATX_BASIC_STATS 0x7ffU
#define LINUX_CAPABILITY_VERSION_3 0x20080522U
#define CAP_DAC_OVERRIDE_BIT (1U << 1)
#define CAP_DAC_READ_SEARCH_BIT (1U << 2)
#define CAP_SYS_PTRACE_BIT (1U << 19)
#define TEST_UID 1000U
#define TEST_GID 1000U

struct cap_header {
    u32 version;
    int pid;
};

struct cap_data {
    u32 effective;
    u32 permitted;
    u32 inheritable;
};

static void write_str(const char *s) {
    u64 len = 0;
    while (s[len]) len++;
    (void)sys3(NR_WRITE, 1, (u64)s, len);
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

static void write_kv(const char *k, i64 v) {
    char buf[128];
    char *p = append_str(buf, k);
    if (v < 0) {
        *p++ = '-';
        p = append_dec(p, (u64)(-v));
    } else {
        p = append_dec(p, (u64)v);
    }
    *p++ = '\n';
    *p = '\0';
    write_str(buf);
}

static void build_pid_path(char *buf, int pid, const char *leaf) {
    char *p = append_str(buf, "/proc/");
    p = append_dec(p, (u64)pid);
    p = append_str(p, "/");
    p = append_str(p, leaf);
    *p = '\0';
}

static void build_task_path(char *buf, const char *pid_str, int tid, const char *leaf) {
    char *p = append_str(buf, "/proc/");
    p = append_str(p, pid_str);
    p = append_str(p, "/task/");
    p = append_dec(p, (u64)tid);
    p = append_str(p, "/");
    p = append_str(p, leaf);
    *p = '\0';
}

static void build_pid_task_path(char *buf, int pid, int tid, const char *leaf) {
    char *p = append_str(buf, "/proc/");
    p = append_dec(p, (u64)pid);
    p = append_str(p, "/task/");
    p = append_dec(p, (u64)tid);
    p = append_str(p, "/");
    p = append_str(p, leaf);
    *p = '\0';
}

static int starts_with(const char *s, const char *prefix) {
    while (*prefix) {
        if (*s++ != *prefix++) return 0;
    }
    return 1;
}

static int check_statx_0400(const char *path, u32 expected_uid, u32 expected_gid, const char *tag) {
    u64 stx[32];
    for (int i = 0; i < 32; i++) stx[i] = 0;
    i64 rc = sys5(NR_STATX, AT_FDCWD, (u64)path, 0, STATX_BASIC_STATS, (u64)stx);
    if (rc != 0) {
        write_str(tag);
        write_kv(" statx_rc=", rc);
        return 0;
    }
    const unsigned char *bytes = (const unsigned char *)stx;
    u32 uid = *(const u32 *)(bytes + 20);
    u32 gid = *(const u32 *)(bytes + 24);
    u16 mode = *(const u16 *)(bytes + 28);
    if ((mode & 0777U) != 0400U || uid != expected_uid || gid != expected_gid) {
        write_str(tag);
        write_kv(" mode=", (i64)(mode & 0777U));
        write_kv(" uid=", (i64)uid);
        write_kv(" gid=", (i64)gid);
        return 0;
    }
    return 1;
}

static int read_proc_once(const char *path, char *buf, u64 cap, i64 *open_rc_out) {
    i64 fd = sys4(NR_OPENAT, AT_FDCWD, (u64)path, O_RDONLY, 0);
    *open_rc_out = fd;
    if (fd < 0) {
        return -1;
    }
    i64 n = sys3(NR_READ, (u64)fd, (u64)buf, cap - 1);
    (void)sys1(NR_CLOSE, (u64)fd);
    if (n <= 0) {
        return -2;
    }
    buf[n] = '\0';
    return (int)n;
}

static int drop_to_user(void) {
    if (sys3(NR_SETRESGID, TEST_GID, TEST_GID, TEST_GID) != 0) {
        return 0;
    }
    if (sys3(NR_SETRESUID, TEST_UID, TEST_UID, TEST_UID) != 0) {
        return 0;
    }
    if (sys5(NR_PRCTL, PR_SET_DUMPABLE, 1, 0, 0, 0) != 0) {
        return 0;
    }
    return 1;
}

static int drop_effective_caps(u32 mask) {
    struct cap_header hdr;
    struct cap_data data[2];
    hdr.version = LINUX_CAPABILITY_VERSION_3;
    hdr.pid = 0;
    for (int i = 0; i < 2; i++) {
        data[i].effective = 0;
        data[i].permitted = 0;
        data[i].inheritable = 0;
    }
    i64 rc = sys2(NR_CAPGET, (u64)&hdr, (u64)data);
    if (rc != 0) {
        write_kv("capget_rc=", rc);
        return 0;
    }
    data[0].effective &= ~mask;
    rc = sys2(NR_CAPSET, (u64)&hdr, (u64)data);
    if (rc != 0) {
        write_kv("capset_rc=", rc);
        return 0;
    }
    return 1;
}

static int expect_read_eperm(const char *path, const char *tag) {
    i64 fd = sys4(NR_OPENAT, AT_FDCWD, (u64)path, O_RDONLY, 0);
    if (fd < 0) {
        write_str(tag);
        write_kv("_open=", fd);
        return 0;
    }
    char buf[192];
    i64 n = sys3(NR_READ, (u64)fd, (u64)buf, sizeof(buf) - 1);
    (void)sys1(NR_CLOSE, (u64)fd);
    if (n != -EPERM) {
        write_str(tag);
        write_kv("_read=", n);
        return 0;
    }
    return 1;
}

static int expect_open_eacces(const char *path, const char *tag) {
    i64 fd = sys4(NR_OPENAT, AT_FDCWD, (u64)path, O_RDONLY, 0);
    if (fd != -EACCES) {
        write_str(tag);
        write_kv("=", fd);
        if (fd >= 0) (void)sys1(NR_CLOSE, (u64)fd);
        return 0;
    }
    return 1;
}

static int wait_child_exit_zero(i64 pid) {
    int status = 0;
    i64 w = sys4(NR_WAIT4, (u64)pid, (u64)&status, 0, 0);
    if (w != pid) {
        write_kv("wait_rc=", w);
        return 0;
    }
    if ((status & 0x7f) != 0 || ((status >> 8) & 0xff) != 0) {
        write_kv("child_status=", (i64)status);
        return 0;
    }
    return 1;
}

static int wait_child_exact_exit(i64 pid, int *exit_code_out) {
    int status = 0;
    i64 w = sys4(NR_WAIT4, (u64)pid, (u64)&status, 0, 0);
    if (w != pid) {
        write_kv("wait_rc=", w);
        return 0;
    }
    if ((status & 0x7f) != 0) {
        write_kv("child_sig_status=", (i64)status);
        return 0;
    }
    *exit_code_out = (status >> 8) & 0xff;
    return 1;
}

static int run_subchild(int (*body)(void)) {
    i64 pid = sys5(NR_CLONE, SIGCHLD, 0, 0, 0, 0);
    if (pid < 0) {
        write_kv("clone=", pid);
        return 90;
    }
    if (pid == 0) {
        (void)sys1(NR_EXIT, (u64)body());
    }
    int code = 96;
    if (!wait_child_exact_exit(pid, &code)) {
        return 96;
    }
    return code;
}

static int g_sib_pid = 0;

static int wait_sib_read_syscall(const char *path, const char *tag) {
    char buf[192];
    i64 open_rc = 0;
    for (int tries = 0; tries < 50000; tries++) {
        int n = read_proc_once(path, buf, sizeof(buf), &open_rc);
        if (n < 0) {
            write_str(tag);
            write_kv("_open=", open_rc);
            return 0;
        }
        if (starts_with(buf, "63 ")) {
            return 1;
        }
        if (!starts_with(buf, "running\n")) {
            write_str(tag);
            write_str("_unexpected=");
            write_str(buf);
            return 0;
        }
        (void)sys1(NR_SCHED_YIELD, 0);
    }
    write_str(tag);
    write_str("_stayed_running\n");
    return 0;
}

static int case_root_without_cap_sys_ptrace(void) {
    if (!drop_effective_caps(CAP_SYS_PTRACE_BIT)) {
        return 96;
    }
    char path[96];
    build_pid_path(path, g_sib_pid, "syscall");
    if (!expect_read_eperm(path, "root_nocap_sib_syscall")) {
        return 97;
    }
    build_pid_task_path(path, g_sib_pid, g_sib_pid, "syscall");
    if (!expect_read_eperm(path, "root_nocap_sib_task_syscall")) {
        return 97;
    }
    // Dropping DAC override/read_search as well makes open() itself fail EACCES.
    if (!drop_effective_caps(CAP_DAC_OVERRIDE_BIT | CAP_DAC_READ_SEARCH_BIT)) {
        return 96;
    }
    build_pid_path(path, g_sib_pid, "syscall");
    if (!expect_open_eacces(path, "root_nodac_sib_syscall_open")) {
        return 97;
    }
    return 0;
}

static int case_fscreds_setfsuid(void) {
    if (sys3(NR_SETRESGID, TEST_GID, TEST_GID, TEST_GID) != 0) {
        write_str("fscreds setresgid failed\n");
        return 96;
    }
    if (!drop_effective_caps(CAP_SYS_PTRACE_BIT)) {
        return 96;
    }
    char path[96];
    char task_path[96];
    char buf[192];
    i64 open_rc = 0;
    build_pid_path(path, g_sib_pid, "syscall");
    build_pid_task_path(task_path, g_sib_pid, g_sib_pid, "syscall");

    // With ruid=euid=suid=fsuid=0, DAC override, and no CAP_SYS_PTRACE: read() is EPERM.
    if (!expect_read_eperm(path, "fscreds_before")) {
        return 99;
    }

    // Flip only fsuid to 1000 (ruid=euid=suid remain 0): FSCREDS must allow.
    i64 prev = sys1(NR_SETFSUID, TEST_UID);
    if (prev != 0) {
        write_kv("setfsuid_to_1000_prev=", prev);
        return 99;
    }
    i64 cur = sys1(NR_SETFSUID, (u64)-1L);
    if (cur != (i64)TEST_UID) {
        write_kv("setfsuid_query_1000=", cur);
        return 99;
    }
    if (!wait_sib_read_syscall(path, "fscreds_1000_sib_syscall")) {
        return 99;
    }
    if (read_proc_once(task_path, buf, sizeof(buf), &open_rc) < 0) {
        write_kv("fscreds_1000_sib_task_open=", open_rc);
        return 99;
    }

    // Flip fsuid back to 0: FSCREDS must deny read() with EPERM again.
    prev = sys1(NR_SETFSUID, 0);
    if (prev != (i64)TEST_UID) {
        write_kv("setfsuid_to_0_prev=", prev);
        return 99;
    }
    cur = sys1(NR_SETFSUID, (u64)-1L);
    if (cur != 0) {
        write_kv("setfsuid_query_0=", cur);
        return 99;
    }
    if (!expect_read_eperm(path, "fscreds_after_reset")) {
        return 99;
    }
    return 0;
}

static int case_same_uid_nondumpable(void) {
    if (!drop_to_user()) {
        write_str("nondump drop_to_user failed\n");
        return 96;
    }
    char path[96];
    // On Linux 6.12, PR_SET_DUMPABLE 0 changes /proc/<pid>/syscall ownership to 0:0 (mode 0400).
    build_pid_path(path, g_sib_pid, "syscall");
    if (!check_statx_0400(path, 0, 0, "nondump_sib_syscall")) {
        return 98;
    }
    if (!expect_open_eacces(path, "nondump_sib_syscall_open")) {
        return 98;
    }
    build_pid_task_path(path, g_sib_pid, g_sib_pid, "syscall");
    if (!expect_open_eacces(path, "nondump_sib_task_syscall_open")) {
        return 98;
    }
    return 0;
}

static int case_root_nocap_nondumpable(void) {
    if (!drop_effective_caps(CAP_SYS_PTRACE_BIT)) {
        return 96;
    }
    char path[96];
    build_pid_path(path, g_sib_pid, "syscall");
    if (!expect_read_eperm(path, "root_nocap_nondump_sib_syscall")) {
        return 98;
    }
    return 0;
}

void _start(void) {
    int b_ready[2], b_dump0[2], b_dump0_ack[2], b_release[2];
    if (sys2(NR_PIPE2, (u64)b_ready, 0) != 0 ||
        sys2(NR_PIPE2, (u64)b_dump0, 0) != 0 ||
        sys2(NR_PIPE2, (u64)b_dump0_ack, 0) != 0 ||
        sys2(NR_PIPE2, (u64)b_release, 0) != 0) {
        write_str("pipe2 failed\n");
        (void)sys1(NR_EXIT_GROUP, 90);
    }

    int parent_pid = (int)sys1(NR_GETPID, 0);

    // Sibling B drops to uid/gid 1000, marks dumpable=1, signals ready, blocks in read,
    // then on command marks dumpable=0, acks, and blocks in read until release.
    i64 sib_pid = sys5(NR_CLONE, SIGCHLD, 0, 0, 0, 0);
    if (sib_pid < 0) {
        write_kv("sib_clone=", sib_pid);
        (void)sys1(NR_EXIT_GROUP, 90);
    }
    if (sib_pid == 0) {
        if (!drop_to_user()) {
            write_str("sib drop_to_user failed\n");
            (void)sys1(NR_EXIT, 1);
        }
        char r = 'R';
        if (sys3(NR_WRITE, (u64)b_ready[1], (u64)&r, 1) != 1) {
            (void)sys1(NR_EXIT, 2);
        }
        char z = 0;
        if (sys3(NR_READ, (u64)b_dump0[0], (u64)&z, 1) != 1) {
            (void)sys1(NR_EXIT, 3);
        }
        if (sys5(NR_PRCTL, PR_SET_DUMPABLE, 0, 0, 0, 0) != 0) {
            write_str("sib prctl dumpable=0 failed\n");
            (void)sys1(NR_EXIT, 4);
        }
        char ack = '0';
        if (sys3(NR_WRITE, (u64)b_dump0_ack[1], (u64)&ack, 1) != 1) {
            (void)sys1(NR_EXIT, 5);
        }
        char d = 0;
        if (sys3(NR_READ, (u64)b_release[0], (u64)&d, 1) != 1) {
            (void)sys1(NR_EXIT, 6);
        }
        (void)sys1(NR_EXIT, 0);
    }
    g_sib_pid = (int)sib_pid;

    char r = 0;
    if (sys3(NR_READ, (u64)b_ready[0], (u64)&r, 1) != 1) {
        write_str("parent ready read failed\n");
        (void)sys1(NR_EXIT_GROUP, 96);
    }

    int fail_code = 0;

    // Witness 1: root without CAP_SYS_PTRACE reading uid-1000 sibling -> EACCES.
    fail_code = run_subchild(case_root_without_cap_sys_ptrace);
    if (fail_code != 0) {
        goto done;
    }

    // Witness 3 (existing): uid-1000 child tests parent EACCES, statx 0400, same-uid
    // dumpable sibling allowed, and self/thread-self variants.
    i64 child_pid = sys5(NR_CLONE, SIGCHLD, 0, 0, 0, 0);
    if (child_pid < 0) {
        write_kv("child_clone=", child_pid);
        fail_code = 90;
        goto done;
    }
    if (child_pid == 0) {
        if (!drop_to_user()) {
            write_str("child drop_to_user failed\n");
            (void)sys1(NR_EXIT, 96);
        }

        char path[96];
        char buf[192];
        i64 open_rc = 0;

        // 1. Parent /proc/<ppid>/syscall must be EACCES.
        build_pid_path(path, parent_pid, "syscall");
        if (!expect_open_eacces(path, "parent_syscall_open")) {
            (void)sys1(NR_EXIT, 91);
        }

        // 2. Parent /proc/<ppid>/task/<ppid>/syscall must be EACCES.
        build_pid_task_path(path, parent_pid, parent_pid, "syscall");
        if (!expect_open_eacces(path, "parent_task_syscall_open")) {
            (void)sys1(NR_EXIT, 92);
        }

        // 3. statx on parent /proc/<ppid>/syscall must succeed with 0400 0:0.
        build_pid_path(path, parent_pid, "syscall");
        if (!check_statx_0400(path, 0, 0, "parent_syscall")) {
            (void)sys1(NR_EXIT, 93);
        }

        // 4. Same-uid sibling B /proc/<sib>/syscall: statx 0400 1000:1000, open+read succeeds.
        build_pid_path(path, (int)sib_pid, "syscall");
        if (!check_statx_0400(path, TEST_UID, TEST_GID, "sib_syscall")) {
            (void)sys1(NR_EXIT, 94);
        }
        if (!wait_sib_read_syscall(path, "sib_syscall")) {
            (void)sys1(NR_EXIT, 94);
        }
        build_pid_task_path(path, (int)sib_pid, (int)sib_pid, "syscall");
        if (read_proc_once(path, buf, sizeof(buf), &open_rc) < 0) {
            write_kv("sib_task_syscall_open=", open_rc);
            (void)sys1(NR_EXIT, 94);
        }

        // 5. Self variants succeed with mode 0400 owned by 1000:1000.
        int self_tid = (int)sys1(NR_GETTID, 0);
        if (!check_statx_0400("/proc/self/syscall", TEST_UID, TEST_GID, "self_syscall")) {
            (void)sys1(NR_EXIT, 95);
        }
        if (read_proc_once("/proc/self/syscall", buf, sizeof(buf), &open_rc) < 0) {
            write_kv("self_syscall_open=", open_rc);
            (void)sys1(NR_EXIT, 95);
        }
        if (read_proc_once("/proc/thread-self/syscall", buf, sizeof(buf), &open_rc) < 0) {
            write_kv("thread_self_syscall_open=", open_rc);
            (void)sys1(NR_EXIT, 95);
        }
        build_task_path(path, "self", self_tid, "syscall");
        if (read_proc_once(path, buf, sizeof(buf), &open_rc) < 0) {
            write_kv("self_task_syscall_open=", open_rc);
            (void)sys1(NR_EXIT, 95);
        }

        (void)sys1(NR_EXIT, 0);
    }

    if (!wait_child_exact_exit(child_pid, &fail_code)) {
        fail_code = 96;
        goto done;
    }
    if (fail_code != 0) {
        goto done;
    }

    // Witness 4: setfsuid flips FSCREDS verdict without changing ruid/euid/suid.
    fail_code = run_subchild(case_fscreds_setfsuid);
    if (fail_code != 0) {
        goto done;
    }

    // Switch sibling B to non-dumpable (PR_SET_DUMPABLE 0).
    char z = 'Z';
    if (sys3(NR_WRITE, (u64)b_dump0[1], (u64)&z, 1) != 1) {
        write_str("parent dump0 write failed\n");
        fail_code = 96;
        goto done;
    }
    char ack = 0;
    if (sys3(NR_READ, (u64)b_dump0_ack[0], (u64)&ack, 1) != 1) {
        write_str("parent dump0 ack read failed\n");
        fail_code = 96;
        goto done;
    }

    // Witness 2: same-uid caller reading non-dumpable sibling -> 0:0, open EACCES;
    // root without CAP_SYS_PTRACE (with DAC override) -> read EPERM.
    fail_code = run_subchild(case_same_uid_nondumpable);
    if (fail_code == 0) {
        fail_code = run_subchild(case_root_nocap_nondumpable);
    }

done:
    {
        char z2 = 'Z';
        (void)sys3(NR_WRITE, (u64)b_dump0[1], (u64)&z2, 1);
        char d = 'D';
        (void)sys3(NR_WRITE, (u64)b_release[1], (u64)&d, 1);
    }
    int ok_b = wait_child_exit_zero(sib_pid);
    if (fail_code != 0) {
        (void)sys1(NR_EXIT_GROUP, (u64)fail_code);
    }
    if (!ok_b) {
        (void)sys1(NR_EXIT_GROUP, 96);
    }
    write_str("proc_syscall_access=ok\n");
    (void)sys1(NR_EXIT_GROUP, 7);
}
