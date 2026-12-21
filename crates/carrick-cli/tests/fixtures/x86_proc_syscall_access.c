// Red-first witness for #4269 P0-1: /proc/<pid>/syscall enforces
// ptrace-attach realcreds access (EACCES across uid boundary) and reports
// mode 0400 owned by the target's euid:egid.
//
// No libc: raw Linux x86_64 syscalls.
// Prints `proc_syscall_access=ok\n` and exits 7 on success.
// Exit codes:
//   90: pipe2 or fork failed
//   91: child /proc/<ppid>/syscall was not EACCES
//   92: child /proc/<ppid>/task/<ppid>/syscall was not EACCES
//   93: statx on /proc/<ppid>/syscall failed or wrong mode/uid/gid
//   94: statx or open/read on same-uid sibling /proc/<sib>/syscall failed
//   95: /proc/self or /proc/thread-self or /proc/self/task/<tid>/syscall failed
//   96: child or sibling setup/wait failed

typedef unsigned long u64;
typedef unsigned int u32;
typedef unsigned short u16;
typedef long i64;

static i64 sc(u64 n, u64 a, u64 b, u64 c, u64 d, u64 e, u64 f) {
    register u64 r10 __asm__("r10") = d;
    register u64 r8 __asm__("r8") = e;
    register u64 r9 __asm__("r9") = f;
    i64 ret;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9)
                     : "rcx", "r11", "memory");
    return ret;
}

#define NR_READ 0
#define NR_WRITE 1
#define NR_CLOSE 3
#define NR_SCHED_YIELD 24
#define NR_GETPID 39
#define NR_FORK 57
#define NR_EXIT 60
#define NR_WAIT4 61
#define NR_GETPPID 110
#define NR_SETRESUID 117
#define NR_SETRESGID 119
#define NR_PRCTL 157
#define NR_GETTID 186
#define NR_EXIT_GROUP 231
#define NR_OPENAT 257
#define NR_PIPE2 293
#define NR_STATX 332

#define AT_FDCWD ((u64)-100L)
#define O_RDONLY 0
#define EACCES 13
#define PR_SET_DUMPABLE 4
#define STATX_BASIC_STATS 0x7ffU
#define TEST_UID 1000U
#define TEST_GID 1000U

static void write_str(const char *s) {
    u64 len = 0;
    while (s[len]) len++;
    (void)sc(NR_WRITE, 1, (u64)s, len, 0, 0, 0);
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
    i64 rc = sc(NR_STATX, AT_FDCWD, (u64)path, 0, STATX_BASIC_STATS, (u64)stx, 0);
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
    i64 fd = sc(NR_OPENAT, AT_FDCWD, (u64)path, O_RDONLY, 0, 0, 0);
    *open_rc_out = fd;
    if (fd < 0) {
        return -1;
    }
    i64 n = sc(NR_READ, (u64)fd, (u64)buf, cap - 1, 0, 0, 0);
    (void)sc(NR_CLOSE, (u64)fd, 0, 0, 0, 0, 0);
    if (n <= 0) {
        return -2;
    }
    buf[n] = '\0';
    return (int)n;
}

static int drop_to_user(void) {
    if (sc(NR_SETRESGID, TEST_GID, TEST_GID, TEST_GID, 0, 0, 0) != 0) {
        return 0;
    }
    if (sc(NR_SETRESUID, TEST_UID, TEST_UID, TEST_UID, 0, 0, 0) != 0) {
        return 0;
    }
    if (sc(NR_PRCTL, PR_SET_DUMPABLE, 1, 0, 0, 0, 0) != 0) {
        return 0;
    }
    return 1;
}

static int wait_child_exit_zero(i64 pid) {
    int status = 0;
    i64 w = sc(NR_WAIT4, (u64)pid, (u64)&status, 0, 0, 0, 0);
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

void _start(void) {
    int b_ready[2], b_release[2];
    if (sc(NR_PIPE2, (u64)b_ready, 0, 0, 0, 0, 0) != 0 ||
        sc(NR_PIPE2, (u64)b_release, 0, 0, 0, 0, 0) != 0) {
        write_str("pipe2 failed\n");
        (void)sc(NR_EXIT_GROUP, 90, 0, 0, 0, 0, 0);
    }

    int parent_pid = (int)sc(NR_GETPID, 0, 0, 0, 0, 0, 0);

    // Sibling B drops to uid/gid 1000, marks dumpable, signals ready, blocks in read.
    i64 sib_pid = sc(NR_FORK, 0, 0, 0, 0, 0, 0);
    if (sib_pid < 0) {
        write_kv("sib_fork=", sib_pid);
        (void)sc(NR_EXIT_GROUP, 90, 0, 0, 0, 0, 0);
    }
    if (sib_pid == 0) {
        if (!drop_to_user()) {
            write_str("sib drop_to_user failed\n");
            (void)sc(NR_EXIT, 1, 0, 0, 0, 0, 0);
        }
        char r = 'R';
        if (sc(NR_WRITE, (u64)b_ready[1], (u64)&r, 1, 0, 0, 0) != 1) {
            (void)sc(NR_EXIT, 2, 0, 0, 0, 0, 0);
        }
        char d = 0;
        if (sc(NR_READ, (u64)b_release[0], (u64)&d, 1, 0, 0, 0) != 1) {
            (void)sc(NR_EXIT, 3, 0, 0, 0, 0, 0);
        }
        (void)sc(NR_EXIT, 0, 0, 0, 0, 0, 0);
    }

    // Child A drops to uid/gid 1000 and tests parent (uid 0), sibling B (uid 1000), and self.
    i64 child_pid = sc(NR_FORK, 0, 0, 0, 0, 0, 0);
    if (child_pid < 0) {
        write_kv("child_fork=", child_pid);
        (void)sc(NR_EXIT_GROUP, 90, 0, 0, 0, 0, 0);
    }
    if (child_pid == 0) {
        if (!drop_to_user()) {
            write_str("child drop_to_user failed\n");
            (void)sc(NR_EXIT, 96, 0, 0, 0, 0, 0);
        }
        char r = 0;
        if (sc(NR_READ, (u64)b_ready[0], (u64)&r, 1, 0, 0, 0) != 1) {
            write_str("child ready read failed\n");
            (void)sc(NR_EXIT, 96, 0, 0, 0, 0, 0);
        }

        char path[96];
        char buf[192];
        i64 open_rc = 0;

        // 1. Parent /proc/<ppid>/syscall must be EACCES.
        build_pid_path(path, parent_pid, "syscall");
        i64 fd = sc(NR_OPENAT, AT_FDCWD, (u64)path, O_RDONLY, 0, 0, 0);
        if (fd != -EACCES) {
            write_kv("parent_syscall_open=", fd);
            if (fd >= 0) (void)sc(NR_CLOSE, (u64)fd, 0, 0, 0, 0, 0);
            (void)sc(NR_EXIT, 91, 0, 0, 0, 0, 0);
        }

        // 2. Parent /proc/<ppid>/task/<ppid>/syscall must be EACCES.
        build_pid_task_path(path, parent_pid, parent_pid, "syscall");
        fd = sc(NR_OPENAT, AT_FDCWD, (u64)path, O_RDONLY, 0, 0, 0);
        if (fd != -EACCES) {
            write_kv("parent_task_syscall_open=", fd);
            if (fd >= 0) (void)sc(NR_CLOSE, (u64)fd, 0, 0, 0, 0, 0);
            (void)sc(NR_EXIT, 92, 0, 0, 0, 0, 0);
        }

        // 3. statx on parent /proc/<ppid>/syscall must succeed with 0400 0:0.
        build_pid_path(path, parent_pid, "syscall");
        if (!check_statx_0400(path, 0, 0, "parent_syscall")) {
            (void)sc(NR_EXIT, 93, 0, 0, 0, 0, 0);
        }

        // 4. Same-uid sibling B /proc/<sib>/syscall: statx 0400 1000:1000, open+read succeeds.
        build_pid_path(path, (int)sib_pid, "syscall");
        if (!check_statx_0400(path, TEST_UID, TEST_GID, "sib_syscall")) {
            (void)sc(NR_EXIT, 94, 0, 0, 0, 0, 0);
        }
        int saw_read = 0;
        for (int tries = 0; tries < 50000; tries++) {
            int n = read_proc_once(path, buf, sizeof(buf), &open_rc);
            if (n < 0) {
                write_kv("sib_syscall_open=", open_rc);
                (void)sc(NR_EXIT, 94, 0, 0, 0, 0, 0);
            }
            if (starts_with(buf, "0 ")) {
                saw_read = 1;
                break;
            }
            if (!starts_with(buf, "running\n")) {
                write_str("sib_syscall_unexpected=");
                write_str(buf);
                (void)sc(NR_EXIT, 94, 0, 0, 0, 0, 0);
            }
            (void)sc(NR_SCHED_YIELD, 0, 0, 0, 0, 0, 0);
        }
        if (!saw_read) {
            write_str("sib_syscall_stayed_running\n");
            (void)sc(NR_EXIT, 94, 0, 0, 0, 0, 0);
        }
        build_pid_task_path(path, (int)sib_pid, (int)sib_pid, "syscall");
        int n_sib_task = read_proc_once(path, buf, sizeof(buf), &open_rc);
        if (n_sib_task < 0) {
            write_kv("sib_task_syscall_open=", open_rc);
            (void)sc(NR_EXIT, 94, 0, 0, 0, 0, 0);
        }

        // 5. Self variants succeed with mode 0400 owned by 1000:1000.
        int self_tid = (int)sc(NR_GETTID, 0, 0, 0, 0, 0, 0);
        if (!check_statx_0400("/proc/self/syscall", TEST_UID, TEST_GID, "self_syscall")) {
            (void)sc(NR_EXIT, 95, 0, 0, 0, 0, 0);
        }
        if (read_proc_once("/proc/self/syscall", buf, sizeof(buf), &open_rc) < 0) {
            write_kv("self_syscall_open=", open_rc);
            (void)sc(NR_EXIT, 95, 0, 0, 0, 0, 0);
        }
        if (read_proc_once("/proc/thread-self/syscall", buf, sizeof(buf), &open_rc) < 0) {
            write_kv("thread_self_syscall_open=", open_rc);
            (void)sc(NR_EXIT, 95, 0, 0, 0, 0, 0);
        }
        build_task_path(path, "self", self_tid, "syscall");
        if (read_proc_once(path, buf, sizeof(buf), &open_rc) < 0) {
            write_kv("self_task_syscall_open=", open_rc);
            (void)sc(NR_EXIT, 95, 0, 0, 0, 0, 0);
        }

        char d = 'D';
        (void)sc(NR_WRITE, (u64)b_release[1], (u64)&d, 1, 0, 0, 0);
        (void)sc(NR_EXIT, 0, 0, 0, 0, 0, 0);
    }

    int ok_a = wait_child_exit_zero(child_pid);
    char d = 'D';
    (void)sc(NR_WRITE, (u64)b_release[1], (u64)&d, 1, 0, 0, 0);
    int ok_b = wait_child_exit_zero(sib_pid);
    if (!ok_a || !ok_b) {
        (void)sc(NR_EXIT_GROUP, 96, 0, 0, 0, 0, 0);
    }
    write_str("proc_syscall_access=ok\n");
    (void)sc(NR_EXIT_GROUP, 7, 0, 0, 0, 0, 0);
}
