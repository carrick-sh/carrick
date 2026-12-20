/*
 * Shared helpers for the #4261 stop/continue conformance matrix.
 *
 * Clean room: POSIX.1-2017, Linux man pages, and live Docker oracle output.
 * No GPL/LGPL source was read.
 *
 * Design rules:
 *  - Every fixture orders processes/threads with pipes (and /proc/<pid>/task/
 *    <tid>/{stat,syscall} to observe real kernel blocking without sleeps).
 *  - A bounded monotonic clock_nanosleep helper (`scm_hold_stop_ms`) is used
 *    solely to produce a nonzero physical stop interval when measuring sleep
 *    `*rem` or deadline retention, never to order concurrent threads.
 *  - Every wait is bounded (per-call timeouts plus a process-wide SIGALRM).
 *  - Children never write to stdout; they send a fixed result struct to the
 *    parent over a pipe and exit with `_exit(0)`. Only the parent prints.
 *  - All outputs are deterministic facts (exact ret/errno, booleans, signal
 *    numbers, wait codes) — never raw nanoseconds.
 *  - Raw syscalls convert kernel returns in [-4095, -1] to ret=-1, err=-rv so
 *    clock_nanosleep reports errno=4 uniformly with nanosleep/futex/etc.
 */
#ifndef SCM_COMMON_H
#define SCM_COMMON_H

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/futex.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ipc.h>
#include <sys/mman.h>
#include <sys/msg.h>
#include <sys/select.h>
#include <sys/sem.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* Standard timing parameters (milliseconds) with symmetric midpoint margins. */
#define SCM_SLEEP_REQ_MS        2000L
#define SCM_SLEEP_STOP_MS        800L
#define SCM_DOUBLE_REQ_MS       2400L
#define SCM_DOUBLE_STOP_MS       600L
#define SCM_WAIT_TIMEOUT_MS     2400L
#define SCM_STOP_HOLD_MS         600L
#define SCM_EARLY_RET_PROBE_MS   900L
#define SCM_TIMEOUT_RET_REQ_MS  2000L
#define SCM_TIMEOUT_RET_STOP_MS 1000L
#define SCM_TIMEOUT_RET_DATA_MS 1500L
#define SCM_FUTEX_PAST_REQ_MS   1000L
#define SCM_FUTEX_PAST_STOP_MS  2200L
#define SCM_DEFAULT_ALARM_S       15U
#define SCM_PROC_WAIT_CAP_MS    1000L
#define SCM_POLL_SLICE_MS       5000
#define SCM_PRE_STOP_MAX_MS      400L
#define SCM_STOP_HOLD_SLACK_MS   350L

/* Exit code reserved for unmet ordering/timing preconditions (never a semantic verdict). */
#define SCM_EXIT_PRECONDITION     97

struct scm_ready_msg {
    uint8_t tag;
    int64_t t_start_ns;
};

/* Kernel 64-bit signal set (both x86_64 and aarch64 use 8 bytes). */
typedef struct {
    uint64_t bits;
} scm_kset_t;

_Static_assert(sizeof(scm_kset_t) == 8, "kernel sigset must be 8 bytes");

struct scm_sigset_argpack {
    const scm_kset_t *ss;
    size_t ss_len;
};

struct scm_res {
    long ret;
    int err;
};

static inline struct scm_res scm_decode_raw(long rv) {
    struct scm_res r;
    if (rv >= -4095L && rv < 0L) {
        r.ret = -1L;
        r.err = (int)(-rv);
    } else {
        r.ret = rv;
        r.err = 0;
    }
    return r;
}

static inline struct scm_res scm_raw_syscall(
    long nr, long a0, long a1, long a2, long a3, long a4, long a5) {
    /*
     * glibc's syscall(3) already translates negative kernel returns to -1 and
     * sets errno. Clear errno first so success never inherits stale errno.
     */
    errno = 0;
    long rv = syscall(nr, a0, a1, a2, a3, a4, a5);
    struct scm_res r;
    r.ret = rv;
    r.err = (rv == -1L) ? errno : 0;
    return r;
}

static inline scm_kset_t scm_kset_empty(void) {
    scm_kset_t s = {0};
    return s;
}

static inline void scm_kset_add(scm_kset_t *s, int sig) {
    if (sig >= 1 && sig <= 64) {
        s->bits |= (uint64_t)1U << (sig - 1);
    }
}

static inline int scm_kset_has(scm_kset_t s, int sig) {
    if (sig < 1 || sig > 64) {
        return 0;
    }
    return (s.bits & ((uint64_t)1U << (sig - 1))) != 0;
}

static inline scm_kset_t scm_get_kmask(void) {
    scm_kset_t old = {0};
    long rv = syscall(SYS_rt_sigprocmask, SIG_SETMASK, NULL, &old, (long)sizeof(old));
    if (rv != 0) {
        old.bits = UINT64_MAX;
    }
    return old;
}

static inline int scm_set_kmask(scm_kset_t set) {
    return (int)syscall(SYS_rt_sigprocmask, SIG_SETMASK, &set, NULL, (long)sizeof(set));
}

static inline int scm_install_handler(int sig, void (*fn)(int), int flags) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = fn;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = flags;
    return sigaction(sig, &sa, NULL);
}

static inline int scm_install_siginfo(
    int sig, void (*fn)(int, siginfo_t *, void *), int flags) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = fn;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = flags | SA_SIGINFO;
    return sigaction(sig, &sa, NULL);
}

static inline int64_t scm_now_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        _exit(99);
    }
    return (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
}

static inline int64_t scm_ts_to_ns(struct timespec ts) {
    return (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
}

static inline struct timespec scm_ns_to_ts(int64_t ns) {
    struct timespec ts;
    ts.tv_sec = (time_t)(ns / 1000000000LL);
    ts.tv_nsec = (long)(ns % 1000000000LL);
    if (ts.tv_nsec < 0) {
        ts.tv_sec -= 1;
        ts.tv_nsec += 1000000000L;
    }
    return ts;
}

static inline struct timespec scm_ms_to_ts(int64_t ms) {
    return scm_ns_to_ts(ms * 1000000LL);
}

static inline struct timespec scm_clock_add_ms(clockid_t clk, int64_t ms) {
    struct timespec ts;
    if (clock_gettime(clk, &ts) != 0) {
        _exit(99);
    }
    return scm_ns_to_ts(scm_ts_to_ns(ts) + ms * 1000000LL);
}

/*
 * Hold the child in stopped state for a measured wall-clock duration so sleep
 * `*rem` and deadline retention can be distinguished cleanly from reset/abort.
 * Never used to order concurrent execution.
 */
static inline void scm_hold_stop_ms(int64_t ms) {
    struct timespec target = scm_clock_add_ms(CLOCK_MONOTONIC, ms);
    for (;;) {
        errno = 0;
        long rv = syscall(SYS_clock_nanosleep, CLOCK_MONOTONIC, TIMER_ABSTIME, &target, NULL);
        if (rv == 0) {
            return;
        }
        if (errno != EINTR) {
            return;
        }
    }
}

static inline void scm_die(const char *msg) {
    int e = errno;
    fprintf(stderr, "fixture_error=%s errno=%d\n", msg, e);
    _exit(98);
}

static inline void scm_make_pipe(int fds[2]) {
    if (pipe2(fds, O_CLOEXEC) != 0) {
        scm_die("pipe2");
    }
}

static inline void scm_write_all(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, p + off, len - off);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            scm_die("write_all");
        }
        off += (size_t)n;
    }
}

static inline int scm_read_all_timeout(int fd, void *buf, size_t len, int timeout_ms) {
    uint8_t *p = (uint8_t *)buf;
    size_t off = 0;
    int64_t deadline = scm_now_ns() + (int64_t)timeout_ms * 1000000LL;
    while (off < len) {
        int64_t left_ms = (deadline - scm_now_ns() + 999999LL) / 1000000LL;
        if (left_ms <= 0) {
            return 0;
        }
        struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
        int pr = poll(&pfd, 1, (int)left_ms);
        if (pr < 0) {
            if (errno == EINTR) {
                continue;
            }
            return 0;
        }
        if (pr == 0) {
            return 0;
        }
        ssize_t n = read(fd, p + off, len - off);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return 0;
        }
        if (n == 0) {
            return 0;
        }
        off += (size_t)n;
    }
    return 1;
}

static inline void scm_signal_byte(int fd, uint8_t b) {
    scm_write_all(fd, &b, 1);
}

static inline int scm_wait_byte(int fd, int timeout_ms) {
    uint8_t b = 0;
    return scm_read_all_timeout(fd, &b, 1, timeout_ms);
}

static inline void scm_send_ready(int fd, int64_t t_start_ns) {
    struct scm_ready_msg msg = { .tag = 'R', .t_start_ns = t_start_ns };
    scm_write_all(fd, &msg, sizeof(msg));
}

static inline int scm_wait_ready(int fd, int timeout_ms, int64_t *t_start_ns_out) {
    struct scm_ready_msg msg;
    memset(&msg, 0, sizeof(msg));
    if (!scm_read_all_timeout(fd, &msg, sizeof(msg), timeout_ms) || msg.tag != 'R') {
        return 0;
    }
    if (t_start_ns_out != NULL) {
        *t_start_ns_out = msg.t_start_ns;
    }
    return 1;
}

/*
 * Keep the child alive until the parent finishes waitpid(WCONTINUED) and closes
 * its write end, preventing fast exit from racing and consuming the continued
 * status report on loaded hosts.
 */
static inline void scm_child_wait_exit_gate(int rfd) {
    uint8_t b = 0;
    for (;;) {
        ssize_t n = read(rfd, &b, 1);
        if (n >= 0 || errno != EINTR) {
            return;
        }
    }
}

static inline char scm_read_proc_state(pid_t pid, pid_t tid) {
    char path[96];
    snprintf(path, sizeof(path), "/proc/%d/task/%d/stat", (int)pid, (int)tid);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        snprintf(path, sizeof(path), "/proc/%d/stat", (int)tid);
        fd = open(path, O_RDONLY | O_CLOEXEC);
        if (fd < 0) {
            return 0;
        }
    }
    char buf[512];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) {
        return 0;
    }
    buf[n] = '\0';
    char *rparen = strrchr(buf, ')');
    if (rparen == NULL || rparen[1] != ' ' || rparen[2] == '\0') {
        return 0;
    }
    return rparen[2];
}

static inline int scm_read_proc_syscall_nr(pid_t pid, pid_t tid, long *nr_out) {
    char path[96];
    snprintf(path, sizeof(path), "/proc/%d/task/%d/syscall", (int)pid, (int)tid);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return -1;
    }
    char buf[128];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) {
        return -1;
    }
    buf[n] = '\0';
    if (strncmp(buf, "running", 7) == 0) {
        return 0;
    }
    char *end = NULL;
    long v = strtol(buf, &end, 10);
    if (end == buf) {
        return -1;
    }
    *nr_out = v;
    return 1;
}

/*
 * Wait (bounded, zero sleeps) until thread (pid, tid) enters interruptible
 * sleep ('S') in kernel space AND /proc/<pid>/task/<tid>/syscall matches one
 * of the expected syscall numbers. Fails closed (returns 0) when
 * /proc/.../syscall is missing or unreadable, or when `allowed` is empty.
 */
static inline int scm_wait_blocked(pid_t pid, pid_t tid, const long *allowed, size_t n_allowed) {
    if (allowed == NULL || n_allowed == 0) {
        return 0;
    }
    int64_t deadline = scm_now_ns() + SCM_PROC_WAIT_CAP_MS * 1000000LL;
    while (scm_now_ns() < deadline) {
        char st = scm_read_proc_state(pid, tid);
        if (st == 'S') {
            long nr = -1;
            int sr = scm_read_proc_syscall_nr(pid, tid, &nr);
            if (sr == 1) {
                for (size_t i = 0; i < n_allowed; i++) {
                    if (nr == allowed[i]) {
                        return 1;
                    }
                }
            }
        }
        sched_yield();
    }
    return 0;
}

static inline int scm_wait_proc_state(pid_t pid, pid_t tid, char wanted) {
    int64_t deadline = scm_now_ns() + SCM_PROC_WAIT_CAP_MS * 1000000LL;
    while (scm_now_ns() < deadline) {
        char st = scm_read_proc_state(pid, tid);
        if (st == wanted || (wanted == 'T' && st == 't')) {
            return 1;
        }
        sched_yield();
    }
    return 0;
}

static inline int scm_wait_not_stopped(pid_t pid, pid_t tid) {
    int64_t deadline = scm_now_ns() + SCM_PROC_WAIT_CAP_MS * 1000000LL;
    while (scm_now_ns() < deadline) {
        char st = scm_read_proc_state(pid, tid);
        if (st != 0 && st != 'T' && st != 't') {
            return 1;
        }
        sched_yield();
    }
    return 0;
}

static inline pid_t scm_waitpid_retry(pid_t pid, int *status, int options) {
    for (;;) {
        pid_t w = waitpid(pid, status, options);
        if (w == -1 && errno == EINTR) {
            continue;
        }
        return w;
    }
}

static inline void scm_print_wait_stop(const char *prefix, pid_t w, pid_t expected, int st) {
    int ok = (w == expected) && WIFSTOPPED(st);
    int sig = ok ? WSTOPSIG(st) : 0;
    printf("%s_ok=%d %s_sig=%d\n", prefix, ok, prefix, sig);
    fflush(stdout);
}

static inline void scm_print_wait_cont(const char *prefix, pid_t w, pid_t expected, int st) {
    int ok = (w == expected) && WIFCONTINUED(st);
    printf("%s_ok=%d\n", prefix, ok);
    fflush(stdout);
}

static inline void scm_print_wait_exit(pid_t w, pid_t expected, int st) {
    int exited = (w == expected) && WIFEXITED(st);
    int code = exited ? WEXITSTATUS(st) : -1;
    int sig = (w == expected && WIFSIGNALED(st)) ? WTERMSIG(st) : 0;
    printf("child_exited=%d child_exit_code=%d child_term_sig=%d\n", exited, code, sig);
    fflush(stdout);
}

static volatile sig_atomic_t scm_active_child = 0;

static void scm_on_alarm(int sig) {
    (void)sig;
    pid_t child = (pid_t)scm_active_child;
    if (child > 0) {
        kill(child, SIGKILL);
    }
    _exit(142);
}

static inline void scm_setup_parent(void) {
    /*
     * Install an explicit SIGALRM handler because PID 1 in a Linux PID
     * namespace ignores signals with default disposition (including SIGALRM).
     */
    (void)scm_install_handler(SIGALRM, scm_on_alarm, 0);
    alarm(SCM_DEFAULT_ALARM_S);
    fflush(NULL);
}

static inline void scm_reap_on_fail(pid_t pid) {
    int saved_errno = errno;
    if (pid > 0) {
        kill(pid, SIGKILL);
        int st = 0;
        scm_waitpid_retry(pid, &st, 0);
    }
    errno = saved_errno;
}

static inline void scm_exit_precondition(pid_t pid, const char *reason) {
    scm_reap_on_fail(pid);
    fprintf(stderr, "precondition_failed=%s\n", reason);
    _exit(SCM_EXIT_PRECONDITION);
}

static inline void scm_require_blocked(
    pid_t pid, pid_t tid, const long *allowed, size_t n_allowed, const char *label) {
    if (!scm_wait_blocked(pid, tid, allowed, n_allowed)) {
        scm_exit_precondition(pid, label);
    }
    printf("%s=1\n", label);
    fflush(stdout);
}

static inline void scm_check_pre_stop_budget(
    pid_t pid, int64_t t_child_start_ns, int64_t t_stopped_ns, int64_t max_ms) {
    int64_t pre_stop_ms = (t_stopped_ns - t_child_start_ns) / 1000000LL;
    if (pre_stop_ms > max_ms) {
        scm_exit_precondition(pid, "pre_stop_delay");
    }
}

static inline void scm_check_stop_hold_budget(
    pid_t pid, int64_t t_stopped_ns, int64_t t_cont_ns, int64_t target_ms) {
    int64_t actual_ms = (t_cont_ns - t_stopped_ns) / 1000000LL;
    if (actual_ms > target_ms + SCM_STOP_HOLD_SLACK_MS) {
        scm_exit_precondition(pid, "stop_hold_overshoot");
    }
}

static inline int scm_futex_wait(int *addr, int val, const struct timespec *timeout, int is_private) {
    int op = FUTEX_WAIT | (is_private ? FUTEX_PRIVATE_FLAG : 0);
    errno = 0;
    long rv = syscall(SYS_futex, addr, op, val, timeout, NULL, 0);
    return (rv == -1L) ? errno : 0;
}

static inline struct scm_res scm_futex_wait_res(
    int *addr, int val, const struct timespec *timeout, int is_private) {
    int op = FUTEX_WAIT | (is_private ? FUTEX_PRIVATE_FLAG : 0);
    return scm_raw_syscall(SYS_futex, (long)addr, op, val, (long)timeout, 0, 0);
}

static inline struct scm_res scm_futex_wait_bitset_res(
    int *addr, int val, const struct timespec *timeout, int is_private, int is_realtime) {
    int op = FUTEX_WAIT_BITSET |
             (is_private ? FUTEX_PRIVATE_FLAG : 0) |
             (is_realtime ? FUTEX_CLOCK_REALTIME : 0);
    return scm_raw_syscall(
        SYS_futex, (long)addr, op, val, (long)timeout, 0, (long)FUTEX_BITSET_MATCH_ANY);
}

static inline int scm_futex_wake(int *addr, int count, int is_private) {
    int op = FUTEX_WAKE | (is_private ? FUTEX_PRIVATE_FLAG : 0);
    return (int)syscall(SYS_futex, addr, op, count, NULL, NULL, 0);
}

static inline void scm_cleanup_msgq(int qid) {
    if (qid >= 0) {
        msgctl(qid, IPC_RMID, NULL);
    }
}

static inline void scm_cleanup_sem(int sid) {
    if (sid >= 0) {
        semctl(sid, 0, IPC_RMID);
    }
}

static inline void scm_print_kmask_match(const char *label, scm_kset_t actual, scm_kset_t expected) {
    printf("%s_eq_expected=%d\n", label, actual.bits == expected.bits);
}

#endif /* SCM_COMMON_H */
