/*
 * Static AArch64 run-root execve witnesses for soft A64 (#4225, #3948 L6b).
 *
 * One source, four binaries; the mode is the binary's own name (argv[0]):
 *
 *   /root_exec_threaded   Two live threads. The root (thread group leader)
 *                         spawns a CLONE_THREAD worker that parks on a futex
 *                         word nobody wakes, then execs
 *                         `/root_exec_successor threaded <pid> <worker tid>`.
 *                         execve(2): every other thread of the group is
 *                         destroyed and the successor keeps the pid. The
 *                         successor checks `tgkill(pid, worker, 0) == -ESRCH`
 *                         and exits 42.
 *
 *   /root_exec_fail       Two live threads. execve("/missing") must return
 *                         -ENOENT and execve("/not_elf") (mode 0755, not an
 *                         ELF, no `#!`) -ENOEXEC: both fail before the point
 *                         of no return, so the caller resumes intact. It then
 *                         proves the predecessor survived: its memory
 *                         pattern, its close-on-exec pipe (still open, still
 *                         carrying a byte), and its live worker, which it
 *                         releases and joins on the cleared tid word. Prints
 *                         EXEC_FAIL_SURVIVED and exits 0.
 *
 *   /root_exec_release    Release after commit. Opens one close-on-exec pipe
 *                         and one inheritable pipe holding 'K', maps a fixed
 *                         page, then execs `/root_exec_successor release ...`.
 *                         The successor sees both close-on-exec ends closed
 *                         (EBADF), reads 'K', finds the predecessor's fixed
 *                         page gone (mprotect -ENOMEM), and execs itself
 *                         again (`chain`): a second retarget from the first
 *                         successor, which exits 43.
 *
 *   /root_exec_worker_exec  Two live threads; the CLONE_THREAD worker, not
 *                         the leader, execs. Its thread holds no custody of
 *                         the root's seat, so the ring leaves the exec
 *                         unrouted: a counted -ENOSYS, never a host forward
 *                         that would kill the run. The worker reports it,
 *                         the leader finds itself and the worker intact,
 *                         releases and joins the worker, prints
 *                         WORKER_EXEC_ENOSYS and exits 0.
 *
 * Exits 20..59 name the predecessor's failed check; the successor's are in
 * a64_root_exec_successor.c. No sleeps, no sched_yield.
 */

typedef unsigned long u64;
typedef long i64;
typedef unsigned int u32;

#define NR_FCNTL 25
#define NR_CLOSE 57
#define NR_PIPE2 59
#define NR_READ 63
#define NR_WRITE 64
#define NR_EXIT 93
#define NR_EXIT_GROUP 94
#define NR_FUTEX 98
#define NR_TGKILL 131
#define NR_GETPID 172
#define NR_GETTID 178
#define NR_CLONE 220
#define NR_EXECVE 221
#define NR_MMAP 222

#define CLONE_VM 0x00000100UL
#define CLONE_FS 0x00000200UL
#define CLONE_FILES 0x00000400UL
#define CLONE_SIGHAND 0x00000800UL
#define CLONE_THREAD 0x00010000UL
#define CLONE_SYSVSEM 0x00040000UL
#define CLONE_CHILD_CLEARTID 0x00200000UL
#define CLONE_CHILD_SETTID 0x01000000UL

#define O_CLOEXEC 0x80000UL
#define F_GETFD 1UL
#define FD_CLOEXEC 1
#define FUTEX_WAIT 0UL
#define PROT_READ 1UL
#define PROT_WRITE 2UL
#define MAP_PRIVATE 0x02UL
#define MAP_FIXED 0x10UL
#define MAP_ANONYMOUS 0x20UL

#define ENOENT 2
#define EINTR 4
#define ENOEXEC 8
#define EAGAIN 11
#define ENOSYS 38

/* The predecessor's fixed page; the release successor must not see it. */
#define RELEASE_PAGE 0x5a000000UL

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

static i64 read_retry(int fd, char *buf, u64 len) {
    i64 r;
    do {
        r = sys3(NR_READ, (u64)fd, (u64)buf, len);
    } while (r == -EINTR);
    return r;
}

static u64 str_len(const char *s) {
    u64 n = 0;
    while (s[n]) {
        n++;
    }
    return n;
}

/* The binary's own name: the last path component of argv[0]. */
static const char *base_name(const char *path) {
    const char *base = path;
    for (const char *p = path; *p; p++) {
        if (*p == '/') {
            base = p + 1;
        }
    }
    return base;
}

static int str_eq(const char *a, const char *b) {
    while (*a && *b) {
        if (*a != *b) {
            return 0;
        }
        a++;
        b++;
    }
    return *a == *b;
}

/* Decimal of a non-negative value into `buf` (at least 21 bytes). */
static char *decimal(char *buf, u64 value) {
    char tmp[21];
    u64 n = 0;
    do {
        tmp[n++] = (char)('0' + value % 10);
        value /= 10;
    } while (value != 0);
    for (u64 i = 0; i < n; i++) {
        buf[i] = tmp[n - 1 - i];
    }
    buf[n] = 0;
    return buf;
}

/* A failed check on an exec's return names the errno it returned on stderr
 * (`EXEC_ERRNO <n>`), then exits with the check's code: the harness keeps
 * the guest's stderr in its failure message. */
static __attribute__((noreturn)) void die_exec(u64 code, i64 r) {
    /* `EXEC_ERRNO <n>` for an errno; `EXEC_RETURNED <value>` for any
     * other return (a non-negative x0 the exec should never leave). */
    static const char errno_tag[] = "EXEC_ERRNO ";
    static const char value_tag[] = "EXEC_RETURNED ";
    char text[22];
    int is_errno = r < 0 && r > -4096;
    decimal(text, is_errno ? (u64)(-r) : (u64)r);
    u64 len = str_len(text);
    text[len] = '\n';
    if (is_errno) {
        sys3(NR_WRITE, 2, (u64)errno_tag, sizeof(errno_tag) - 1);
    } else {
        sys3(NR_WRITE, 2, (u64)value_tag, sizeof(value_tag) - 1);
    }
    sys3(NR_WRITE, 2, (u64)text, len + 1);
    /* The argv[0] path pointer, for comparison with a returned value. */
    static const char path_tag[] = "EXEC_PATH_PTR ";
    decimal(text, (u64)"/root_exec_successor");
    len = str_len(text);
    text[len] = '\n';
    sys3(NR_WRITE, 2, (u64)path_tag, sizeof(path_tag) - 1);
    sys3(NR_WRITE, 2, (u64)text, len + 1);
    decimal(text, (u64)"/missing");
    len = str_len(text);
    text[len] = '\n';
    sys3(NR_WRITE, 2, (u64)path_tag, sizeof(path_tag) - 1);
    sys3(NR_WRITE, 2, (u64)text, len + 1);
    die(code);
}

/* A stage marker on the guest's stderr (`<tag>\n`): a run that dies past
 * one names how far it got. */
static void mark(const char *tag) {
    sys3(NR_WRITE, 2, (u64)tag, str_len(tag));
}

static int ready_pipe[2];
static int go_pipe[2];
static volatile u32 worker_tid = 1;
/* A word nobody changes: the threaded worker parks on it until exec. */
static volatile u32 never_woken = 0;
/* 0: park forever (threaded); 1: wait for 'G' then exit (fail); 2: exec,
 * report the result, then wait for 'G' and exit (worker exec). */
static volatile u32 worker_mode = 0;
static volatile u64 predecessor_pattern = 0;
__attribute__((aligned(16))) static unsigned char worker_stack[32768];

static __attribute__((noreturn, used)) void worker_entry(void) {
    char ready = 'W';
    if (sys3(NR_WRITE, (u64)ready_pipe[1], (u64)&ready, 1) != 1) {
        sys1(NR_EXIT, 1);
    }
    u32 mode = __atomic_load_n(&worker_mode, __ATOMIC_ACQUIRE);
    if (mode == 0) {
        for (;;) {
            sys4(NR_FUTEX, (u64)&never_woken, FUTEX_WAIT, 0, 0);
        }
    }
    if (mode == 2) {
        /* The non-leader's exec: 'N' for the counted -ENOSYS, else 'X'. */
        char *const argv[] = {"/root_exec_successor", "worker", 0};
        char *const env[] = {0};
        i64 r = sys3(NR_EXECVE, (u64)"/root_exec_successor", (u64)argv, (u64)env);
        char verdict = r == -ENOSYS ? 'N' : 'X';
        if (sys3(NR_WRITE, (u64)ready_pipe[1], (u64)&verdict, 1) != 1) {
            sys1(NR_EXIT, 1);
        }
    }
    char go = 0;
    if (read_retry(go_pipe[0], &go, 1) != 1 || go != 'G') {
        sys1(NR_EXIT, 1);
    }
    char done = 'D';
    if (sys3(NR_WRITE, (u64)ready_pipe[1], (u64)&done, 1) != 1) {
        sys1(NR_EXIT, 1);
    }
    sys1(NR_EXIT, 0);
    for (;;) {
        __asm__ volatile("brk #0");
    }
}

static i64 spawn_worker(void) {
    u64 flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD
                | CLONE_SYSVSEM | CLONE_CHILD_SETTID | CLONE_CHILD_CLEARTID;
    u64 stack_top = (u64)(worker_stack + sizeof(worker_stack));
    register u64 x0 __asm__("x0") = flags;
    register u64 x1 __asm__("x1") = stack_top;
    register u64 x2 __asm__("x2") = 0;
    register u64 x3 __asm__("x3") = 0;
    register u64 x4 __asm__("x4") = (u64)&worker_tid;
    register u64 x8 __asm__("x8") = NR_CLONE;
    __asm__ volatile(
        "svc #0\n"
        "cbnz x0, 1f\n"
        "mov x29, #0\n"
        "bl worker_entry\n"
        "brk #0\n"
        "1:\n"
        : "+r"(x0)
        : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x8)
        : "memory", "x30");
    return (i64)x0;
}

/* Start the worker and wait for its 'W': both threads are live. */
static i64 two_live_threads(u32 mode) {
    if (sys2(NR_PIPE2, (u64)ready_pipe, 0) != 0 || sys2(NR_PIPE2, (u64)go_pipe, 0) != 0) {
        die(20);
    }
    __atomic_store_n(&worker_mode, mode, __ATOMIC_RELEASE);
    i64 tid = spawn_worker();
    char ready = 0;
    mark("MARK ready_read_before\n");
    i64 got = tid > 0 ? read_retry(ready_pipe[0], &ready, 1) : -1;
    mark("MARK ready_read_after\n");
    if (tid <= 0 || got != 1 || ready != 'W'
        || __atomic_load_n(&worker_tid, __ATOMIC_ACQUIRE) != (u32)tid)
    {
        die(21);
    }
    return tid;
}

static char *const empty_env[] = {0};

static __attribute__((noreturn)) void run_threaded(void) {
    i64 pid = sys0(NR_GETPID);
    if (pid <= 0 || sys0(NR_GETTID) != pid) {
        die(22);
    }
    i64 worker = two_live_threads(0);
    char pid_text[21];
    char worker_text[21];
    char *const argv[] = {
        "/root_exec_successor",
        "threaded",
        decimal(pid_text, (u64)pid),
        decimal(worker_text, (u64)worker),
        0,
    };
    mark("MARK exec_before\n");
    i64 r = sys3(NR_EXECVE, (u64)"/root_exec_successor", (u64)argv, (u64)empty_env);
    /* Only a failed exec returns. */
    die_exec(r == -ENOENT ? 23 : 24, r);
}

static __attribute__((noreturn)) void run_fail(void) {
    i64 pid = sys0(NR_GETPID);
    __atomic_store_n(&predecessor_pattern, 0x4225c0de5eedf00dUL, __ATOMIC_RELEASE);
    i64 page = sys6(NR_MMAP, 0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS,
                    (u64)(i64)-1, 0);
    if (page < 0 && page > -4096) {
        die(30);
    }
    volatile u64 *words = (volatile u64 *)(u64)page;
    words[0] = 0x0123456789abcdefUL;
    words[511] = 0xfedcba9876543210UL;
    int cloexec[2];
    if (sys2(NR_PIPE2, (u64)cloexec, O_CLOEXEC) != 0) {
        die(31);
    }
    i64 worker = two_live_threads(1);

    char *const argv[] = {"/missing", 0};
    mark("MARK exec_before\n");
    i64 missing = sys3(NR_EXECVE, (u64)"/missing", (u64)argv, (u64)empty_env);
    if (missing != -ENOENT) {
        die_exec(32, missing);
    }
    char *const not_elf_argv[] = {"/not_elf", 0};
    i64 not_elf = sys3(NR_EXECVE, (u64)"/not_elf", (u64)not_elf_argv, (u64)empty_env);
    if (not_elf != -ENOEXEC) {
        die_exec(33, not_elf);
    }

    /* The predecessor survived both failures intact. */
    if (sys0(NR_GETPID) != pid || sys0(NR_GETTID) != pid) {
        die(34);
    }
    if (__atomic_load_n(&predecessor_pattern, __ATOMIC_ACQUIRE) != 0x4225c0de5eedf00dUL
        || words[0] != 0x0123456789abcdefUL || words[511] != 0xfedcba9876543210UL)
    {
        die(35);
    }
    if (sys2(NR_FCNTL, (u64)cloexec[0], F_GETFD) != FD_CLOEXEC
        || sys2(NR_FCNTL, (u64)cloexec[1], F_GETFD) != FD_CLOEXEC)
    {
        die(36);
    }
    char probe = 'P';
    char got = 0;
    if (sys3(NR_WRITE, (u64)cloexec[1], (u64)&probe, 1) != 1
        || read_retry(cloexec[0], &got, 1) != 1 || got != 'P')
    {
        die(37);
    }
    if (sys3(NR_TGKILL, (u64)pid, (u64)worker, 0) != 0) {
        die(38);
    }
    /* Release the live worker and join it on its cleared tid word. */
    char go = 'G';
    char done = 0;
    if (sys3(NR_WRITE, (u64)go_pipe[1], (u64)&go, 1) != 1
        || read_retry(ready_pipe[0], &done, 1) != 1 || done != 'D')
    {
        die(39);
    }
    for (;;) {
        u32 cur = __atomic_load_n(&worker_tid, __ATOMIC_ACQUIRE);
        if (cur == 0) {
            break;
        }
        i64 r = sys4(NR_FUTEX, (u64)&worker_tid, FUTEX_WAIT, cur, 0);
        if (r != 0 && r != -EAGAIN && r != -EINTR) {
            die(40);
        }
    }
    static const char ok[] = "EXEC_FAIL_SURVIVED\n";
    if (sys3(NR_WRITE, 1, (u64)ok, sizeof(ok) - 1) != (i64)(sizeof(ok) - 1)) {
        die(41);
    }
    die(0);
}

static __attribute__((noreturn)) void run_release(void) {
    i64 pid = sys0(NR_GETPID);
    int cloexec[2];
    int inherited[2];
    if (sys2(NR_PIPE2, (u64)cloexec, O_CLOEXEC) != 0 || sys2(NR_PIPE2, (u64)inherited, 0) != 0) {
        die(50);
    }
    char k = 'K';
    if (sys3(NR_WRITE, (u64)inherited[1], (u64)&k, 1) != 1) {
        die(51);
    }
    mark("MARK release_mmap_before\n");
    i64 page = sys6(NR_MMAP, RELEASE_PAGE, 4096, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, (u64)(i64)-1, 0);
    mark("MARK release_mmap_after\n");
    if (page != (i64)RELEASE_PAGE) {
        die_exec(52, page);
    }
    *(volatile u64 *)RELEASE_PAGE = 0x4225feedUL;
    mark("MARK release_page_touched\n");
    char pid_text[21];
    char cloexec_read[21];
    char cloexec_write[21];
    char inherited_read[21];
    char *const argv[] = {
        "/root_exec_successor",
        "release",
        decimal(pid_text, (u64)pid),
        decimal(cloexec_read, (u64)cloexec[0]),
        decimal(cloexec_write, (u64)cloexec[1]),
        decimal(inherited_read, (u64)inherited[0]),
        0,
    };
    i64 r = sys3(NR_EXECVE, (u64)"/root_exec_successor", (u64)argv, (u64)empty_env);
    die_exec(r == -ENOENT ? 53 : 54, r);
}

static __attribute__((noreturn)) void run_worker_exec(void) {
    i64 pid = sys0(NR_GETPID);
    if (pid <= 0 || sys0(NR_GETTID) != pid) {
        die(55);
    }
    i64 worker = two_live_threads(2);
    char verdict = 0;
    if (read_retry(ready_pipe[0], &verdict, 1) != 1 || verdict != 'N') {
        die(56);
    }
    /* The leader is untouched and its worker still lives. */
    if (sys0(NR_GETPID) != pid || sys0(NR_GETTID) != pid
        || sys3(NR_TGKILL, (u64)pid, (u64)worker, 0) != 0)
    {
        die(57);
    }
    char go = 'G';
    char done = 0;
    if (sys3(NR_WRITE, (u64)go_pipe[1], (u64)&go, 1) != 1
        || read_retry(ready_pipe[0], &done, 1) != 1 || done != 'D')
    {
        die(58);
    }
    for (;;) {
        u32 cur = __atomic_load_n(&worker_tid, __ATOMIC_ACQUIRE);
        if (cur == 0) {
            break;
        }
        i64 r = sys4(NR_FUTEX, (u64)&worker_tid, FUTEX_WAIT, cur, 0);
        if (r != 0 && r != -EAGAIN && r != -EINTR) {
            die(58);
        }
    }
    static const char ok[] = "WORKER_EXEC_ENOSYS\n";
    if (sys3(NR_WRITE, 1, (u64)ok, sizeof(ok) - 1) != (i64)(sizeof(ok) - 1)) {
        die(59);
    }
    die(0);
}

__attribute__((noreturn, used)) void root_exec_main(u64 *sp) {
    u64 argc = sp[0];
    const char **argv = (const char **)&sp[1];
    if (argc < 1 || argv[0] == 0 || str_len(argv[0]) == 0) {
        die(25);
    }
    const char *mode = base_name(argv[0]);
    if (str_eq(mode, "root_exec_threaded")) {
        run_threaded();
    }
    if (str_eq(mode, "root_exec_fail")) {
        run_fail();
    }
    if (str_eq(mode, "root_exec_release")) {
        run_release();
    }
    if (str_eq(mode, "root_exec_worker_exec")) {
        run_worker_exec();
    }
    die(26);
}

__asm__(
    ".global _start\n"
    "_start:\n"
    "  mov x0, sp\n"
    "  mov x29, #0\n"
    "  b root_exec_main\n"
);
