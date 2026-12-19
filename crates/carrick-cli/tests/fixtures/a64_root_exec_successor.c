/*
 * Static AArch64 exec successor for the soft A64 run-root execve witnesses
 * (#4225, #3948 L6b); its predecessor is a64_root_exec.c. The mode is
 * argv[1]:
 *
 *   threaded <pid> <worker tid>
 *       The successor keeps the caller's pid and is single-threaded:
 *       getpid() == gettid() == <pid>, and the predecessor's worker is gone
 *       (tgkill(pid, worker, 0) == -ESRCH). Prints ROOT_EXEC_THREADED_OK,
 *       exits 42.
 *
 *   release <pid> <cloexec read> <cloexec write> <inherited read>
 *       The predecessor's close-on-exec descriptors are closed (EBADF), its
 *       inherited pipe still holds 'K', and its fixed page is gone
 *       (mprotect -ENOMEM). Then it execs itself again with `chain <pid>`.
 *
 *   chain <pid>
 *       A second exec retarget from a committed successor: same pid, single
 *       thread. Prints ROOT_EXEC_RELEASE_OK, exits 43.
 *
 * Exits 60..89 name the failed check.
 */

typedef unsigned long u64;
typedef long i64;

#define NR_FCNTL 25
#define NR_READ 63
#define NR_WRITE 64
#define NR_EXIT_GROUP 94
#define NR_TGKILL 131
#define NR_GETPID 172
#define NR_GETTID 178
#define NR_EXECVE 221
#define NR_MPROTECT 226

#define F_GETFD 1UL
#define PROT_READ 1UL
#define EINTR 4
#define EBADF 9
#define ENOMEM 12
#define ESRCH 3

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

static __attribute__((noreturn)) void die(u64 code) {
    sys1(NR_EXIT_GROUP, code);
    for (;;) {
        __asm__ volatile("brk #0");
    }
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

static i64 parse_decimal(const char *s) {
    if (!s || !*s) {
        return -1;
    }
    i64 v = 0;
    while (*s) {
        if (*s < '0' || *s > '9') {
            return -1;
        }
        v = v * 10 + (*s - '0');
        s++;
    }
    return v;
}

static void write_out(const char *s, u64 len) {
    if (sys3(NR_WRITE, 1, (u64)s, len) != (i64)len) {
        die(60);
    }
}

/* A stage marker on the guest's stderr: `<tag> <value>`, the value as a
 * signed decimal. The harness keeps stderr in its failure message, so a run
 * that dies past a marker names the call it died in. */
static void note(const char *tag, i64 value) {
    char text[24];
    u64 n = 0;
    u64 magnitude = value < 0 ? (u64)(-value) : (u64)value;
    char digits[21];
    u64 d = 0;
    do {
        digits[d++] = (char)('0' + magnitude % 10);
        magnitude /= 10;
    } while (magnitude != 0);
    if (value < 0) {
        text[n++] = '-';
    }
    while (d > 0) {
        text[n++] = digits[--d];
    }
    text[n++] = '\n';
    u64 tag_len = 0;
    while (tag[tag_len]) {
        tag_len++;
    }
    sys3(NR_WRITE, 2, (u64)tag, tag_len);
    sys3(NR_WRITE, 2, (u64)text, n);
}

/* The exec kept the caller's pid, and only the calling thread remains. */
static void check_identity(const char *pid_text) {
    i64 expected = parse_decimal(pid_text);
    i64 pid = sys0(NR_GETPID);
    if (expected <= 0 || pid != expected || sys0(NR_GETTID) != pid) {
        die(61);
    }
}

static char *const empty_env[] = {0};

__attribute__((noreturn, used)) void successor_main(u64 *sp) {
    u64 argc = sp[0];
    const char **argv = (const char **)&sp[1];
    if (argc < 3) {
        die(62);
    }
    const char *mode = argv[1];
    note("SUCCESSOR_ENTERED ", (i64)argc);
    check_identity(argv[2]);
    i64 pid = sys0(NR_GETPID);

    if (str_eq(mode, "threaded")) {
        i64 worker = argc >= 4 ? parse_decimal(argv[3]) : -1;
        if (worker <= 0 || worker == pid) {
            die(63);
        }
        if (sys3(NR_TGKILL, (u64)pid, (u64)worker, 0) != -ESRCH) {
            die(64);
        }
        static const char ok[] = "ROOT_EXEC_THREADED_OK\n";
        write_out(ok, sizeof(ok) - 1);
        die(42);
    }

    if (str_eq(mode, "release")) {
        if (argc < 6) {
            die(65);
        }
        i64 cloexec_read = parse_decimal(argv[3]);
        i64 cloexec_write = parse_decimal(argv[4]);
        i64 inherited_read = parse_decimal(argv[5]);
        if (cloexec_read < 0 || cloexec_write < 0 || inherited_read < 0) {
            die(66);
        }
        if (sys2(NR_FCNTL, (u64)cloexec_read, F_GETFD) != -EBADF
            || sys2(NR_FCNTL, (u64)cloexec_write, F_GETFD) != -EBADF)
        {
            die(67);
        }
        char k = 0;
        i64 got;
        do {
            got = sys3(NR_READ, (u64)inherited_read, (u64)&k, 1);
        } while (got == -EINTR);
        if (got != 1 || k != 'K') {
            die(68);
        }
        note("RELEASE_STAGE mprotect ", NR_MPROTECT);
        i64 protected = sys3(NR_MPROTECT, RELEASE_PAGE, 4096, PROT_READ);
        note("RELEASE_MPROTECT ", protected);
        if (protected != -ENOMEM) {
            die(69);
        }
        note("RELEASE_STAGE chain ", NR_EXECVE);
        char *const chain_argv[] = {"/root_exec_successor", "chain", (char *)argv[2], 0};
        i64 r = sys3(NR_EXECVE, (u64)"/root_exec_successor", (u64)chain_argv, (u64)empty_env);
        note("RELEASE_CHAIN_EXEC ", r);
        die(70);
    }

    if (str_eq(mode, "chain")) {
        static const char ok[] = "ROOT_EXEC_RELEASE_OK\n";
        write_out(ok, sizeof(ok) - 1);
        die(43);
    }

    die(71);
}

__asm__(
    ".global _start\n"
    "_start:\n"
    "  mov x0, sp\n"
    "  mov x29, #0\n"
    "  b successor_main\n"
);
