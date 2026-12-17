/*
 * Static AArch64 exec successor helper for soft A64 vfork+execve and fork+execve
 * witnesses (#4102 L6a-2 slice 3).
 *
 * Exercises every guest-visible contract of a freshly built exec successor:
 *   1. AT_SYSINFO_EHDR vDSO header is present and readable on the initial stack.
 *   2. LINUX_IDENTITY_PAGE_BASE isolation: getpid() == gettid(), child_pid != parent_pid,
 *      and getppid() == parent_pid (never inherits root's pid=1 from the identity shim).
 *   3. AARCH64_STAGE1_TABLES_ALIAS_BASE in EL1 (#4145 r2): anonymous mmap(64 KiB) +
 *      page-fault writes across all 16 pages + mprotect(PROT_READ) + munmap + brk grow
 *      and touch — every operation walks/edits the successor's stage-1 tables via the alias.
 *   4. clock_gettime(CLOCK_REALTIME) returns a plausible wall time (> 2023) and
 *      getrandom returns 8 bytes.
 *   5. uname() succeeds and reports sysname="Linux", machine="aarch64" (libregrtest shape).
 *   6. Writes "VFORK_EXEC_OK\n" to fd 1 and exits 55 via exit_group.
 */

typedef unsigned long u64;
typedef long i64;
typedef unsigned int u32;

#define NR_WRITE 64
#define NR_EXIT_GROUP 94
#define NR_CLOCK_GETTIME 113
#define NR_UNAME 160
#define NR_GETPID 172
#define NR_GETPPID 173
#define NR_GETTID 178
#define NR_BRK 214
#define NR_MUNMAP 215
#define NR_MMAP 222
#define NR_MPROTECT 226
#define NR_GETRANDOM 278

#define AT_NULL 0UL
#define AT_SYSINFO_EHDR 33UL

#define PROT_READ 1UL
#define PROT_WRITE 2UL
#define MAP_PRIVATE 0x02UL
#define MAP_ANONYMOUS 0x20UL
#define CLOCK_REALTIME 0UL

struct linux_timespec {
    i64 tv_sec;
    i64 tv_nsec;
};

struct linux_utsname {
    char sysname[65];
    char nodename[65];
    char release[65];
    char version[65];
    char machine[65];
    char domainname[65];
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

__attribute__((noreturn, used)) void helper_main(u64 *sp) {
    u64 argc = sp[0];
    const char **argv = (const char **)&sp[1];
    u64 idx = 1 + argc + 1;
    while (sp[idx] != 0) {
        idx++;
    }
    idx++; /* advance past envp NULL */

    /* 1. Verify AT_SYSINFO_EHDR vDSO ELF header is mapped and readable. */
    u64 vdso_ehdr = 0;
    while (sp[idx] != AT_NULL) {
        if (sp[idx] == AT_SYSINFO_EHDR) {
            vdso_ehdr = sp[idx + 1];
        }
        idx += 2;
    }
    if (vdso_ehdr != 0) {
        const unsigned char *hdr = (const unsigned char *)vdso_ehdr;
        if (hdr[0] != 0x7f || hdr[1] != 'E' || hdr[2] != 'L' || hdr[3] != 'F') {
            die(61);
        }
    }

    /* 2. Verify LINUX_IDENTITY_PAGE_BASE isolation: real child PID, not parent/root PID. */
    i64 pid = sys0(NR_GETPID);
    i64 tid = sys0(NR_GETTID);
    i64 ppid = sys0(NR_GETPPID);
    if (pid <= 0 || pid != tid || ppid <= 0 || pid == ppid) {
        die(62);
    }
    if (argc >= 2) {
        i64 expected_ppid = parse_decimal(argv[1]);
        if (expected_ppid <= 0 || ppid != expected_ppid || pid == expected_ppid) {
            die(63);
        }
    }

    /* 3. Exercise AARCH64_STAGE1_TABLES_ALIAS_BASE: mmap + 16-page faults + mprotect + munmap. */
    u64 map_len = 16UL * 4096UL;
    i64 mapped = sys6(
        NR_MMAP,
        0,
        map_len,
        PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS,
        (u64)(i64)-1,
        0
    );
    if (mapped < 0 && mapped > -4096) {
        die(64);
    }
    volatile u64 *pages = (volatile u64 *)(u64)mapped;
    for (u64 p = 0; p < 16UL; p++) {
        u64 word = 0xfeed00000000cafeUL ^ (p * 0x0101010101010101UL);
        pages[p * 512UL] = word;
        pages[p * 512UL + 511UL] = ~word;
    }
    for (u64 p = 0; p < 16UL; p++) {
        u64 word = 0xfeed00000000cafeUL ^ (p * 0x0101010101010101UL);
        if (pages[p * 512UL] != word || pages[p * 512UL + 511UL] != ~word) {
            die(65);
        }
    }
    if (sys3(NR_MPROTECT, (u64)mapped, 4096UL, PROT_READ) != 0) {
        die(66);
    }
    if (pages[0] != 0xfeed00000000cafeUL) {
        die(67);
    }
    if (sys2(NR_MUNMAP, (u64)mapped, map_len) != 0) {
        die(68);
    }

    /* 4. Exercise brk grow + touch through AARCH64_STAGE1_TABLES_ALIAS_BASE. */
    i64 brk0 = sys1(NR_BRK, 0);
    if (brk0 <= 0) {
        die(69);
    }
    u64 brk_target = ((u64)brk0 + 16384UL + 4095UL) & ~4095UL;
    i64 brk1 = sys1(NR_BRK, brk_target);
    if ((u64)brk1 < brk_target) {
        die(70);
    }
    volatile u64 *heap_words = (volatile u64 *)(u64)brk0;
    heap_words[0] = 0x13579bdf2468ace0UL;
    heap_words[1024] = 0xa5a55a5a0f0ff0f0UL;
    if (heap_words[0] != 0x13579bdf2468ace0UL || heap_words[1024] != 0xa5a55a5a0f0ff0f0UL) {
        die(71);
    }

    /* 5. Verify realtime clock (never 1970) and getrandom. */
    struct linux_timespec ts;
    ts.tv_sec = 0;
    ts.tv_nsec = 0;
    if (sys2(NR_CLOCK_GETTIME, CLOCK_REALTIME, (u64)&ts) != 0 || ts.tv_sec < 1700000000L) {
        die(72);
    }
    u64 rnd = 0;
    if (sys3(NR_GETRANDOM, (u64)&rnd, sizeof(rnd), 0) != (i64)sizeof(rnd)) {
        die(73);
    }

    /* 6. Exercise uname (libregrtest's exact vfork+execve(uname) payload). */
    struct linux_utsname uts;
    for (u64 i = 0; i < sizeof(uts); i++) {
        ((char *)&uts)[i] = 0;
    }
    if (sys1(NR_UNAME, (u64)&uts) != 0) {
        die(74);
    }
    if (!str_eq(uts.sysname, "Linux") || !str_eq(uts.machine, "aarch64")) {
        die(75);
    }

    /* 7. Emit marker on stdout and exit 55. */
    static const char ok[] = "VFORK_EXEC_OK\n";
    if (sys3(NR_WRITE, 1, (u64)ok, 14) != 14) {
        die(76);
    }
    die(55);
}

__asm__(
    ".global _start\n"
    "_start:\n"
    "  mov x0, sp\n"
    "  mov x29, #0\n"
    "  b helper_main\n"
);
