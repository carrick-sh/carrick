/*
 * #3415: fork(2) inherits an anonymous mapping whose page neither process
 * has touched. mmap(2): MAP_PRIVATE|MAP_ANONYMOUS pages read as zero and a
 * private mapping's stores are invisible to every other process; fork(2):
 * the child gets a copy of the parent's address space, so after the fork
 * each process's first store to an untouched private page lands in its own
 * page. A MAP_SHARED|MAP_ANONYMOUS mapping is the same object in both, so
 * each process sees the other's stores.
 *
 * Every case keeps both processes alive across the stores it checks and
 * orders them with pipes (no sleeps, no polling). Each case runs on its own
 * fresh mapping; a failing case prints `FAIL <case> <stage> got=.. want=..`
 * and the run continues, so one red case does not hide another. The exit
 * status is the number of failed cases; `FORK_UNTOUCHED_OK` is printed only
 * when none fails.
 *
 *   w12_child_write     the parent never touches the page; only the child
 *                       writes it (the #3415 reproduction). The parent then
 *                       reads zero.
 *   both_write_private  child writes 'C', then the parent writes 'P'; each
 *                       sees only its own bytes.
 *   parent_first        the parent writes 'P' first; the child still reads
 *                       zero, then writes 'C'; each sees only its own bytes.
 *   mixed_pages         four private pages, page 1 written ('A') before the
 *                       fork and pages 0, 2 and 3 untouched; the child writes
 *                       every page, the parent keeps 'A' and zeros.
 *   copyout_before_fork the kernel's uname(2) copyout makes the page's only
 *                       store before the fork; the child reads "Linux" and
 *                       writes 'C', the parent still reads "Linux".
 *   host_copyout_before_fork
 *                       as above with read(2) of a file, whose copyout the
 *                       host makes: bytes the kernel stored are the
 *                       parent's, however the page's first store came.
 *   host_copyout_reused, host_copyout_reused_none
 *                       the same where the page had an earlier life: mapped
 *                       again at an address just unmapped, or reserved there
 *                       PROT_NONE and then made writable.
 *   shared_anon         MAP_SHARED|MAP_ANONYMOUS, untouched at fork: the
 *                       child writes 'S' and the parent sees it, the parent
 *                       writes 'T' and the child sees it. The parent still
 *                       reads 'T' once the child is reaped.
 *   shared_parent_first the same with the parent's store first after the
 *                       fork; the child's bytes outlive the child.
 *   shared_parent_unmaps
 *                       the parent unmaps the page while the child lives,
 *                       and maps and writes another; the child's page is
 *                       still its own object.
 *   shared_fixed        shared_anon with MAP_FIXED over a private
 *                       reservation, as a program placing shared memory at
 *                       a chosen address maps it.
 *   shared_hinted       shared_anon at a high address the program only
 *                       hints at.
 *   shared_prot_none    a shared PROT_NONE mapping each process makes
 *                       writable after the fork is still one object.
 *   shared_fixed_none, shared_hinted_none
 *                       the same with MAP_FIXED, and at a hinted address.
 *   shared_data_none, shared_fixed_data_none
 *                       shared_prot_none and shared_fixed_none where the
 *                       parent wrote the page before it made it PROT_NONE:
 *                       the child reads the parent's bytes.
 *   prot_none_untouched a PROT_NONE private mapping (a reservation, as
 *                       allocators make one) neither process touched: each
 *                       makes it writable after the fork, reads zero and
 *                       sees only its own store.
 *   prot_none_rw_untouched
 *                       the same for a read-write mapping made PROT_NONE
 *                       before anything touched it.
 *   prot_none_data      a page the parent wrote and then made PROT_NONE:
 *                       the child makes it writable and reads the parent's
 *                       bytes, then each sees only its own store.
 *   prot_none_image_data
 *                       the same for a page of the program's own writable
 *                       data, a private file mapping.
 *   prot_none_toggled   the same, made accessible and PROT_NONE once more
 *                       before the fork without another store.
 *   prot_none_copyout   the same where the page's only store is a read(2) of
 *                       a file: the kernel's bytes are the parent's too.
 *   prot_none_arena     the same for one page in the middle of a 4 MiB
 *                       PROT_NONE reservation, as an allocator's arena
 *                       shrinks: the page beside it still reads zero.
 *   prot_none_child_data
 *                       the same one generation down: the child writes the
 *                       page its parent never touched, and its own child is
 *                       owed those bytes.
 *
 * A case may be refused: a syscall Linux serves answers an error, or the
 * child dies on its access. The case then prints `REFUSED <case> <side>
 * <stage> got=..` on stdout and never counts as a match; the caller decides
 * which refusals it knows. Wrong bytes are never a refusal: they print
 * `FAIL` and fail the run.
 *
 * Raw syscalls, no libc: the same source builds for aarch64 (soft-a64,
 * HVF) and x86_64 (KVM, and natively as the oracle). Written against the
 * mmap(2), mprotect(2), fork(2), pipe(2), open(2) and wait4(2)
 * man pages only.
 */
typedef unsigned long u64;
typedef long i64;

#define PAGE 4096UL
#define PROT_NONE 0
#define PROT_READ 1
#define PROT_WRITE 2
#define MAP_SHARED 0x01
#define MIB (1024 * 1024)
#define MAP_PRIVATE 0x02
#define MAP_FIXED 0x10
#define MAP_ANONYMOUS 0x20
#define EINTR 4
#define SIGCHLD 17
#define SIGSEGV 11
#define AT_FDCWD -100

#if defined(__aarch64__)
#define NR_OPENAT 56
#define NR_CLOSE 57
#define NR_PIPE2 59
#define NR_READ 63
#define NR_WRITE 64
#define NR_EXIT_GROUP 94
#define NR_MUNMAP 215
#define NR_CLONE 220
#define NR_MMAP 222
#define NR_MPROTECT 226
#define NR_UNAME 160
#define NR_WAIT4 260

static inline i64 sc6(u64 nr, u64 a0, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5) {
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
static inline i64 sys_fork(void) {
    return sc6(NR_CLONE, SIGCHLD, 0, 0, 0, 0, 0);
}
/* The kernel enters `_start` with the argument vector on a 16-byte aligned
 * stack: argc, then argv. */
__asm__(".globl _start\n_start:\n\tmov x0, sp\n\tbl start\n");
#elif defined(__x86_64__)
#define NR_READ 0
#define NR_WRITE 1
#define NR_CLOSE 3
#define NR_MMAP 9
#define NR_MPROTECT 10
#define NR_MUNMAP 11
#define NR_FORK 57
#define NR_UNAME 63
#define NR_WAIT4 61
#define NR_EXIT_GROUP 231
#define NR_OPENAT 257
#define NR_PIPE2 293

static inline i64 sc6(u64 nr, u64 a0, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5) {
    register u64 r10 __asm__("r10") = a3;
    register u64 r8 __asm__("r8") = a4;
    register u64 r9 __asm__("r9") = a5;
    i64 ret;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(nr), "D"(a0), "S"(a1), "d"(a2), "r"(r10), "r"(r8), "r"(r9)
                     : "rcx", "r11", "memory");
    return ret;
}
static inline i64 sys_fork(void) {
    return sc6(NR_FORK, 0, 0, 0, 0, 0, 0);
}
/* As above; the call leaves the alignment a C function expects. */
__asm__(".globl _start\n_start:\n\tmov %rsp, %rdi\n\tcall start\n");
#else
#error "aarch64 or x86_64 only"
#endif

static i64 sys_read(int fd, void *buf, u64 len) {
    return sc6(NR_READ, (u64)(i64)fd, (u64)buf, len, 0, 0, 0);
}
static i64 sys_write(int fd, const void *buf, u64 len) {
    return sc6(NR_WRITE, (u64)(i64)fd, (u64)buf, len, 0, 0, 0);
}
static i64 sys_close(int fd) {
    return sc6(NR_CLOSE, (u64)(i64)fd, 0, 0, 0, 0, 0);
}
static i64 sys_pipe2(int fds[2]) {
    return sc6(NR_PIPE2, (u64)fds, 0, 0, 0, 0, 0);
}
static i64 sys_mmap(u64 len, int prot, int flags) {
    return sc6(NR_MMAP, 0, len, (u64)prot, (u64)flags, (u64)(i64)-1, 0);
}
static i64 sys_mprotect(void *addr, u64 len, int prot) {
    return sc6(NR_MPROTECT, (u64)addr, len, (u64)prot, 0, 0, 0);
}
static i64 sys_munmap(void *addr, u64 len) {
    return sc6(NR_MUNMAP, (u64)addr, len, 0, 0, 0, 0);
}
static i64 sys_open_read(const char *path) {
    return sc6(NR_OPENAT, (u64)(i64)AT_FDCWD, (u64)path, 0, 0, 0, 0);
}
static i64 sys_uname(void *buf) {
    return sc6(NR_UNAME, (u64)buf, 0, 0, 0, 0, 0);
}
static i64 sys_wait4(i64 pid, int *status) {
    i64 r;
    do {
        r = sc6(NR_WAIT4, (u64)pid, (u64)status, 0, 0, 0, 0);
    } while (r == -EINTR);
    return r;
}
__attribute__((noreturn)) static void sys_exit(int code) {
    sc6(NR_EXIT_GROUP, (u64)(i64)code, 0, 0, 0, 0, 0);
    for (;;) {
    }
}

static void puts_fd(int fd, const char *s) {
    /* Volatile, so an optimising build does not call libc's strlen. */
    const volatile char *p = s;
    u64 n = 0;
    while (p[n]) {
        n++;
    }
    (void)sys_write(fd, s, n);
}
static char digits[24];
static void put_i64(int fd, i64 v) {
    u64 u = v < 0 ? (u64)(-(v + 1)) + 1 : (u64)v;
    int d = (int)sizeof digits;
    do {
        digits[--d] = (char)('0' + (u % 10));
        u /= 10;
    } while (u > 0);
    if (v < 0) {
        digits[--d] = '-';
    }
    (void)sys_write(fd, digits + d, sizeof digits - (u64)d);
}

/* The current case's name, and whether this process is its child.
 * `current` starts initialised so the writable segment carries file bytes:
 * a bss-only segment links with a file offset past the end of the file. */
static const char *current = "start";
static int in_child;

/* Name the failing stage. A child exits with 1, which its parent reports;
 * the parent returns 1 from the case. */
static int fail(const char *stage, i64 got, i64 want) {
    puts_fd(2, "FAIL ");
    puts_fd(2, current);
    puts_fd(2, in_child ? " child " : " parent ");
    puts_fd(2, stage);
    puts_fd(2, " got=");
    put_i64(2, got);
    puts_fd(2, " want=");
    put_i64(2, want);
    puts_fd(2, "\n");
    if (in_child) {
        sys_exit(1);
    }
    return 1;
}

/* What a case returns: 0 matches Linux, FAILED does not, and REFUSED means
 * the call or access Linux serves was refused before any byte was read. */
#define FAILED 1
#define REFUSED 2
/* A refused child's exit status, which its parent turns into REFUSED. */
#define REFUSED_EXIT 77

static int refused(const char *stage, i64 got) {
    puts_fd(1, "REFUSED ");
    puts_fd(1, current);
    puts_fd(1, in_child ? " child " : " parent ");
    puts_fd(1, stage);
    puts_fd(1, " got=");
    put_i64(1, got);
    puts_fd(1, "\n");
    if (in_child) {
        sys_exit(REFUSED_EXIT);
    }
    return REFUSED;
}

static void fill(volatile unsigned char *p, u64 len, unsigned char value) {
    for (u64 i = 0; i < len; i++) {
        p[i] = value;
    }
}
/* The first offset whose byte is not `value`, or -1. */
static i64 first_other(volatile unsigned char *p, u64 len, unsigned char value) {
    for (u64 i = 0; i < len; i++) {
        if (p[i] != value) {
            return (i64)i;
        }
    }
    return -1;
}

/* One direction of a case's handshake. */
struct channel {
    int c2p[2];
    int p2c[2];
};
static int open_channel(struct channel *ch) {
    if (sys_pipe2(ch->c2p) != 0 || sys_pipe2(ch->p2c) != 0) {
        return fail("pipe2", -1, 0);
    }
    return 0;
}
static void child_side(struct channel *ch) {
    in_child = 1;
    (void)sys_close(ch->c2p[0]);
    (void)sys_close(ch->p2c[1]);
}
static void parent_side(struct channel *ch) {
    (void)sys_close(ch->c2p[1]);
    (void)sys_close(ch->p2c[0]);
}
static void send(int fd, unsigned char token) {
    if (sys_write(fd, &token, 1) != 1) {
        (void)fail("send", -1, token);
    }
}
/* Wait for `token`: EOF means the other process died first. */
static int expect(int fd, unsigned char token, const char *stage) {
    unsigned char got = 0;
    i64 r;
    do {
        r = sys_read(fd, &got, 1);
    } while (r == -EINTR);
    if (r != 1 || got != token) {
        return fail(stage, r == 1 ? (i64)got : r, token);
    }
    return 0;
}
/* Reap the case's child; it must have exited 0. */
static int reap(i64 pid, struct channel *ch) {
    (void)sys_close(ch->c2p[0]);
    (void)sys_close(ch->p2c[1]);
    int status = -1;
    i64 r = sys_wait4(pid, &status);
    if (r != pid) {
        return fail("wait4", r, pid);
    }
    if (status != 0) {
        return fail("child_status", status, 0);
    }
    return 0;
}
/* Wait for the child's `token`. A child that ended first was refused: it
 * said so itself, or its access killed it with SIGSEGV. Any other end, or
 * any other token, fails. On REFUSED the child is already reaped. */
static int expect_child(i64 pid, struct channel *ch, unsigned char token,
                        const char *stage) {
    unsigned char got = 0;
    i64 r;
    do {
        r = sys_read(ch->c2p[0], &got, 1);
    } while (r == -EINTR);
    if (r == 1 && got == token) {
        return 0;
    }
    if (r != 0) {
        return fail(stage, r == 1 ? (i64)got : r, token);
    }
    (void)sys_close(ch->c2p[0]);
    (void)sys_close(ch->p2c[1]);
    int status = -1;
    r = sys_wait4(pid, &status);
    if (r != pid) {
        return fail("wait4", r, pid);
    }
    if (status == REFUSED_EXIT << 8) {
        return REFUSED;
    }
    if (status == SIGSEGV) {
        return refused("child_signal", status);
    }
    return fail("child_status", status, 0);
}
static unsigned char *map(u64 len, int prot, int flags) {
    i64 raw = sys_mmap(len, prot, flags);
    if (raw < 0 && raw > -4096) {
        (void)fail("mmap", raw, 0);
        return 0;
    }
    return (unsigned char *)raw;
}
static i64 fork_case(void) {
    i64 pid = sys_fork();
    if (pid < 0) {
        (void)fail("fork", pid, 0);
    }
    return pid;
}

static int w12_child_write(void) {
    unsigned char *page = map(PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS);
    struct channel ch;
    if (!page || open_channel(&ch)) {
        return 1;
    }
    i64 pid = fork_case();
    if (pid < 0) {
        return 1;
    }
    if (pid == 0) {
        child_side(&ch);
        fill(page, 64, 'K');
        i64 at = first_other(page, 64, 'K');
        if (at >= 0) {
            fail("reread", at, -1);
        }
        send(ch.c2p[1], 'R');
        sys_exit(0);
    }
    parent_side(&ch);
    int failed = expect(ch.c2p[0], 'R', "wait_ready");
    i64 at = first_other(page, PAGE, 0);
    if (at >= 0) {
        failed |= fail("parent_zero", at, -1);
    }
    return failed | reap(pid, &ch);
}

static int both_write_private(void) {
    unsigned char *page = map(PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS);
    struct channel ch;
    if (!page || open_channel(&ch)) {
        return 1;
    }
    i64 pid = fork_case();
    if (pid < 0) {
        return 1;
    }
    if (pid == 0) {
        child_side(&ch);
        fill(page, PAGE, 'C');
        send(ch.c2p[1], 'c');
        /* The parent has now written its copy; this one is unchanged. */
        expect(ch.p2c[0], 'p', "wait_parent_write");
        i64 at = first_other(page, PAGE, 'C');
        if (at >= 0) {
            fail("own_bytes", at, -1);
        }
        sys_exit(0);
    }
    parent_side(&ch);
    int failed = expect(ch.c2p[0], 'c', "wait_child_write");
    i64 at = first_other(page, PAGE, 0);
    if (at >= 0) {
        failed |= fail("zero_before_write", at, -1);
    }
    fill(page, PAGE, 'P');
    send(ch.p2c[1], 'p');
    at = first_other(page, PAGE, 'P');
    if (at >= 0) {
        failed |= fail("own_bytes", at, -1);
    }
    return failed | reap(pid, &ch);
}

static int parent_first(void) {
    unsigned char *page = map(PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS);
    struct channel ch;
    if (!page || open_channel(&ch)) {
        return 1;
    }
    i64 pid = fork_case();
    if (pid < 0) {
        return 1;
    }
    if (pid == 0) {
        child_side(&ch);
        expect(ch.p2c[0], 'p', "wait_parent_write");
        i64 at = first_other(page, PAGE, 0);
        if (at >= 0) {
            fail("zero_after_parent_write", at, -1);
        }
        fill(page, PAGE, 'C');
        at = first_other(page, PAGE, 'C');
        if (at >= 0) {
            fail("own_bytes", at, -1);
        }
        send(ch.c2p[1], 'c');
        sys_exit(0);
    }
    parent_side(&ch);
    fill(page, PAGE, 'P');
    send(ch.p2c[1], 'p');
    int failed = expect(ch.c2p[0], 'c', "wait_child_write");
    i64 at = first_other(page, PAGE, 'P');
    if (at >= 0) {
        failed |= fail("own_bytes", at, -1);
    }
    return failed | reap(pid, &ch);
}

static int mixed_pages(void) {
    unsigned char *pages =
        map(4 * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS);
    struct channel ch;
    if (!pages || open_channel(&ch)) {
        return 1;
    }
    fill(pages + PAGE, PAGE, 'A');
    i64 pid = fork_case();
    if (pid < 0) {
        return 1;
    }
    if (pid == 0) {
        child_side(&ch);
        i64 at = first_other(pages + PAGE, PAGE, 'A');
        if (at >= 0) {
            fail("inherited_bytes", at, -1);
        }
        fill(pages, 4 * PAGE, 'c');
        send(ch.c2p[1], 'c');
        expect(ch.p2c[0], 'p', "wait_parent_check");
        at = first_other(pages, 4 * PAGE, 'c');
        if (at >= 0) {
            fail("own_bytes", at, -1);
        }
        sys_exit(0);
    }
    parent_side(&ch);
    int failed = expect(ch.c2p[0], 'c', "wait_child_write");
    for (u64 i = 0; i < 4; i++) {
        i64 at = first_other(pages + i * PAGE, PAGE, i == 1 ? 'A' : 0);
        if (at >= 0) {
            failed |= fail("own_bytes", (i64)(i * PAGE) + at, -1);
        }
    }
    send(ch.p2c[1], 'p');
    return failed | reap(pid, &ch);
}

/* `page` is PROT_NONE and nothing ever stored to it. */
static int fork_inaccessible_untouched(unsigned char *page) {
    struct channel ch;
    if (!page || open_channel(&ch)) {
        return FAILED;
    }
    i64 pid = fork_case();
    if (pid < 0) {
        return 1;
    }
    if (pid == 0) {
        child_side(&ch);
        i64 r = sys_mprotect(page, PAGE, PROT_READ | PROT_WRITE);
        if (r != 0) {
            fail("mprotect_rw", r, 0);
        }
        i64 at = first_other(page, PAGE, 0);
        if (at >= 0) {
            fail("zero_before_write", at, -1);
        }
        fill(page, PAGE, 'C');
        send(ch.c2p[1], 'c');
        expect(ch.p2c[0], 'p', "wait_parent_write");
        at = first_other(page, PAGE, 'C');
        if (at >= 0) {
            fail("own_bytes", at, -1);
        }
        sys_exit(0);
    }
    parent_side(&ch);
    int failed = expect(ch.c2p[0], 'c', "wait_child_write");
    i64 r = sys_mprotect(page, PAGE, PROT_READ | PROT_WRITE);
    if (r != 0) {
        failed |= fail("mprotect_rw", r, 0);
    } else {
        i64 at = first_other(page, PAGE, 0);
        if (at >= 0) {
            failed |= fail("zero_before_write", at, -1);
        }
        fill(page, PAGE, 'P');
        at = first_other(page, PAGE, 'P');
        if (at >= 0) {
            failed |= fail("own_bytes", at, -1);
        }
    }
    send(ch.p2c[1], 'p');
    return failed | reap(pid, &ch);
}

static int prot_none_untouched(void) {
    return fork_inaccessible_untouched(
        map(PAGE, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS));
}

static int prot_none_rw_untouched(void) {
    unsigned char *page = map(PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS);
    if (!page) {
        return FAILED;
    }
    i64 r = sys_mprotect(page, PAGE, PROT_NONE);
    if (r != 0) {
        return fail("mprotect_none", r, 0);
    }
    return fork_inaccessible_untouched(page);
}

/* "Linux" leads uname(2)'s sysname. */
static i64 not_linux(volatile unsigned char *p) {
    static const char sysname[] = "Linux";
    for (u64 i = 0; i < sizeof sysname; i++) {
        if (p[i] != (unsigned char)sysname[i]) {
            return (i64)i;
        }
    }
    return -1;
}

static int copyout_before_fork(void) {
    unsigned char *page = map(PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS);
    struct channel ch;
    if (!page || open_channel(&ch)) {
        return 1;
    }
    /* The kernel, not the process, makes the page's first store. */
    i64 r = sys_uname(page);
    if (r != 0) {
        return fail("uname", r, 0);
    }
    i64 pid = fork_case();
    if (pid < 0) {
        return 1;
    }
    if (pid == 0) {
        child_side(&ch);
        i64 at = not_linux(page);
        if (at >= 0) {
            fail("inherited_bytes", at, -1);
        }
        fill(page, PAGE, 'C');
        send(ch.c2p[1], 'c');
        expect(ch.p2c[0], 'p', "wait_parent_check");
        at = first_other(page, PAGE, 'C');
        if (at >= 0) {
            fail("own_bytes", at, -1);
        }
        sys_exit(0);
    }
    parent_side(&ch);
    int failed = expect(ch.c2p[0], 'c', "wait_child_write");
    i64 at = not_linux(page);
    if (at >= 0) {
        failed |= fail("own_bytes", at, -1);
    }
    send(ch.p2c[1], 'p');
    return failed | reap(pid, &ch);
}

/* argv[0], the path this program was run by. */
static const char *program;

/* The ELF magic of this program's own file. */
static i64 not_elf(volatile unsigned char *p) {
    static const unsigned char magic[4] = {0x7f, 'E', 'L', 'F'};
    for (u64 i = 0; i < sizeof magic; i++) {
        if (p[i] != magic[i]) {
            return (i64)i;
        }
    }
    return -1;
}

/* The parent's only store into `page` is a read(2): the child is owed it. */
static int copyout_then_fork(unsigned char *page) {
    struct channel ch;
    if (!page || open_channel(&ch)) {
        return FAILED;
    }
    i64 fd = sys_open_read(program);
    if (fd < 0) {
        return fail("open", fd, 0);
    }
    i64 r = sys_read((int)fd, page, 4);
    (void)sys_close((int)fd);
    if (r != 4) {
        return fail("read", r, 4);
    }
    i64 pid = fork_case();
    if (pid < 0) {
        return FAILED;
    }
    if (pid == 0) {
        child_side(&ch);
        i64 at = not_elf(page);
        if (at >= 0) {
            fail("inherited_bytes", at, -1);
        }
        fill(page, PAGE, 'C');
        send(ch.c2p[1], 'c');
        expect(ch.p2c[0], 'p', "wait_parent_check");
        at = first_other(page, PAGE, 'C');
        if (at >= 0) {
            fail("own_bytes", at, -1);
        }
        sys_exit(0);
    }
    parent_side(&ch);
    int outcome = expect_child(pid, &ch, 'c', "wait_child_write");
    i64 at = not_elf(page);
    if (at >= 0) {
        return fail("own_bytes", at, -1);
    }
    if (outcome == REFUSED) {
        return REFUSED;
    }
    send(ch.p2c[1], 'p');
    return outcome | reap(pid, &ch);
}

static int host_copyout_before_fork(void) {
    return copyout_then_fork(map(PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS));
}

/* Map `prot` where a written page was just unmapped. */
static unsigned char *map_reused(int prot) {
    unsigned char *old = map(PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS);
    if (!old) {
        return 0;
    }
    fill(old, PAGE, 'O');
    i64 r = sys_munmap(old, PAGE);
    if (r != 0) {
        (void)fail("munmap", r, 0);
        return 0;
    }
    r = sc6(NR_MMAP, (u64)old, PAGE, (u64)prot, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED,
            (u64)(i64)-1, 0);
    if (r != (i64)old) {
        (void)fail("mmap_fixed", r, (i64)old);
        return 0;
    }
    return old;
}

static int host_copyout_reused(void) {
    return copyout_then_fork(map_reused(PROT_READ | PROT_WRITE));
}

static int host_copyout_reused_none(void) {
    unsigned char *page = map_reused(PROT_NONE);
    if (!page) {
        return FAILED;
    }
    i64 r = sys_mprotect(page, PAGE, PROT_READ | PROT_WRITE);
    if (r != 0) {
        return fail("mprotect_rw", r, 0);
    }
    return copyout_then_fork(page);
}

/* Fork with the shared `page` untouched; the child stores first. */
static int shared_child_first(unsigned char *page) {
    struct channel ch;
    if (!page || open_channel(&ch)) {
        return FAILED;
    }
    i64 pid = fork_case();
    if (pid < 0) {
        return FAILED;
    }
    if (pid == 0) {
        child_side(&ch);
        fill(page, PAGE, 'S');
        send(ch.c2p[1], 's');
        expect(ch.p2c[0], 't', "wait_parent_write");
        i64 at = first_other(page, PAGE, 'T');
        if (at >= 0) {
            fail("sees_parent_write", at, -1);
        }
        sys_exit(0);
    }
    parent_side(&ch);
    int failed = expect(ch.c2p[0], 's', "wait_child_write");
    i64 at = first_other(page, PAGE, 'S');
    if (at >= 0) {
        failed |= fail("sees_child_write", at, -1);
    }
    fill(page, PAGE, 'T');
    send(ch.p2c[1], 't');
    failed |= reap(pid, &ch);
    at = first_other(page, PAGE, 'T');
    if (at >= 0) {
        failed |= fail("bytes_after_reap", at, -1);
    }
    return failed;
}

static int shared_anon(void) {
    return shared_child_first(map(PAGE, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS));
}

/* Shared memory placed over a private reservation. */
static unsigned char *map_shared_fixed(int prot) {
    unsigned char *at = map(PAGE, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS);
    if (!at) {
        return 0;
    }
    i64 r = sc6(NR_MMAP, (u64)at, PAGE, (u64)prot, MAP_SHARED | MAP_ANONYMOUS | MAP_FIXED,
                (u64)(i64)-1, 0);
    if (r != (i64)at) {
        (void)fail("mmap_fixed", r, (i64)at);
        return 0;
    }
    return at;
}

/* Shared memory at a high address, as a hint the kernel may ignore. */
static unsigned char *map_shared_hinted(int prot) {
    i64 r = sc6(NR_MMAP, 0x500000000000UL, PAGE, (u64)prot, MAP_SHARED | MAP_ANONYMOUS,
                (u64)(i64)-1, 0);
    if (r < 0 && r > -4096) {
        (void)refused("mmap_hinted", r);
        return 0;
    }
    return (unsigned char *)r;
}

static int shared_hinted(void) {
    unsigned char *page = map_shared_hinted(PROT_READ | PROT_WRITE);
    return page ? shared_child_first(page) : REFUSED;
}

static int shared_fixed(void) {
    return shared_child_first(map_shared_fixed(PROT_READ | PROT_WRITE));
}

static int shared_parent_first(void) {
    unsigned char *page = map(PAGE, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS);
    struct channel ch;
    if (!page || open_channel(&ch)) {
        return FAILED;
    }
    i64 pid = fork_case();
    if (pid < 0) {
        return FAILED;
    }
    if (pid == 0) {
        child_side(&ch);
        expect(ch.p2c[0], 't', "wait_parent_write");
        i64 at = first_other(page, PAGE, 'T');
        if (at >= 0) {
            fail("sees_parent_write", at, -1);
        }
        fill(page, PAGE, 'S');
        sys_exit(0);
    }
    parent_side(&ch);
    fill(page, PAGE, 'T');
    send(ch.p2c[1], 't');
    int failed = reap(pid, &ch);
    /* The child is gone; its store is the shared object's. */
    i64 at = first_other(page, PAGE, 'S');
    if (at >= 0) {
        failed |= fail("child_bytes_after_reap", at, -1);
    }
    fill(page, PAGE, 'U');
    at = first_other(page, PAGE, 'U');
    if (at >= 0) {
        failed |= fail("own_bytes_after_reap", at, -1);
    }
    return failed;
}

static int shared_parent_unmaps(void) {
    unsigned char *page = map(PAGE, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS);
    struct channel ch;
    if (!page || open_channel(&ch)) {
        return FAILED;
    }
    i64 pid = fork_case();
    if (pid < 0) {
        return FAILED;
    }
    if (pid == 0) {
        child_side(&ch);
        expect(ch.p2c[0], 'u', "wait_parent_unmap");
        i64 at = first_other(page, PAGE, 0);
        if (at >= 0) {
            fail("zero_after_parent_unmap", at, -1);
        }
        fill(page, PAGE, 'S');
        send(ch.c2p[1], 's');
        expect(ch.p2c[0], 'v', "wait_parent_check");
        at = first_other(page, PAGE, 'S');
        if (at >= 0) {
            fail("own_bytes", at, -1);
        }
        sys_exit(0);
    }
    parent_side(&ch);
    int failed = 0;
    i64 r = sys_munmap(page, PAGE);
    if (r != 0) {
        failed |= fail("munmap", r, 0);
    }
    /* Another object, which may reuse the address but never the page the
     * child still holds. */
    unsigned char *other =
        map(PAGE, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS);
    if (!other) {
        failed |= FAILED;
    } else {
        fill(other, PAGE, 'N');
    }
    send(ch.p2c[1], 'u');
    failed |= expect(ch.c2p[0], 's', "wait_child_write");
    if (other) {
        i64 at = first_other(other, PAGE, 'N');
        if (at >= 0) {
            failed |= fail("other_object", at, -1);
        }
    }
    send(ch.p2c[1], 'v');
    return failed | reap(pid, &ch);
}

/* Each process makes the shared, inaccessible `page`, which holds `held`,
 * writable after the fork. */
static int shared_made_writable(unsigned char *page, unsigned char held) {
    struct channel ch;
    if (!page || open_channel(&ch)) {
        return FAILED;
    }
    i64 pid = fork_case();
    if (pid < 0) {
        return FAILED;
    }
    if (pid == 0) {
        child_side(&ch);
        i64 r = sys_mprotect(page, PAGE, PROT_READ | PROT_WRITE);
        if (r != 0) {
            refused("mprotect_rw", r);
        }
        i64 at = first_other(page, PAGE, held);
        if (at >= 0) {
            fail("bytes_before_fork", at, -1);
        }
        fill(page, PAGE, 'S');
        send(ch.c2p[1], 's');
        expect(ch.p2c[0], 't', "wait_parent_write");
        at = first_other(page, PAGE, 'T');
        if (at >= 0) {
            fail("sees_parent_write", at, -1);
        }
        sys_exit(0);
    }
    parent_side(&ch);
    int outcome = expect_child(pid, &ch, 's', "wait_child_write");
    if (outcome == REFUSED) {
        return REFUSED;
    }
    i64 r = sys_mprotect(page, PAGE, PROT_READ | PROT_WRITE);
    if (r != 0) {
        outcome |= fail("mprotect_rw", r, 0);
    } else {
        i64 at = first_other(page, PAGE, 'S');
        if (at >= 0) {
            outcome |= fail("sees_child_write", at, -1);
        }
        fill(page, PAGE, 'T');
    }
    send(ch.p2c[1], 't');
    return outcome | reap(pid, &ch);
}

static int shared_prot_none(void) {
    return shared_made_writable(map(PAGE, PROT_NONE, MAP_SHARED | MAP_ANONYMOUS), 0);
}

static int shared_hinted_none(void) {
    unsigned char *page = map_shared_hinted(PROT_NONE);
    return page ? shared_made_writable(page, 0) : REFUSED;
}

static int shared_fixed_none(void) {
    return shared_made_writable(map_shared_fixed(PROT_NONE), 0);
}

/* The parent writes the shared `page`, then hides it. */
static int shared_written_none(unsigned char *page) {
    if (!page) {
        return FAILED;
    }
    fill(page, PAGE, 'D');
    i64 r = sys_mprotect(page, PAGE, PROT_NONE);
    if (r != 0) {
        return refused("mprotect_none", r);
    }
    return shared_made_writable(page, 'D');
}

static int shared_data_none(void) {
    return shared_written_none(map(PAGE, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS));
}

static int shared_fixed_data_none(void) {
    return shared_written_none(map_shared_fixed(PROT_READ | PROT_WRITE));
}

/* The parent wrote 'D' over the page. */
static i64 not_data(volatile unsigned char *p) {
    return first_other(p, PAGE, 'D');
}

/* The parent stored into `page` and made it PROT_NONE; `other` finds the
 * first byte that is not what it stored. */
static int fork_inaccessible(unsigned char *page, i64 (*other)(volatile unsigned char *)) {
    struct channel ch;
    if (open_channel(&ch)) {
        return FAILED;
    }
    i64 pid = sys_fork();
    int outcome;
    if (pid < 0) {
        (void)sys_close(ch.c2p[0]);
        (void)sys_close(ch.c2p[1]);
        (void)sys_close(ch.p2c[0]);
        (void)sys_close(ch.p2c[1]);
        outcome = refused("fork", pid);
    } else if (pid == 0) {
        child_side(&ch);
        i64 r = sys_mprotect(page, PAGE, PROT_READ | PROT_WRITE);
        if (r != 0) {
            refused("mprotect_rw", r);
        }
        i64 at = other(page);
        if (at >= 0) {
            fail("inherited_bytes", at, -1);
        }
        fill(page, PAGE, 'E');
        send(ch.c2p[1], 'e');
        expect(ch.p2c[0], 'p', "wait_parent_check");
        at = first_other(page, PAGE, 'E');
        if (at >= 0) {
            fail("own_bytes", at, -1);
        }
        sys_exit(0);
    } else {
        parent_side(&ch);
        outcome = expect_child(pid, &ch, 'e', "wait_child_write");
    }
    i64 r = sys_mprotect(page, PAGE, PROT_READ | PROT_WRITE);
    if (r != 0) {
        return fail("mprotect_rw", r, 0);
    }
    i64 at = other(page);
    if (at >= 0) {
        return fail("own_bytes", at, -1);
    }
    if (outcome == REFUSED) {
        return REFUSED;
    }
    send(ch.p2c[1], 'p');
    return outcome | reap(pid, &ch);
}

/* Write 'D' over the accessible `page`, hide it and fork. */
static int store_hide_fork(unsigned char *page) {
    if (!page) {
        return FAILED;
    }
    fill(page, PAGE, 'D');
    i64 r = sys_mprotect(page, PAGE, PROT_NONE);
    if (r != 0) {
        return fail("mprotect_none", r, 0);
    }
    return fork_inaccessible(page, not_data);
}

static int prot_none_data(void) {
    return store_hide_fork(map(PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS));
}

/* A page of the program's own initialised data: file bytes the parent
 * replaces, so a child that rereads the file is caught too. */
static unsigned char image_page[PAGE] __attribute__((aligned(4096))) = {'F'};

static int prot_none_image_data(void) {
    return store_hide_fork(image_page);
}

static int prot_none_toggled(void) {
    unsigned char *page = map(PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS);
    if (!page) {
        return FAILED;
    }
    fill(page, PAGE, 'D');
    for (int i = 0; i < 3; i++) {
        i64 r = sys_mprotect(page, PAGE, i == 1 ? PROT_READ | PROT_WRITE : PROT_NONE);
        if (r != 0) {
            return fail("mprotect_toggle", r, i);
        }
    }
    return fork_inaccessible(page, not_data);
}

static int prot_none_copyout(void) {
    unsigned char *page = map(PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS);
    if (!page) {
        return FAILED;
    }
    i64 fd = sys_open_read(program);
    if (fd < 0) {
        return fail("open", fd, 0);
    }
    i64 r = sys_read((int)fd, page, 4);
    (void)sys_close((int)fd);
    if (r != 4) {
        return fail("read", r, 4);
    }
    r = sys_mprotect(page, PAGE, PROT_NONE);
    if (r != 0) {
        return fail("mprotect_none", r, 0);
    }
    return fork_inaccessible(page, not_elf);
}

static int prot_none_arena(void) {
    unsigned char *arena = map(4 * MIB, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS);
    if (!arena) {
        return FAILED;
    }
    unsigned char *page = arena + 2 * MIB + 5 * PAGE;
    i64 r = sys_mprotect(page, PAGE, PROT_READ | PROT_WRITE);
    if (r != 0) {
        return fail("mprotect_rw", r, 0);
    }
    int outcome = store_hide_fork(page);
    if (outcome == FAILED) {
        return FAILED;
    }
    /* The page is accessible again and only this process's. */
    int beside = fork_inaccessible_untouched(page + PAGE);
    return beside ? beside : outcome;
}

static int prot_none_child_data(void) {
    unsigned char *page = map(PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS);
    if (!page) {
        return FAILED;
    }
    i64 pid = fork_case();
    if (pid < 0) {
        return FAILED;
    }
    if (pid == 0) {
        in_child = 1;
        sys_exit(store_hide_fork(page) == REFUSED ? REFUSED_EXIT : 0);
    }
    int status = -1;
    i64 r = sys_wait4(pid, &status);
    if (r != pid) {
        return fail("wait4", r, pid);
    }
    if (status == REFUSED_EXIT << 8) {
        return REFUSED;
    }
    return status ? fail("child_status", status, 0) : 0;
}

/* `-DFORK_UNTOUCHED_ONLY=n` runs only the n-th case (1-based), to
 * diagnose one case alone. */
#ifndef FORK_UNTOUCHED_ONLY
#define FORK_UNTOUCHED_ONLY 0
#endif
static int case_index;

static int run(const char *name, int (*body)(void)) {
    case_index++;
    if (FORK_UNTOUCHED_ONLY != 0 && case_index != FORK_UNTOUCHED_ONLY) {
        return 0;
    }
    current = name;
    int outcome = body();
    if (!outcome) {
        puts_fd(1, "CASE ");
        puts_fd(1, name);
        puts_fd(1, " OK\n");
    }
    return outcome != 0 && outcome != REFUSED;
}

__attribute__((used, noreturn)) static void start(u64 *stack) {
    program = (const char *)stack[1];
    int failed = 0;
    failed += run("w12_child_write", w12_child_write);
    failed += run("both_write_private", both_write_private);
    failed += run("parent_first", parent_first);
    failed += run("mixed_pages", mixed_pages);
    failed += run("copyout_before_fork", copyout_before_fork);
    failed += run("host_copyout_before_fork", host_copyout_before_fork);
    failed += run("host_copyout_reused", host_copyout_reused);
    failed += run("host_copyout_reused_none", host_copyout_reused_none);
    failed += run("shared_anon", shared_anon);
    failed += run("shared_parent_first", shared_parent_first);
    failed += run("shared_parent_unmaps", shared_parent_unmaps);
    failed += run("shared_fixed", shared_fixed);
    failed += run("shared_hinted", shared_hinted);
    failed += run("shared_prot_none", shared_prot_none);
    failed += run("shared_fixed_none", shared_fixed_none);
    failed += run("shared_hinted_none", shared_hinted_none);
    failed += run("shared_data_none", shared_data_none);
    failed += run("shared_fixed_data_none", shared_fixed_data_none);
    failed += run("prot_none_untouched", prot_none_untouched);
    failed += run("prot_none_rw_untouched", prot_none_rw_untouched);
    failed += run("prot_none_data", prot_none_data);
    failed += run("prot_none_image_data", prot_none_image_data);
    failed += run("prot_none_toggled", prot_none_toggled);
    failed += run("prot_none_copyout", prot_none_copyout);
    failed += run("prot_none_arena", prot_none_arena);
    failed += run("prot_none_child_data", prot_none_child_data);
    if (!failed && FORK_UNTOUCHED_ONLY == 0) {
        puts_fd(1, "FORK_UNTOUCHED_OK\n");
    }
    sys_exit(failed);
}
