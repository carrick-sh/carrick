/*
 * execve(2) witnesses for the ring's root exec (#4352, scouting #3948 L7b.5).
 *
 * One freestanding source for x86_64 and AArch64: no libc, raw syscalls only.
 *
 *   exec_witness <form> <case> [n]
 *       form `root`   the run root itself is the process that execs.
 *       form `fork`   the root forks a child, which runs the case.
 *       form `vfork`  the root vforks a child, which runs the case.
 *       form `tfork`  a non-leader root thread forks the child, beside a
 *                     live leader.
 *       n             the child forms run the case n times (default 1), with
 *                     the race delay index 0..n-1; the root form runs once
 *                     with delay index n (default 0).
 *   exec_witness succ <case> <args>   the exec's successor image.
 *   exec_witness                      the native oracle: every case in every
 *                                     form it allows, summed up.
 *
 * The process under test P execs this binary as `succ <case>`. The successor
 * checks the state it inherited, prints `S <case>` (not under the oracle, to
 * keep its table short) and exits 42. A failed
 * check prints `FAIL <where> line=<n> value=<v>` on stderr and exits 99.
 * A child form prints `P <case> rounds=<n> ok` and exits 42 when every
 * round ended as the case allows, else `BAD <case> round=<i> status=<s>` and
 * exits 98 (s is the shell's: 128 + signal for a death by signal).
 *
 * settle() only steers which side of a race a run samples (a sibling parked
 * in its wait, or still on its way there). No verdict depends on it.
 */

typedef unsigned long u64;
typedef long i64;
typedef unsigned int u32;
typedef int i32;

#if defined(__x86_64__)
#define NR_READ 0L
#define NR_WRITE 1L
#define NR_CLOSE 3L
#define NR_LSEEK 8L
#define NR_MMAP 9L
#define NR_SIGACTION 13L
#define NR_SIGPROCMASK 14L
#define NR_SETITIMER 38L
#define NR_GETITIMER 36L
#define NR_GETPID 39L
#define NR_CLONE 56L
#define NR_EXECVE 59L
#define NR_EXIT 60L
#define NR_WAIT4 61L
#define NR_KILL 62L
#define NR_FCNTL 72L
#define NR_UMASK 95L
#define NR_GETPPID 110L
#define NR_SETPGID 109L
#define NR_GETPGID 121L
#define NR_GETSID 124L
#define NR_SIGPENDING 127L
#define NR_SIGTIMEDWAIT 128L
#define NR_SIGSUSPEND 130L
#define NR_SIGALTSTACK 131L
#define NR_GETTID 186L
#define NR_FUTEX 202L
#define NR_TIMER_CREATE 222L
#define NR_TIMER_GETTIME 224L
#define NR_EXIT_GROUP 231L
#define NR_TGKILL 234L
#define NR_OPENAT 257L
#define NR_MKDIRAT 258L
#define NR_PPOLL 271L
#define NR_SET_ROBUST_LIST 273L
#define NR_PIPE2 293L
#define NR_NANOSLEEP 35L

static inline i64 sc(i64 n, i64 a, i64 b, i64 c, i64 d, i64 e, i64 f) {
    register i64 r10 __asm__("r10") = d;
    register i64 r8 __asm__("r8") = e;
    register i64 r9 __asm__("r9") = f;
    i64 ret;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9)
                     : "rcx", "r11", "memory");
    return ret;
}

/* clone(flags, stack_top, 0, 0, 0); the child calls entry(arg) on its own
 * stack and must not return. */
extern i64 spawn(i64 flags, void *stack_top, void (*entry)(i64), i64 arg);
__asm__(".globl spawn\n"
        "spawn:\n"
        " push %r12\n"
        " push %r13\n"
        " mov %rdx,%r12\n"
        " mov %rcx,%r13\n"
        " mov $56,%eax\n"
        " xor %edx,%edx\n"
        " xor %r10d,%r10d\n"
        " xor %r8d,%r8d\n"
        " syscall\n"
        " test %rax,%rax\n"
        " jnz 1f\n"
        " xor %ebp,%ebp\n"
        " mov %r13,%rdi\n"
        " call *%r12\n"
        " ud2\n"
        "1: pop %r13\n"
        " pop %r12\n"
        " ret\n");

__asm__(".globl restorer\n"
        "restorer:\n"
        " mov $15,%eax\n"
        " syscall\n");
extern void restorer(void);

__asm__(".globl _start\n"
        "_start:\n"
        " mov %rsp,%rdi\n"
        " xor %ebp,%ebp\n"
        " and $-16,%rsp\n"
        " call c_main\n"
        " ud2\n");

static inline void cpu_relax(void) {
    __asm__ volatile("pause" ::: "memory");
}

/* A pattern in the FP registers, and what the successor finds there. */
static inline void fp_pattern(void) {
    u64 v = 0x5a5a5a5a5a5a5a5aUL;
    __asm__ volatile("movq %0,%%xmm8\n movq %0,%%xmm15\n" : : "r"(v) : "xmm8", "xmm15");
}
static inline u64 fp_leak(void) {
    u64 a, b;
    __asm__ volatile("movq %%xmm8,%0\n movq %%xmm15,%1\n" : "=r"(a), "=r"(b));
    return a | b;
}
static inline void tls_pattern(void) {
    sc(158, 0x1002, 0x5a5000, 0, 0, 0, 0); /* arch_prctl(ARCH_SET_FS) */
}
static inline u64 tls_leak(void) {
    u64 v = 0;
    sc(158, 0x1003, (i64)&v, 0, 0, 0, 0); /* arch_prctl(ARCH_GET_FS) */
    return v;
}
#elif defined(__aarch64__)
#define NR_MKDIRAT 34L
#define NR_OPENAT 56L
#define NR_FCNTL 25L
#define NR_CLOSE 57L
#define NR_PIPE2 59L
#define NR_LSEEK 62L
#define NR_READ 63L
#define NR_WRITE 64L
#define NR_PPOLL 73L
#define NR_EXIT 93L
#define NR_EXIT_GROUP 94L
#define NR_FUTEX 98L
#define NR_SET_ROBUST_LIST 99L
#define NR_NANOSLEEP 101L
#define NR_GETITIMER 102L
#define NR_SETITIMER 103L
#define NR_TIMER_CREATE 107L
#define NR_TIMER_GETTIME 108L
#define NR_KILL 129L
#define NR_TGKILL 131L
#define NR_SIGALTSTACK 132L
#define NR_SIGSUSPEND 133L
#define NR_SIGACTION 134L
#define NR_SIGPROCMASK 135L
#define NR_SIGPENDING 136L
#define NR_SIGTIMEDWAIT 137L
#define NR_SETPGID 154L
#define NR_GETPGID 155L
#define NR_GETSID 156L
#define NR_UMASK 166L
#define NR_GETPID 172L
#define NR_GETPPID 173L
#define NR_GETTID 178L
#define NR_CLONE 220L
#define NR_EXECVE 221L
#define NR_MMAP 222L
#define NR_WAIT4 260L

static inline i64 sc(i64 n, i64 a, i64 b, i64 c, i64 d, i64 e, i64 f) {
    register i64 x8 __asm__("x8") = n;
    register i64 x0 __asm__("x0") = a;
    register i64 x1 __asm__("x1") = b;
    register i64 x2 __asm__("x2") = c;
    register i64 x3 __asm__("x3") = d;
    register i64 x4 __asm__("x4") = e;
    register i64 x5 __asm__("x5") = f;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                     : "memory");
    return x0;
}

extern i64 spawn(i64 flags, void *stack_top, void (*entry)(i64), i64 arg);
__asm__(".globl spawn\n"
        "spawn:\n"
        " mov x9, x2\n"
        " mov x10, x3\n"
        " mov x8, #220\n"
        " mov x2, #0\n"
        " mov x3, #0\n"
        " mov x4, #0\n"
        " svc #0\n"
        " cbnz x0, 1f\n"
        " mov x29, #0\n"
        " mov x30, #0\n"
        " mov x0, x10\n"
        " blr x9\n"
        " brk #0\n"
        "1: ret\n");

__asm__(".globl _start\n"
        "_start:\n"
        " mov x0, sp\n"
        " mov x29, #0\n"
        " mov x30, #0\n"
        " bl c_main\n"
        " brk #0\n");

static inline void cpu_relax(void) {
    __asm__ volatile("yield" ::: "memory");
}

static inline void fp_pattern(void) {
    u64 v = 0x5a5a5a5a5a5a5a5aUL;
    __asm__ volatile("fmov d9, %0\n fmov d31, %0\n" : : "r"(v) : "v9", "v31");
}
static inline u64 fp_leak(void) {
    u64 a, b;
    __asm__ volatile("fmov %0, d9\n fmov %1, d31\n" : "=r"(a), "=r"(b));
    return a | b;
}
static inline void tls_pattern(void) {
    __asm__ volatile("msr tpidr_el0, %0" : : "r"(0x5a5000UL));
}
static inline u64 tls_leak(void) {
    u64 v;
    __asm__ volatile("mrs %0, tpidr_el0" : "=r"(v));
    return v;
}
#else
#error "unsupported architecture"
#endif

#define SIGHUP 1
#define SIGKILL 9
#define SIGUSR1 10
#define SIGUSR2 12
#define SIGALRM 14
#define SIGCHLD 17
#define SIGCONT 18
#define SIGSTOP 19
#define BIT(sig) (1UL << ((sig)-1))

#define SA_ONSTACK 0x08000000UL
#define SA_RESTART 0x10000000UL
#define SA_RESTORER 0x04000000UL
#define SIG_IGN_WORD 1UL

#define ENOENT 2
#define ESRCH 3
#define EINTR 4
#define EBADF 9
#define EAGAIN 11
#define EFAULT 14
#define EINVAL 22

#define O_RDWR 2
#define O_CREAT 0100
#define O_TRUNC 01000
#define O_CLOEXEC 02000000
#define AT_FDCWD (-100L)

#define CLONE_THREAD_FLAGS 0x50f00L /* VM FS FILES SIGHAND THREAD SYSVSEM */
#define CLONE_VFORK_FLAGS (0x00000100L | 0x00004000L | SIGCHLD)

#define PROT_RW 3L
#define MAP_SHARED 1L
#define MAP_PRIVATE 2L
#define MAP_ANON 0x20L

#define FUTEX_WAIT 0L
#define FUTEX_WAKE 1L
#define FUTEX_OWNER_DIED 0x40000000U

struct timespec {
    i64 sec;
    i64 nsec;
};
struct pollfd {
    i32 fd;
    short events;
    short revents;
};
struct ksigaction {
    u64 handler;
    u64 flags;
    u64 restorer; /* AArch64 has no restorer word: its mask is here. */
    u64 mask;
};
struct stack_desc {
    u64 sp;
    i32 flags;
    i32 pad;
    u64 size;
};

#define load(p) __atomic_load_n((p), __ATOMIC_ACQUIRE)
#define store(p, v) __atomic_store_n((p), (v), __ATOMIC_RELEASE)

/* ---- output ---- */

static u64 len_of(const char *s) {
    u64 n = 0;
    while (s[n]) {
        n++;
    }
    return n;
}
static int eq(const char *a, const char *b) {
    while (*a && *a == *b) {
        a++;
        b++;
    }
    return *a == *b;
}
struct line {
    u64 n;
    char text[1024];
};
static void put_s(struct line *l, const char *s) {
    while (*s && l->n < sizeof(l->text)) {
        l->text[l->n++] = *s++;
    }
}
static void put_d(struct line *l, i64 value) {
    char rev[24];
    int n = 0;
    u64 v = value < 0 ? (u64)-value : (u64)value;
    do {
        rev[n++] = (char)('0' + v % 10);
        v /= 10;
    } while (v);
    if (value < 0) {
        rev[n++] = '-';
    }
    while (n && l->n < sizeof(l->text)) {
        l->text[l->n++] = rev[--n];
    }
}
static void flush_to(struct line *l, i32 fd) {
    u64 done = 0;
    while (done < l->n) {
        i64 r = sc(NR_WRITE, fd, (i64)(l->text + done), (i64)(l->n - done), 0, 0, 0);
        if (r <= 0 && r != -EINTR) {
            return;
        }
        if (r > 0) {
            done += (u64)r;
        }
    }
}
static __attribute__((noreturn)) void quit(i64 code) {
    for (;;) {
        sc(NR_EXIT_GROUP, code, 0, 0, 0, 0, 0);
    }
}
static __attribute__((noreturn)) void fail_at(const char *where, i64 line_no, i64 value) {
    struct line l;
    l.n = 0;
    put_s(&l, "FAIL ");
    put_s(&l, where);
    put_s(&l, " line=");
    put_d(&l, line_no);
    put_s(&l, " value=");
    put_d(&l, value);
    put_s(&l, "\n");
    flush_to(&l, 2);
    quit(99);
}
#define CHECK(cond, value)                              \
    do {                                                \
        if (!(cond)) {                                  \
            fail_at(__func__, __LINE__, (i64)(value));  \
        }                                               \
    } while (0)

static i64 number(const char *s) {
    i64 v = 0;
    int negative = *s == '-';
    if (negative) {
        s++;
    }
    while (*s >= '0' && *s <= '9') {
        v = v * 10 + (*s++ - '0');
    }
    return negative ? -v : v;
}

/* ---- calls ---- */

static i64 getpid_(void) { return sc(NR_GETPID, 0, 0, 0, 0, 0, 0); }
static i64 gettid_(void) { return sc(NR_GETTID, 0, 0, 0, 0, 0, 0); }
static i64 kill_(i64 pid, i64 sig) { return sc(NR_KILL, pid, sig, 0, 0, 0, 0); }
static i64 tgkill_(i64 pid, i64 tid, i64 sig) { return sc(NR_TGKILL, pid, tid, sig, 0, 0, 0); }

static i64 get1(i32 fd, char *byte) {
    i64 r;
    do {
        r = sc(NR_READ, fd, (i64)byte, 1, 0, 0, 0);
    } while (r == -EINTR);
    return r;
}
static i64 put1(i32 fd, char byte) {
    i64 r;
    do {
        r = sc(NR_WRITE, fd, (i64)&byte, 1, 0, 0, 0);
    } while (r == -EINTR);
    return r;
}
static i64 reap(i64 pid, i32 *status) {
    i64 r;
    do {
        r = sc(NR_WAIT4, pid, (i64)status, 0, 0, 0, 0);
    } while (r == -EINTR);
    return r;
}
static i64 shell_status(i32 status) {
    return (status & 0x7f) ? 128 + (status & 0x7f) : (status >> 8) & 0xff;
}
static i64 fork_(void) { return sc(NR_CLONE, SIGCHLD, 0, 0, 0, 0, 0); }

/* Every page is touched here, before anything can fork: a child forked from
 * a thread, or vforked, then runs on pages its parent has used, and the rows
 * test the exec, not a child's first touch of an inherited page (#3415). */
static void *stack_new(void) {
    i64 base = sc(NR_MMAP, 0, 65536, PROT_RW, MAP_PRIVATE | MAP_ANON, -1, 0);
    CHECK(base > 0, base);
    for (u64 page = 0; page < 65536; page += 4096) {
        ((volatile char *)base)[page] = 0;
    }
    return (void *)(base + 65536 - 64);
}
static i64 thread(void (*entry)(i64), i64 arg) {
    i64 tid = spawn(CLONE_THREAD_FLAGS, stack_new(), entry, arg);
    CHECK(tid > 0, tid);
    return tid;
}
static void settle(void) {
    struct timespec ts = {0, 20000000};
    sc(NR_PPOLL, 0, 0, (i64)&ts, 0, 8, 0);
}
static void spin(u64 turns) {
    for (volatile u64 i = 0; i < turns; i++) {
        cpu_relax();
    }
}

static i64 delay_index = -1;
/* Each race index delays one side: odd ones the exec, even ones the event
 * it races. */
static void delay_exec(void) {
    if (delay_index & 1) {
        spin((u64)delay_index * 400);
    }
}
static void delay_event(void) {
    if (!(delay_index & 1)) {
        spin((u64)delay_index * 400);
    }
}

static i64 act(i64 sig, u64 handler, u64 flags, struct ksigaction *old) {
    struct ksigaction sa = {handler, flags, 0, 0};
#if defined(__x86_64__)
    if (handler > SIG_IGN_WORD) {
        sa.flags |= SA_RESTORER;
        sa.restorer = (u64)restorer;
    }
#endif
    return sc(NR_SIGACTION, sig, (i64)&sa, (i64)old, 8, 0, 0);
}
static struct ksigaction action_of(i64 sig) {
    struct ksigaction old = {77, 0, 0, 0};
    i64 r = sc(NR_SIGACTION, sig, 0, (i64)&old, 8, 0, 0);
    CHECK(r == 0, r);
    return old;
}
static u64 block(u64 set) {
    u64 old = 0;
    i64 r = sc(NR_SIGPROCMASK, 0, (i64)&set, (i64)&old, 8, 0, 0);
    CHECK(r == 0, r);
    return old;
}
static void unblock(u64 set) {
    i64 r = sc(NR_SIGPROCMASK, 1, (i64)&set, 0, 8, 0, 0);
    CHECK(r == 0, r);
}
static u64 mask_now(void) { return block(0); }
static u64 pending_now(void) {
    u64 set = 0;
    i64 r = sc(NR_SIGPENDING, (i64)&set, 8, 0, 0, 0, 0);
    CHECK(r == 0, r);
    return set;
}

/* ---- process under test ---- */

/* Nonzero initialisers keep the RW segment in the file (see
 * group_stop_threads.c). */
static char *self_path = (char *)1;
static char *file_dir = (char *)1;
static const char *case_name = "?";
static i32 up[2] = {-1, -1};   /* sibling or helper -> P: ready */
static i32 hold[2] = {-1, -1}; /* nobody writes: a wait that never ends */
static volatile u32 never = 1;
static volatile u32 go = 7;
static volatile u32 handled = 7;
static volatile i64 leader_pid = -1;
static u64 pattern = 0x4352c0de4352c0deUL;

static __attribute__((noreturn)) void thread_exit(void) {
    for (;;) {
        sc(NR_EXIT, 0, 0, 0, 0, 0, 0);
    }
}
static void on_signal(i32 sig) {
    (void)sig;
    store(&handled, load(&handled) + 1);
}

/* exec `succ <case> <a..e>`; returns only the errno of a failed exec. */
static i64 exec_succ(i64 a, i64 b, i64 c, i64 d, i64 e) {
    struct line n[5];
    i64 values[5] = {a, b, c, d, e};
    char *argv[9];
    char dir_env[300];
    char *envp[2] = {dir_env, 0};
    struct line env;
    argv[0] = self_path;
    argv[1] = (char *)"succ";
    argv[2] = (char *)case_name;
    for (int i = 0; i < 5; i++) {
        n[i].n = 0;
        put_d(&n[i], values[i]);
        n[i].text[n[i].n] = 0;
        argv[3 + i] = n[i].text;
    }
    argv[8] = 0;
    env.n = 0;
    put_s(&env, "XW_DIR=");
    put_s(&env, file_dir);
    for (u64 i = 0; i < env.n && i < sizeof(dir_env) - 1; i++) {
        dir_env[i] = env.text[i];
    }
    dir_env[env.n] = 0;
    return sc(NR_EXECVE, (i64)self_path, (i64)argv, (i64)envp, 0, 0, 0);
}
static __attribute__((noreturn)) void exec_or_fail(i64 a, i64 b, i64 c, i64 d, i64 e) {
    i64 r = exec_succ(a, b, c, d, e);
    fail_at("exec returned", __LINE__, r);
}
static void pipes(void) {
    i64 r = sc(NR_PIPE2, (i64)up, 0, 0, 0, 0, 0);
    CHECK(r == 0, r);
    r = sc(NR_PIPE2, (i64)hold, 0, 0, 0, 0, 0);
    CHECK(r == 0, r);
}
static void await_ready(void) {
    char b = 0;
    i64 r = get1(up[0], &b);
    CHECK(r == 1 && b == 'W', r);
}

/* The sibling waits a sibling can be parked in at the exec. */
enum park {
    PARK_FUTEX = 1,
    PARK_SLEEP,
    PARK_SUSPEND,
    PARK_PIPE,
    PARK_WAIT4,
    PARK_POLL,
    PARK_STDIN,
    PARK_RUNNING,
};
static __attribute__((noreturn)) void park_now(i64 how) {
    struct timespec ts = {100000, 0};
    struct pollfd p = {hold[0], 1, 0};
    u64 all_but_nothing = 0;
    char b;
    for (;;) {
        switch (how) {
        case PARK_FUTEX:
            sc(NR_FUTEX, (i64)&never, FUTEX_WAIT, load(&never), 0, 0, 0);
            break;
        case PARK_SLEEP:
            sc(NR_NANOSLEEP, (i64)&ts, 0, 0, 0, 0, 0);
            break;
        case PARK_SUSPEND:
            sc(NR_SIGSUSPEND, (i64)&all_but_nothing, 8, 0, 0, 0, 0);
            break;
        case PARK_PIPE:
            sc(NR_READ, hold[0], (i64)&b, 1, 0, 0, 0);
            break;
        case PARK_WAIT4:
            sc(NR_WAIT4, -1, 0, 0, 0, 0, 0);
            break;
        case PARK_POLL:
            sc(NR_PPOLL, (i64)&p, 1, 0, 0, 8, 0);
            break;
        case PARK_STDIN:
            sc(NR_READ, 0, (i64)&b, 1, 0, 0, 0);
            break;
        default:
            cpu_relax();
            break;
        }
    }
}
static void parked_sibling(i64 how) {
    put1(up[1], 'W');
    park_now(how);
}
static i64 with_sibling(i64 how) {
    pipes();
    i64 tid = thread(parked_sibling, how);
    await_ready();
    settle();
    return tid;
}

/* ---- the cases: predecessor `p_*`, successor `s_*` ---- */

static void p_plain(void) { exec_or_fail(getpid_(), 0, 0, 0, 0); }

static void check_identity(i64 pid) {
    CHECK(getpid_() == pid, getpid_());
    CHECK(gettid_() == pid, gettid_());
}
static void s_plain(i64 *a) {
    check_identity(a[0]);
    CHECK(load(&pattern) == 0x4352c0de4352c0deUL, pattern);
}

/* a[0] pid, a[1] the predecessor's sibling: destroyed by the exec. */
static void s_sibling_gone(i64 *a) {
    check_identity(a[0]);
    i64 r = tgkill_(a[0], a[1], 0);
    CHECK(r == -ESRCH, r);
}
static void leader_exec_beside(i64 how) {
    store(&pattern, 1);
    i64 tid = with_sibling(how);
    exec_or_fail(getpid_(), tid, 0, 0, 0);
}
static void p_futex(void) { leader_exec_beside(PARK_FUTEX); }
static void p_sleep(void) { leader_exec_beside(PARK_SLEEP); }
static void p_suspend(void) { leader_exec_beside(PARK_SUSPEND); }
static void p_pipe(void) { leader_exec_beside(PARK_PIPE); }
static void p_poll(void) { leader_exec_beside(PARK_POLL); }
static void p_stdin(void) { leader_exec_beside(PARK_STDIN); }
static void p_running(void) { leader_exec_beside(PARK_RUNNING); }

/* A sibling parked in wait4; the successor's own first blocking wait4 must
 * reap the predecessor's child (#933). */
static __attribute__((noreturn)) void held_child(i64 code) {
    char b = 0;
    sc(NR_CLOSE, hold[1], 0, 0, 0, 0, 0);
    get1(hold[0], &b);
    quit(code);
}
static void p_wait4(void) {
    pipes();
    i64 child = fork_();
    CHECK(child >= 0, child);
    if (child == 0) {
        held_child(5);
    }
    i64 tid = thread(parked_sibling, PARK_WAIT4);
    await_ready();
    settle();
    exec_or_fail(getpid_(), tid, child, hold[1], 0);
}
static void s_reaps_child(i64 *a) {
    i32 status = 0;
    s_sibling_gone(a);
    i64 r = put1((i32)a[3], 'G');
    CHECK(r == 1, r);
    r = reap(-1, &status);
    CHECK(r == a[2], r);
    CHECK(shell_status(status) == 5, status);
}
/* The predecessor's child stays the successor's child (no sibling). */
static void p_children(void) {
    pipes();
    i64 child = fork_();
    CHECK(child >= 0, child);
    if (child == 0) {
        held_child(5);
    }
    exec_or_fail(getpid_(), 0x3fffffff, child, hold[1], 0);
}

/* A non-leader thread execs: it takes the leader's id (execve(2)). */
static void exec_thread(i64 unused) {
    (void)unused;
    while (load(&go) != 1) {
        cpu_relax();
    }
    delay_event();
    exec_or_fail(load(&leader_pid), gettid_(), 0, 0, 0);
}
static void nonleader_exec_beside(i64 how) {
    pipes();
    store(&leader_pid, getpid_());
    thread(exec_thread, 0);
    store(&go, 1);
    park_now(how);
}
static void p_nonleader(void) { nonleader_exec_beside(PARK_FUTEX); }
static void p_nonleader_running(void) { nonleader_exec_beside(PARK_RUNNING); }
static void p_nonleader_pipe(void) { nonleader_exec_beside(PARK_PIPE); }

/* Two threads exec at once: one successor, never two and never none. */
static void p_two_execs(void) {
    store(&leader_pid, getpid_());
    i64 tid = thread(exec_thread, 0);
    store(&go, 1);
    delay_exec();
    exec_or_fail(getpid_(), tid, 0, 0, 0);
}

/* A sibling's exit_group beside the exec: the group exits 7, or the exec
 * destroyed the sibling first. Never a hang, never another status. */
static void exit_group_thread(i64 unused) {
    (void)unused;
    while (load(&go) != 1) {
        cpu_relax();
    }
    delay_event();
    quit(7);
}
static void p_vs_exit_group(void) {
    i64 tid = thread(exit_group_thread, 0);
    store(&go, 1);
    delay_exec();
    exec_or_fail(getpid_(), tid, 0, 0, 0);
}
static void exec_or_die_thread(i64 unused) {
    (void)unused;
    store(&go, 1);
    delay_exec();
    exec_or_fail(load(&leader_pid), gettid_(), 0, 0, 0);
}
static void p_nonleader_vs_exit_group(void) {
    store(&leader_pid, getpid_());
    thread(exec_or_die_thread, 0);
    exit_group_thread(0);
}
static void kill_thread(i64 unused) {
    (void)unused;
    while (load(&go) != 1) {
        cpu_relax();
    }
    delay_event();
    kill_(load(&leader_pid), SIGKILL);
    park_now(PARK_RUNNING);
}
static void p_vs_sibling_sigkill(void) {
    store(&leader_pid, getpid_());
    i64 tid = thread(kill_thread, 0);
    store(&go, 1);
    delay_exec();
    exec_or_fail(getpid_(), tid, 0, 0, 0);
}

/* A helper process signals P across its exec. The successor reaps it. */
static i64 signal_helper(i64 first, i64 second) {
    i64 target = getpid_();
    pipes();
    i64 helper = fork_();
    CHECK(helper >= 0, helper);
    if (helper == 0) {
        put1(up[1], 'W');
        delay_event();
        kill_(target, first);
        if (second) {
            kill_(target, second);
        }
        quit(0);
    }
    await_ready();
    delay_exec();
    return helper;
}
static void s_reaps_helper(i64 *a) {
    i32 status = 0;
    check_identity(a[0]);
    i64 r = reap(a[1], &status);
    CHECK(r == a[1], r);
    CHECK(status == 0, status);
}
static void p_vs_sigkill(void) {
    i64 helper = signal_helper(SIGKILL, 0);
    exec_or_fail(getpid_(), helper, 0, 0, 0);
}
static void p_vs_stop(void) {
    i64 helper = signal_helper(SIGSTOP, SIGCONT);
    exec_or_fail(getpid_(), helper, 0, 0, 0);
}
static void p_vs_stop_threads(void) {
    i64 helper = signal_helper(SIGSTOP, SIGCONT);
    thread(parked_sibling, PARK_FUTEX);
    exec_or_fail(getpid_(), helper, 0, 0, 0);
}
/* A caught signal across the exec runs the old handler before it, or kills
 * the successor by default. It never enters the old handler's address in
 * the new image. */
static void p_vs_caught(void) {
    i64 r = act(SIGUSR1, (u64)on_signal, SA_RESTART, 0);
    CHECK(r == 0, r);
    i64 helper = signal_helper(SIGUSR1, 0);
    exec_or_fail(getpid_(), helper, 0, 0, 0);
}

/* Blocked and pending signals stay pending for the successor (signal(7)). */
static void p_pending_thread(void) {
    block(BIT(SIGUSR1));
    i64 r = tgkill_(getpid_(), gettid_(), SIGUSR1);
    CHECK(r == 0, r);
    exec_or_fail(getpid_(), 0, 0, 0, 0);
}
static void p_pending_process(void) {
    block(BIT(SIGUSR1));
    i64 r = kill_(getpid_(), SIGUSR1);
    CHECK(r == 0, r);
    exec_or_fail(getpid_(), 0, 0, 0, 0);
}
static void pending_is(u64 set) {
    CHECK((mask_now() & set) == set, mask_now());
    CHECK(pending_now() == set, pending_now());
}
static void s_pending_handler(i64 *a) {
    check_identity(a[0]);
    pending_is(BIT(SIGUSR1));
    store(&handled, 0);
    i64 r = act(SIGUSR1, (u64)on_signal, 0, 0);
    CHECK(r == 0, r);
    unblock(BIT(SIGUSR1));
    CHECK(load(&handled) == 1, load(&handled));
    CHECK(pending_now() == 0, pending_now());
}
/* No handler: the default action ends the successor by SIGUSR1. A pid
 * namespace's init is not sent it (pid_namespaces(7)): it lives, with
 * nothing left pending. */
static void s_pending_default(i64 *a) {
    struct line l;
    check_identity(a[0]);
    pending_is(BIT(SIGUSR1));
    l.n = 0;
    put_s(&l, "S pending seen\n");
    flush_to(&l, 1);
    unblock(BIT(SIGUSR1));
    CHECK(a[0] == 1, a[0]);
    CHECK(pending_now() == 0, pending_now());
}
/* Beside a sibling: a signal pending on the sibling alone dies with it, one
 * for the process stays. */
static void p_pending_beside(void) {
    block(BIT(SIGUSR1) | BIT(SIGUSR2));
    i64 tid = with_sibling(PARK_FUTEX);
    i64 r = tgkill_(getpid_(), tid, SIGUSR2);
    CHECK(r == 0, r);
    r = kill_(getpid_(), SIGUSR1);
    CHECK(r == 0, r);
    exec_or_fail(getpid_(), tid, 0, 0, 0);
}
/* A non-leader's own pending signal goes with it to the successor; the
 * leader's private one dies with the leader. */
static void pending_exec_thread(i64 unused) {
    (void)unused;
    i64 r = tgkill_(load(&leader_pid), gettid_(), SIGUSR1);
    CHECK(r == 0, r);
    exec_or_fail(load(&leader_pid), gettid_(), 0, 0, 0);
}
static void p_nonleader_pending(void) {
    store(&leader_pid, getpid_());
    block(BIT(SIGUSR1) | BIT(SIGUSR2));
    i64 r = tgkill_(getpid_(), getpid_(), SIGUSR2);
    CHECK(r == 0, r);
    thread(pending_exec_thread, 0);
    park_now(PARK_FUTEX);
}
static void s_pending_beside(i64 *a) {
    s_sibling_gone(a);
    u64 both = BIT(SIGUSR1) | BIT(SIGUSR2);
    CHECK((mask_now() & both) == both, mask_now());
    CHECK(pending_now() == BIT(SIGUSR1), pending_now());
}

/* Handlers reset to default, ignores stay, the mask stays, the alternate
 * stack goes (execve(2), sigaltstack(2)). */
static u64 alt_stack[1024] = {1};
static void p_dispositions(void) {
    struct stack_desc ss = {(u64)alt_stack, 0, 0, sizeof(alt_stack)};
    i64 r = act(SIGUSR1, (u64)on_signal, SA_ONSTACK | SA_RESTART, 0);
    CHECK(r == 0, r);
    r = act(SIGUSR2, SIG_IGN_WORD, 0, 0);
    CHECK(r == 0, r);
    r = act(SIGCHLD, SIG_IGN_WORD, 0, 0);
    CHECK(r == 0, r);
    r = sc(NR_SIGALTSTACK, (i64)&ss, 0, 0, 0, 0, 0);
    CHECK(r == 0, r);
    block(BIT(SIGHUP));
    exec_or_fail(getpid_(), 0, 0, 0, 0);
}
static void s_dispositions(i64 *a) {
    struct stack_desc ss = {7, 7, 0, 7};
    check_identity(a[0]);
    CHECK(action_of(SIGUSR1).handler == 0, action_of(SIGUSR1).handler);
    CHECK(action_of(SIGUSR2).handler == SIG_IGN_WORD, action_of(SIGUSR2).handler);
    CHECK(action_of(SIGCHLD).handler == SIG_IGN_WORD, action_of(SIGCHLD).handler);
    CHECK(mask_now() == BIT(SIGHUP), mask_now());
    i64 r = sc(NR_SIGALTSTACK, 0, (i64)&ss, 0, 0, 0, 0);
    CHECK(r == 0, r);
    CHECK(ss.flags == 2 && ss.sp == 0, ss.flags);
}
/* An exec inside a handler: no sigreturn ran, so the handler's own mask
 * is the successor's. */
static void exec_in_handler(i32 sig) {
    (void)sig;
    exec_or_fail(getpid_(), 0, 0, 0, 0);
}
static void p_in_handler(void) {
    i64 r = act(SIGUSR1, (u64)exec_in_handler, 0, 0);
    CHECK(r == 0, r);
    r = tgkill_(getpid_(), gettid_(), SIGUSR1);
    fail_at("handler never ran", __LINE__, r);
}
static void s_in_handler(i64 *a) {
    check_identity(a[0]);
    CHECK(mask_now() == BIT(SIGUSR1), mask_now());
    CHECK(action_of(SIGUSR1).handler == 0, action_of(SIGUSR1).handler);
}

/* setitimer(2) timers survive an exec, timer_create(2) ones don't. */
struct itimer {
    i64 every_s, every_us, value_s, value_us;
};
static void p_itimer(void) {
    struct itimer it = {7, 0, 3600, 0};
    i64 r = sc(NR_SETITIMER, 0, (i64)&it, 0, 0, 0, 0);
    CHECK(r == 0, r);
    exec_or_fail(getpid_(), 0, 0, 0, 0);
}
static void s_itimer(i64 *a) {
    struct itimer it = {0, 0, 0, 0};
    check_identity(a[0]);
    i64 r = sc(NR_GETITIMER, 0, (i64)&it, 0, 0, 0, 0);
    CHECK(r == 0, r);
    CHECK(it.value_s > 3000 && it.value_s <= 3600, it.value_s);
    CHECK(it.every_s == 7, it.every_s);
}
static void p_itimer_fires(void) {
    struct itimer it = {0, 0, 0, 100000};
    block(BIT(SIGALRM));
    i64 r = sc(NR_SETITIMER, 0, (i64)&it, 0, 0, 0, 0);
    CHECK(r == 0, r);
    exec_or_fail(getpid_(), 0, 0, 0, 0);
}
static void s_itimer_fires(i64 *a) {
    u64 set = BIT(SIGALRM);
    struct timespec bound = {15, 0};
    i64 r;
    check_identity(a[0]);
    do {
        r = sc(NR_SIGTIMEDWAIT, (i64)&set, 0, (i64)&bound, 8, 0, 0);
    } while (r == -EINTR);
    CHECK(r == SIGALRM, r);
}
static void p_posix_timer(void) {
    i32 id = -1;
    i64 r = sc(NR_TIMER_CREATE, 1, 0, (i64)&id, 0, 0, 0);
    CHECK(r == 0, r);
    exec_or_fail(getpid_(), id, 0, 0, 0);
}
static void s_posix_timer(i64 *a) {
    struct itimer it;
    check_identity(a[0]);
    i64 r = sc(NR_TIMER_GETTIME, a[1], (i64)&it, 0, 0, 0, 0);
    CHECK(r == -EINVAL, r);
}

/* Close-on-exec descriptors close at the commit: a reader sees EOF. Others
 * keep their number, flags and offset. */
static void p_cloexec(void) {
    i32 status_pipe[2] = {-1, -1};
    pipes();
    i64 r = sc(NR_PIPE2, (i64)status_pipe, O_CLOEXEC, 0, 0, 0, 0);
    CHECK(r == 0, r);
    r = sc(NR_FCNTL, status_pipe[0], 2, 0, 0, 0, 0); /* F_SETFD */
    CHECK(r == 0, r);
    r = put1(up[1], 'K');
    CHECK(r == 1, r);
    i64 file = sc(NR_OPENAT, AT_FDCWD, (i64)self_path, 0, 0, 0, 0);
    CHECK(file >= 0, file);
    r = sc(NR_LSEEK, file, 1, 0, 0, 0, 0);
    CHECK(r == 1, r);
    exec_or_fail(getpid_(), status_pipe[0], status_pipe[1], up[0], file);
}
static void s_cloexec(i64 *a) {
    char b = 0;
    check_identity(a[0]);
    i64 r = sc(NR_FCNTL, a[2], 1, 0, 0, 0, 0); /* F_GETFD */
    CHECK(r == -EBADF, r);
    r = get1((i32)a[1], &b);
    CHECK(r == 0, r);
    r = get1((i32)a[3], &b);
    CHECK(r == 1 && b == 'K', r);
    r = sc(NR_LSEEK, a[4], 0, 1, 0, 0, 0);
    CHECK(r == 1, r);
    r = get1((i32)a[4], &b);
    CHECK(r == 1 && b == 'E', r);
}

/* ---- failing execs ---- */

static char big[140000] = {1};
static char path_buf[600] = {1};
static char *in_dir(const char *name) {
    struct line l;
    l.n = 0;
    put_s(&l, file_dir);
    put_s(&l, "/");
    put_s(&l, name);
    for (u64 i = 0; i < l.n; i++) {
        path_buf[i] = l.text[i];
    }
    path_buf[l.n] = 0;
    return path_buf;
}
static i64 try_exec(const char *path, char **argv) {
    char *none[1] = {0};
    char *dflt[2] = {(char *)"x", 0};
    return sc(NR_EXECVE, (i64)path, (i64)(argv ? argv : dflt), (i64)none, 0, 0, 0);
}
/* Each failure's errno, on stdout beside the native values. */
static void failing_execs(void) {
    struct line l;
    char *big_argv[3] = {(char *)"x", big, 0};
    char *bad_argv[2] = {(char *)8, 0};
    l.n = 0;
    put_s(&l, "E enoent=");
    put_d(&l, try_exec(in_dir("xw_missing"), 0));
    put_s(&l, " empty=");
    put_d(&l, try_exec("", 0));
    put_s(&l, " notdir=");
    put_d(&l, try_exec(in_dir("xw_not_elf/x"), 0));
    put_s(&l, " dir=");
    put_d(&l, try_exec("/", 0));
    put_s(&l, " noexec_mode=");
    put_d(&l, try_exec(in_dir("xw_noexec"), 0));
    put_s(&l, " not_elf=");
    put_d(&l, try_exec(in_dir("xw_not_elf"), 0));
    put_s(&l, " no_interp=");
    put_d(&l, try_exec(in_dir("xw_no_interp"), 0));
    for (u64 i = 0; i < sizeof(big) - 1; i++) {
        big[i] = 'a';
    }
    big[sizeof(big) - 1] = 0;
    put_s(&l, " toobig=");
    put_d(&l, try_exec(self_path, big_argv));
    big[5000] = 0;
    big[0] = '/';
    put_s(&l, " toolong=");
    put_d(&l, try_exec(big, 0));
    put_s(&l, " badpath=");
    put_d(&l, try_exec((const char *)8, 0));
    put_s(&l, " badargv=");
    put_d(&l, try_exec(self_path, bad_argv));
    put_s(&l, "\n");
    flush_to(&l, 1);
}
/* Every failing exec leaves the caller, its sibling, memory, descriptors,
 * signal state and timer as they were; the next exec succeeds. */
static void fail_intact(i64 tid) {
    i64 pid = getpid_();
    i32 ce[2] = {-1, -1};
    struct itimer it = {0, 0, 3600, 0};
    i64 r = sc(NR_PIPE2, (i64)ce, O_CLOEXEC, 0, 0, 0, 0);
    CHECK(r == 0, r);
    r = act(SIGUSR1, (u64)on_signal, 0, 0);
    CHECK(r == 0, r);
    r = sc(NR_SETITIMER, 0, (i64)&it, 0, 0, 0, 0);
    CHECK(r == 0, r);
    block(BIT(SIGHUP) | BIT(SIGUSR2));
    r = kill_(pid, SIGUSR2);
    CHECK(r == 0, r);
    store(&pattern, 0x1234);
    store(&handled, 0);
    failing_execs();
    CHECK(getpid_() == pid && load(&pattern) == 0x1234, pattern);
    CHECK((mask_now() & (BIT(SIGHUP) | BIT(SIGUSR2))) == (BIT(SIGHUP) | BIT(SIGUSR2)), mask_now());
    CHECK(pending_now() == BIT(SIGUSR2), pending_now());
    CHECK(action_of(SIGUSR1).handler == (u64)on_signal, action_of(SIGUSR1).handler);
    r = sc(NR_FCNTL, ce[1], 1, 0, 0, 0, 0);
    CHECK(r == 1, r);
    r = sc(NR_GETITIMER, 0, (i64)&it, 0, 0, 0, 0);
    CHECK(r == 0 && it.value_s > 3000, it.value_s);
    r = tgkill_(pid, gettid_(), SIGUSR1);
    CHECK(r == 0 && load(&handled) == 1, load(&handled));
    if (tid) {
        char b = 0;
        r = tgkill_(pid, tid, 0);
        CHECK(r == 0, r);
        r = put1(hold[1], 'A');
        CHECK(r == 1, r);
        r = get1(up[0], &b);
        CHECK(r == 1 && b == 'a', r);
    }
    exec_or_fail(pid, tid ? tid : 0x3fffffff, ce[1], 0, 0);
}
static void p_fail(void) { fail_intact(0); }
static void echo_thread(i64 unused) {
    char b = 0;
    (void)unused;
    put1(up[1], 'W');
    if (get1(hold[0], &b) == 1 && b == 'A') {
        put1(up[1], 'a');
    }
    park_now(PARK_FUTEX);
}
static void p_fail_threads(void) {
    pipes();
    block(BIT(SIGUSR2));
    i64 tid = thread(echo_thread, 0);
    await_ready();
    settle();
    fail_intact(tid);
}
static void s_after_fail(i64 *a) {
    s_sibling_gone(a);
    i64 r = sc(NR_FCNTL, a[2], 1, 0, 0, 0, 0);
    CHECK(r == -EBADF, r);
    CHECK(pending_now() == BIT(SIGUSR2), pending_now());
}

/* ---- shared mappings ---- */

/* The kernel finds no page at `address`: a write(2) from it is EFAULT. */
static void check_unmapped(i64 address) {
    i32 probe[2] = {-1, -1};
    i64 r = sc(NR_PIPE2, (i64)probe, 0, 0, 0, 0, 0);
    CHECK(r == 0, r);
    r = sc(NR_WRITE, probe[1], address, 1, 0, 0, 0);
    CHECK(r == -EFAULT, r);
}

/* An anonymous MAP_SHARED page shared with a helper outlives P's exec for
 * the helper and leaves P's image. */
static void p_map_shared(void) {
    pipes();
    i64 page = sc(NR_MMAP, 0, 4096, PROT_RW, MAP_SHARED | MAP_ANON, -1, 0);
    CHECK(page > 0, page);
    volatile u32 *w = (volatile u32 *)page;
    store(w, 1);
    i64 helper = fork_();
    CHECK(helper >= 0, helper);
    if (helper == 0) {
        char b = 0;
        put1(up[1], 'W');
        /* The successor writes `hold`: the exec has committed. */
        i64 r = get1(hold[0], &b);
        CHECK(r == 1, r);
        CHECK(load(w) == 2, load(w));
        store(w, 3);
        CHECK(load(w) == 3, load(w));
        i64 grand = fork_();
        CHECK(grand >= 0, grand);
        if (grand == 0) {
            quit(load(w) == 3 ? 0 : 1);
        }
        i32 status = 0;
        r = reap(grand, &status);
        CHECK(r == grand && status == 0, status);
        quit(0);
    }
    await_ready();
    store(w, 2);
    exec_or_fail(getpid_(), helper, page, hold[1], 0);
}
static void s_map_shared(i64 *a) {
    check_unmapped(a[2]);
    i64 r = put1((i32)a[3], 'G');
    CHECK(r == 1, r);
    s_reaps_helper(a);
}
/* A MAP_SHARED file page written before the exec (no msync) is in the file
 * the successor reads. */
static void p_map_file(void) {
    i64 file = sc(NR_OPENAT, AT_FDCWD, (i64)in_dir("xw_shared"), O_RDWR, 0, 0, 0);
    CHECK(file >= 0, file);
    i64 page = sc(NR_MMAP, 0, 4096, PROT_RW, MAP_SHARED, file, 0);
    CHECK(page > 0, page);
    *(volatile u32 *)page = 0x43524352;
    exec_or_fail(getpid_(), file, page, 0, 0);
}
static void s_map_file(i64 *a) {
    u32 word = 0;
    check_identity(a[0]);
    i64 r = sc(NR_READ, a[1], (i64)&word, 4, 0, 0, 0);
    CHECK(r == 4 && word == 0x43524352, word);
    check_unmapped(a[2]);
}
/* A sibling destroyed by the exec holds a robust futex in shared memory:
 * its waiter in another process is told the owner died
 * (set_robust_list(2)). */
struct robust {
    u64 next;
    u64 self_next;
    i64 offset;
    u64 pending;
    volatile u32 *word;
};
static struct robust *lock_page = (struct robust *)1;
static void robust_owner(i64 unused) {
    (void)unused;
    struct robust *l = lock_page;
    i64 r = sc(NR_SET_ROBUST_LIST, (i64)&l->next, 24, 0, 0, 0, 0);
    CHECK(r == 0, r);
    store(l->word, (u32)gettid_() | 0x80000000U);
    put1(up[1], 'W');
    park_now(PARK_FUTEX);
}
static void p_robust(void) {
    pipes();
    i64 shared = sc(NR_MMAP, 0, 4096, PROT_RW, MAP_SHARED | MAP_ANON, -1, 0);
    CHECK(shared > 0, shared);
    i64 list = sc(NR_MMAP, 0, 4096, PROT_RW, MAP_PRIVATE | MAP_ANON, -1, 0);
    CHECK(list > 0, list);
    /* head {next, offset, pending}: one entry node inside `shared`. */
    u64 *head = (u64 *)list;
    u64 *node = (u64 *)shared;
    volatile u32 *word = (volatile u32 *)(shared + 64);
    head[0] = (u64)node;
    head[1] = 64;
    head[2] = 0;
    node[0] = (u64)head;
    lock_page = (struct robust *)list;
    lock_page->word = word;
    thread(robust_owner, 0);
    await_ready();
    u32 held = load(word);
    i64 helper = fork_();
    CHECK(helper >= 0, helper);
    if (helper == 0) {
        struct timespec bound = {10, 0};
        put1(up[1], 'W');
        i64 r = sc(NR_FUTEX, (i64)word, FUTEX_WAIT, held, (i64)&bound, 0, 0);
        CHECK(r == 0 || r == -EAGAIN || r == -EINTR, r);
        CHECK(load(word) & FUTEX_OWNER_DIED, load(word));
        quit(0);
    }
    await_ready();
    settle();
    exec_or_fail(getpid_(), helper, 0, 0, 0);
}

/* ---- successor's own work ---- */

/* Successor after successor: each exec starts from a committed one. */
#define CHAIN 20
static void p_chain(void) { exec_or_fail(getpid_(), 1, 0, 0, 0); }
static void s_chain(i64 *a) {
    check_identity(a[0]);
    if (a[1] < CHAIN) {
        exec_or_fail(a[0], a[1] + 1, 0, 0, 0);
    }
}
/* The successor is a full process: threads, fork, and a child's exec
 * beside its own live thread (#936, #2832). */
static void s_succ_forks(i64 *a) {
    i32 status = 0;
    check_identity(a[0]);
    with_sibling(PARK_FUTEX);
    for (int i = 0; i < 3; i++) {
        i64 child = fork_();
        CHECK(child >= 0, child);
        if (child == 0) {
            case_name = "quiet";
            exec_or_fail(getpid_(), 0, 0, 0, 0);
        }
        i64 r = reap(child, &status);
        CHECK(r == child, r);
        CHECK(shell_status(status) == 42, shell_status(status));
    }
}
static void s_quiet(i64 *a) {
    check_identity(a[0]);
    quit(42);
}

/* Attributes execve(2) preserves. */
static void p_ids(void) {
    i64 pid = getpid_();
    sc(NR_SETPGID, 0, 0, 0, 0, 0, 0);
    sc(NR_UMASK, 0135, 0, 0, 0, 0, 0);
    exec_or_fail(pid, sc(NR_GETPPID, 0, 0, 0, 0, 0, 0), sc(NR_GETPGID, 0, 0, 0, 0, 0, 0),
                 sc(NR_GETSID, 0, 0, 0, 0, 0, 0), 0);
}
static void s_ids(i64 *a) {
    check_identity(a[0]);
    CHECK(sc(NR_GETPPID, 0, 0, 0, 0, 0, 0) == a[1], sc(NR_GETPPID, 0, 0, 0, 0, 0, 0));
    CHECK(sc(NR_GETPGID, 0, 0, 0, 0, 0, 0) == a[2], sc(NR_GETPGID, 0, 0, 0, 0, 0, 0));
    CHECK(sc(NR_GETSID, 0, 0, 0, 0, 0, 0) == a[3], sc(NR_GETSID, 0, 0, 0, 0, 0, 0));
    i64 mask = sc(NR_UMASK, 0, 0, 0, 0, 0, 0);
    CHECK(mask == 0135, mask);
}
/* Nothing of the predecessor's registers reaches the successor. */
static void p_regs(void) {
    tls_pattern();
    fp_pattern();
    exec_or_fail(getpid_(), 0, 0, 0, 0);
}

/* `count` KiB of argument strings arrive intact. */
static __attribute__((noreturn)) void args_exec(int count) {
    char *argv[104];
    char *envp[2] = {(char *)"XW_DIR=/", 0};
    argv[0] = self_path;
    argv[1] = (char *)"succ";
    argv[2] = (char *)case_name;
    for (int i = 0; i < count; i++) {
        char *s = big + i * 1024;
        for (int j = 0; j < 1023; j++) {
            s[j] = (char)('a' + (i + j) % 26);
        }
        s[1023] = 0;
        argv[3 + i] = s;
    }
    argv[3 + count] = 0;
    i64 r = sc(NR_EXECVE, (i64)self_path, (i64)argv, (i64)envp, 0, 0, 0);
    fail_at("exec returned", __LINE__, r);
}
static void p_args_40k(void) { args_exec(40); }
static void p_big_args(void) { args_exec(100); }
static void s_args(int count, u64 argc, char **argv) {
    CHECK(argc == (u64)count + 3, argc);
    for (int i = 0; i < count; i++) {
        CHECK(len_of(argv[3 + i]) == 1023, i);
        for (int j = 0; j < 1023; j++) {
            CHECK(argv[3 + i][j] == (char)('a' + (i + j) % 26), i);
        }
    }
}

/* A sibling creates threads and processes across the exec. */
static void exit_at_once(i64 unused) {
    (void)unused;
    thread_exit();
}
static void births_thread(i64 unused) {
    void *stack = stack_new();
    (void)unused;
    put1(up[1], 'W');
    for (;;) {
        spawn(CLONE_THREAD_FLAGS, stack, exit_at_once, 0);
        spin(2000);
    }
}
static void p_vs_clone(void) {
    pipes();
    i64 tid = thread(births_thread, 0);
    await_ready();
    spin((u64)delay_index * 400);
    exec_or_fail(getpid_(), tid, 0, 0, 0);
}
static void forks_thread(i64 unused) {
    (void)unused;
    put1(up[1], 'W');
    for (;;) {
        i64 child = fork_();
        if (child == 0) {
            quit(0);
        }
        if (child > 0) {
            reap(child, 0);
        }
    }
}
static void p_vs_fork(void) {
    pipes();
    i64 tid = thread(forks_thread, 0);
    await_ready();
    spin((u64)delay_index * 400);
    exec_or_fail(getpid_(), tid, 0, 0, 0);
}

/* A vfork child's failed exec does not release its parent; its next one
 * does. `flag` is the shared mm (vfork(2)). */
static volatile u32 vfork_flag = 9;
static void p_vfork_fail(void) {
    char *none[1] = {0};
    char *argv[2] = {(char *)"x", 0};
    i64 r = sc(NR_EXECVE, (i64)in_dir("xw_missing"), (i64)argv, (i64)none, 0, 0, 0);
    CHECK(r == -ENOENT, r);
    settle();
    store(&vfork_flag, 1);
    exec_or_fail(getpid_(), 0, 0, 0, 0);
}

enum forms { ROOT = 1, FORK = 2, VFORK = 4, TFORK = 8 };
#define THREADED (ROOT | FORK | TFORK)
#define ANY (ROOT | FORK | VFORK | TFORK)

struct test_case {
    const char *name;
    void (*pred)(void);
    void (*succ)(i64 *args);
    int forms;
    i64 also; /* another allowed end: 0 none */
    i64 only; /* the one allowed end instead of 42: 0 none */
};
#define RACE_ROUNDS 16

static const struct test_case cases[] = {
    {"plain", p_plain, s_plain, ANY, 0, 0},
    {"parked_futex", p_futex, s_sibling_gone, THREADED, 0, 0},
    {"parked_sleep", p_sleep, s_sibling_gone, THREADED, 0, 0},
    {"parked_sigsuspend", p_suspend, s_sibling_gone, THREADED, 0, 0},
    {"parked_pipe", p_pipe, s_sibling_gone, THREADED, 0, 0},
    {"parked_poll", p_poll, s_sibling_gone, THREADED, 0, 0},
    {"parked_stdin", p_stdin, s_sibling_gone, THREADED, 0, 0},
    {"parked_wait4", p_wait4, s_reaps_child, THREADED, 0, 0},
    {"running", p_running, s_sibling_gone, THREADED, 0, 0},
    {"children", p_children, s_reaps_child, THREADED, 0, 0},
    {"nonleader", p_nonleader, s_sibling_gone, THREADED, 0, 0},
    {"nonleader_running", p_nonleader_running, s_sibling_gone, THREADED, 0, 0},
    {"nonleader_pipe", p_nonleader_pipe, s_sibling_gone, THREADED, 0, 0},
    {"nonleader_pending", p_nonleader_pending, s_pending_beside, THREADED, 0, 0},
    {"two_execs", p_two_execs, s_plain, THREADED, 0, 0},
    {"vs_exit_group", p_vs_exit_group, s_sibling_gone, THREADED, 7, 0},
    {"nonleader_vs_exit_group", p_nonleader_vs_exit_group, s_sibling_gone, THREADED, 7, 0},
    {"vs_sibling_sigkill", p_vs_sibling_sigkill, s_sibling_gone, THREADED, 137, 0},
    {"vs_sigkill", p_vs_sigkill, s_reaps_helper, THREADED, 137, 0},
    {"vs_stop", p_vs_stop, s_reaps_helper, THREADED, 0, 0},
    {"vs_stop_threads", p_vs_stop_threads, s_reaps_helper, THREADED, 0, 0},
    {"vs_caught", p_vs_caught, s_reaps_helper, THREADED, 138, 0},
    {"vs_clone", p_vs_clone, s_sibling_gone, THREADED, 0, 0},
    {"vs_fork", p_vs_fork, s_sibling_gone, THREADED, 0, 0},
    {"pending_thread", p_pending_thread, s_pending_handler, ANY, 0, 0},
    {"pending_process", p_pending_process, s_pending_handler, ANY, 0, 0},
    {"pending_default", p_pending_process, s_pending_default, ANY, 0, 138},
    {"pending_beside", p_pending_beside, s_pending_beside, THREADED, 0, 0},
    {"dispositions", p_dispositions, s_dispositions, THREADED, 0, 0},
    {"in_handler", p_in_handler, s_in_handler, THREADED, 0, 0},
    {"itimer", p_itimer, s_itimer, ANY, 0, 0},
    {"itimer_fires", p_itimer_fires, s_itimer_fires, ANY, 0, 0},
    {"posix_timer", p_posix_timer, s_posix_timer, THREADED, 0, 0},
    {"cloexec", p_cloexec, s_cloexec, ANY, 0, 0},
    {"fail", p_fail, s_after_fail, THREADED, 0, 0},
    {"fail_threads", p_fail_threads, s_after_fail, THREADED, 0, 0},
    {"vfork_fail", p_vfork_fail, s_plain, VFORK, 0, 0},
    {"map_shared", p_map_shared, s_map_shared, THREADED, 0, 0},
    {"map_file", p_map_file, s_map_file, THREADED, 0, 0},
    {"robust", p_robust, s_reaps_helper, THREADED, 0, 0},
    {"chain", p_chain, s_chain, ANY, 0, 0},
    {"succ_forks", p_plain, s_succ_forks, ANY, 0, 0},
    {"ids", p_ids, s_ids, THREADED, 0, 0},
    {"regs", p_regs, s_plain, ANY, 0, 0},
    {"args_40k", p_args_40k, 0, ANY, 0, 0},
    {"big_args", p_big_args, 0, ANY, 0, 0},
    {"quiet", p_plain, s_quiet, 0, 0, 0},
};
#define CASES (sizeof(cases) / sizeof(cases[0]))

static const struct test_case *find(const char *name) {
    for (u64 i = 0; i < CASES; i++) {
        if (eq(cases[i].name, name)) {
            return &cases[i];
        }
    }
    fail_at("unknown case", __LINE__, 0);
}

static const struct test_case *current = (const struct test_case *)1;
static __attribute__((noreturn)) void run_pred(i64 unused) {
    (void)unused;
    current->pred();
    fail_at("predecessor returned", __LINE__, 0);
}

static i32 born[2] = {-1, -1};
static void fork_from_thread(i64 unused) {
    (void)unused;
    i64 child = fork_();
    if (child == 0) {
        run_pred(0);
    }
    sc(NR_WRITE, born[1], (i64)&child, 8, 0, 0, 0);
    thread_exit();
}

static i64 run_child(const struct test_case *c, int form, i64 index) {
    i64 child;
    i32 status = 0;
    current = c;
    case_name = c->name;
    delay_index = index;
    store(&vfork_flag, 0);
    if (form == VFORK) {
        child = spawn(CLONE_VFORK_FLAGS, stack_new(), run_pred, 0);
        if (c->pred == p_vfork_fail && load(&vfork_flag) != 1) {
            struct line l;
            l.n = 0;
            put_s(&l, "NOTE vfork parent resumed with the child's store unseen\n");
            flush_to(&l, 2);
        }
    } else if (form == TFORK) {
        i64 r = sc(NR_PIPE2, (i64)born, 0, 0, 0, 0, 0);
        CHECK(r == 0, r);
        thread(fork_from_thread, 0);
        do {
            r = sc(NR_READ, born[0], (i64)&child, 8, 0, 0, 0);
        } while (r == -EINTR);
        CHECK(r == 8, r);
        sc(NR_CLOSE, born[0], 0, 0, 0, 0, 0);
        sc(NR_CLOSE, born[1], 0, 0, 0, 0, 0);
    } else {
        child = fork_();
        if (child == 0) {
            run_pred(0);
        }
    }
    CHECK(child > 0, child);
    i64 r = reap(child, &status);
    CHECK(r == child, r);
    return shell_status(status);
}
static int allowed(const struct test_case *c, i64 status) {
    return c->only ? status == c->only : (status == 42 || (c->also && status == c->also));
}

/* ---- the native oracle ---- */

static void write_file(const char *name, const char *text, i64 mode) {
    i64 fd = sc(NR_OPENAT, AT_FDCWD, (i64)in_dir(name), O_RDWR | O_CREAT | O_TRUNC, mode, 0, 0);
    CHECK(fd >= 0, fd);
    sc(NR_WRITE, fd, (i64)text, (i64)len_of(text), 0, 0, 0);
    sc(NR_CLOSE, fd, 0, 0, 0, 0, 0);
}
static void oracle_root(const struct test_case *c, i64 index, i64 *status_out) {
    struct line n, env;
    i32 status = 0;
    n.n = 0;
    put_d(&n, index);
    n.text[n.n] = 0;
    env.n = 0;
    put_s(&env, "XW_DIR=");
    put_s(&env, file_dir);
    env.text[env.n] = 0;
    char *argv[5] = {self_path, (char *)"root", (char *)c->name, n.text, 0};
    char *envp[2] = {env.text, 0};
    i64 child = fork_();
    CHECK(child >= 0, child);
    if (child == 0) {
        i64 r = sc(NR_EXECVE, (i64)self_path, (i64)argv, (i64)envp, 0, 0, 0);
        fail_at("oracle exec", __LINE__, r);
    }
    i64 r = reap(child, &status);
    CHECK(r == child, r);
    *status_out = shell_status(status);
}
#define ORACLE_DIR "/tmp/exec-witness"
/* One line per race (each end and how often it came), one line per bad row,
 * then the good rows of each set of forms, so a relay that keeps only a few
 * lines loses nothing. */
static __attribute__((noreturn)) void oracle(void) {
    static const int form_bits[4] = {ROOT, FORK, VFORK, TFORK};
    static const char *const form_names[4] = {" root", " fork", " vfork", " tfork"};
    static int good[CASES];
    struct line l;
    i32 in[2] = {-1, -1};
    i64 rows = 0, bad = 0;
    file_dir = (char *)ORACLE_DIR;
    sc(NR_MKDIRAT, AT_FDCWD, (i64)file_dir, 0755, 0, 0, 0);
    write_file("xw_not_elf", "not an ELF, no interpreter line\n", 0755);
    write_file("xw_noexec", "no execute bit\n", 0644);
    write_file("xw_no_interp", "#!/xw_no_such_interpreter\n", 0755);
    /* A standard input nobody writes, for parked_stdin. */
    CHECK(sc(NR_PIPE2, (i64)in, 0, 0, 0, 0, 0) == 0, 0);
    sc(NR_CLOSE, 0, 0, 0, 0, 0, 0);
    i64 zero = sc(NR_FCNTL, in[0], 0, 0, 0, 0, 0); /* F_DUPFD */
    CHECK(zero == 0, zero);
    for (u64 i = 0; i < CASES; i++) {
        const struct test_case *c = &cases[i];
        int racing = c->also || c->pred == p_two_execs || c->pred == p_vs_stop
                     || c->pred == p_vs_stop_threads || c->pred == p_vs_clone
                     || c->pred == p_vs_fork;
        l.n = 0;
        put_s(&l, racing ? "R " : "BAD ");
        put_s(&l, c->name);
        for (int f = 0; f < 4; f++) {
            static u32 seen[256];
            int ok = 1;
            if (!(c->forms & form_bits[f])) {
                continue;
            }
            for (int k = 0; k < 256; k++) {
                seen[k] = 0;
            }
            for (i64 round = 0; round < (racing ? RACE_ROUNDS : 1); round++) {
                i64 status = 0;
                write_file("xw_shared", "....................", 0644);
                if (form_bits[f] == ROOT) {
                    oracle_root(c, round, &status);
                } else {
                    status = run_child(c, form_bits[f], round);
                }
                seen[status & 0xff]++;
                ok = ok && allowed(c, status);
            }
            rows++;
            bad += !ok;
            good[i] |= ok ? form_bits[f] : 0;
            if (ok && !racing) {
                continue;
            }
            put_s(&l, form_names[f]);
            for (int k = 0; k < 256; k++) {
                if (seen[k]) {
                    put_s(&l, " ");
                    put_d(&l, k);
                    put_s(&l, "x");
                    put_d(&l, seen[k]);
                }
            }
            put_s(&l, ok ? "," : " BAD,");
        }
        put_s(&l, "\n");
        if (racing || good[i] != c->forms) {
            flush_to(&l, 1);
        }
    }
    for (int set = 1; set < 16; set++) {
        int any = 0;
        l.n = 0;
        put_s(&l, "ok");
        for (int f = 0; f < 4; f++) {
            put_s(&l, (set & form_bits[f]) ? form_names[f] : "");
        }
        put_s(&l, ":");
        for (u64 i = 0; i < CASES; i++) {
            if (good[i] == set) {
                any = 1;
                put_s(&l, " ");
                put_s(&l, cases[i].name);
            }
        }
        put_s(&l, "\n");
        if (any) {
            flush_to(&l, 1);
        }
    }
    l.n = 0;
    put_s(&l, "O rows=");
    put_d(&l, rows);
    put_s(&l, " bad=");
    put_d(&l, bad);
    put_s(&l, "\n");
    flush_to(&l, 1);
    quit(bad ? 98 : 42);
}

__attribute__((noreturn, used)) void c_main(u64 *sp) {
    u64 leaked_fp = fp_leak();
    u64 leaked_tls = tls_leak();
    u64 argc = sp[0];
    char **argv = (char **)&sp[1];
    char **envp = argv + argc + 1;
    struct line l;
    self_path = argv[0];
    file_dir = (char *)"";
    for (; *envp; envp++) {
        const char *key = "XW_DIR=";
        u64 i = 0;
        while (key[i] && (*envp)[i] == key[i]) {
            i++;
        }
        if (!key[i]) {
            file_dir = *envp + i;
        }
    }
    if (argc < 3) {
        oracle();
    }
    const struct test_case *c = find(argv[2]);
    case_name = c->name;
    current = c;
    if (eq(argv[1], "succ")) {
        if (c->pred == p_regs) {
            CHECK(leaked_fp == 0, leaked_fp);
            CHECK(leaked_tls == 0, leaked_tls);
        }
        if (c->pred == p_big_args) {
            s_args(100, argc, argv);
        } else if (c->pred == p_args_40k) {
            s_args(40, argc, argv);
        } else {
            i64 args[5] = {0, 0, 0, 0, 0};
            for (u64 i = 0; i < 5 && 3 + i < argc; i++) {
                args[i] = number(argv[3 + i]);
            }
            c->succ(args);
        }
        l.n = 0;
        put_s(&l, "S ");
        put_s(&l, c->name);
        put_s(&l, "\n");
        if (!eq(file_dir, ORACLE_DIR)) {
            flush_to(&l, 1);
        }
        quit(42);
    }
    i64 n = argc > 3 ? number(argv[3]) : -1;
    if (eq(argv[1], "root")) {
        delay_index = n < 0 ? 0 : n;
        run_pred(0);
    }
    int form = eq(argv[1], "fork")    ? FORK
               : eq(argv[1], "vfork") ? VFORK
               : eq(argv[1], "tfork") ? TFORK
                                      : 0;
    CHECK(form, 0);
    if (n < 1) {
        n = 1;
    }
    for (i64 round = 0; round < n; round++) {
        i64 status = run_child(c, form, round);
        if (!allowed(c, status)) {
            l.n = 0;
            put_s(&l, "BAD ");
            put_s(&l, c->name);
            put_s(&l, " round=");
            put_d(&l, round);
            put_s(&l, " status=");
            put_d(&l, status);
            put_s(&l, "\n");
            flush_to(&l, 1);
            quit(98);
        }
    }
    l.n = 0;
    put_s(&l, "P ");
    put_s(&l, c->name);
    put_s(&l, " rounds=");
    put_d(&l, n);
    put_s(&l, " ok\n");
    flush_to(&l, 1);
    quit(42);
}
