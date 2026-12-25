#ifndef SYS_H
#define SYS_H

typedef unsigned long u64;
typedef long i64;
typedef unsigned int u32;
typedef int i32;
typedef unsigned char u8;

#define SYS_read       0
#define SYS_write      1
#define SYS_close      3
#define SYS_mmap       9
#define SYS_mprotect   10
#define SYS_munmap     11
#define SYS_brk        12
#define SYS_pipe       22
#define SYS_sched_yield 24
#define SYS_dup2       33
#define SYS_getpid     39
#define SYS_clone      56
#define SYS_fork       57
#define SYS_execve     59
#define SYS_exit       60
#define SYS_wait4      61
#define SYS_kill       62
#define SYS_fcntl      72
#define SYS_exit_group 231
#define SYS_pipe2      293
#define SYS_prlimit64  302
#define SYS_getrandom  318

#define PROT_NONE  0
#define PROT_READ  1
#define PROT_WRITE 2
#define PROT_EXEC  4
#define PROT_SEM   8
#define PROT_GROWSDOWN 0x01000000
#define PROT_GROWSUP   0x02000000

#define MAP_SHARED    0x01
#define MAP_PRIVATE   0x02
#define MAP_FIXED     0x10
#define MAP_ANONYMOUS 0x20
#define MAP_LOCKED    0x2000
#define MAP_NORESERVE 0x4000
#define MAP_HUGETLB   0x40000
#define MAP_FIXED_NOREPLACE 0x100000

#define O_CLOEXEC  0x80000
#define O_NONBLOCK 0x800

#define F_GETFD 1
#define F_SETFD 2
#define FD_CLOEXEC 1

#define RLIMIT_STACK   3
#define RLIMIT_DATA    2
#define RLIMIT_MEMLOCK 8
#define RLIMIT_AS      9
#define RLIM_INFINITY  (~0UL)

#define PAGE 4096UL
#define BLOCK (512UL * PAGE)
#define USER_END ((1UL << 47) - PAGE)

#define SIGCHLD 17
#define SIGKILL 9
#define SIGSEGV 11

struct rlimit64 {
    u64 cur;
    u64 max;
};

static inline i64 sys0(u64 n) {
    i64 ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(n) : "rcx", "r11", "memory");
    return ret;
}
static inline i64 sys1(u64 n, u64 a1) {
    i64 ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(n), "D"(a1) : "rcx", "r11", "memory");
    return ret;
}
static inline i64 sys2(u64 n, u64 a1, u64 a2) {
    i64 ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(n), "D"(a1), "S"(a2) : "rcx", "r11", "memory");
    return ret;
}
static inline i64 sys3(u64 n, u64 a1, u64 a2, u64 a3) {
    i64 ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(n), "D"(a1), "S"(a2), "d"(a3) : "rcx", "r11", "memory");
    return ret;
}
static inline i64 sys4(u64 n, u64 a1, u64 a2, u64 a3, u64 a4) {
    i64 ret;
    register u64 r10 __asm__("r10") = a4;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(n), "D"(a1), "S"(a2), "d"(a3), "r"(r10) : "rcx", "r11", "memory");
    return ret;
}
static inline i64 sys6(u64 n, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5, u64 a6) {
    i64 ret;
    register u64 r10 __asm__("r10") = a4;
    register u64 r8  __asm__("r8")  = a5;
    register u64 r9  __asm__("r9")  = a6;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(n), "D"(a1), "S"(a2), "d"(a3), "r"(r10), "r"(r8), "r"(r9) : "rcx", "r11", "memory");
    return ret;
}

static inline i64 sc_read(int fd, void *buf, u64 len) { return sys3(SYS_read, (u64)fd, (u64)buf, len); }
static inline i64 sc_write(int fd, const void *buf, u64 len) { return sys3(SYS_write, (u64)fd, (u64)buf, len); }
static inline i64 sc_close(int fd) { return sys1(SYS_close, (u64)fd); }
static inline i64 sc_mmap(u64 addr, u64 len, u64 prot, u64 flags, i64 fd, u64 off) {
    return sys6(SYS_mmap, addr, len, prot, flags, (u64)fd, off);
}
static inline i64 sc_mprotect(u64 addr, u64 len, u64 prot) { return sys3(SYS_mprotect, addr, len, prot); }
static inline i64 sc_munmap(u64 addr, u64 len) { return sys2(SYS_munmap, addr, len); }
static inline u64 sc_brk(u64 addr) { return (u64)sys1(SYS_brk, addr); }
static inline i64 sc_pipe2(int fds[2], u64 flags) { return sys2(SYS_pipe2, (u64)fds, flags); }
static inline i64 sc_fork(void) { return sys0(SYS_fork); }
static inline i64 sc_execve(const char *path, char *const argv[], char *const envp[]) {
    return sys3(SYS_execve, (u64)path, (u64)argv, (u64)envp);
}
static inline i64 sc_wait4(i64 pid, int *status, u64 opts) {
    return sys4(SYS_wait4, (u64)pid, (u64)status, opts, 0);
}
static inline i64 sc_kill(i64 pid, int sig) { return sys2(SYS_kill, (u64)pid, (u64)sig); }
static inline i64 sc_prlimit64(i64 pid, u64 res, const struct rlimit64 *n, struct rlimit64 *o) {
    return sys4(SYS_prlimit64, (u64)pid, res, (u64)n, (u64)o);
}
static inline i64 sc_getpid(void) { return sys0(SYS_getpid); }
static inline i64 sc_yield(void) { return sys0(SYS_sched_yield); }
static inline i64 sc_getrandom(void *buf, u64 len, u64 flags) { return sys3(SYS_getrandom, (u64)buf, len, flags); }
static inline i64 sc_fcntl(int fd, u64 cmd, u64 arg) { return sys3(SYS_fcntl, (u64)fd, cmd, arg); }
static inline __attribute__((noreturn)) void sc_exit(int code) {
    sys1(SYS_exit_group, (u64)code);
    for (;;) {}
}

static inline u64 slen(const char *s) {
    u64 n = 0;
    while (s[n]) n++;
    return n;
}
static inline void out_str(const char *s) { sc_write(1, s, slen(s)); }
static inline void out_err(const char *s) { sc_write(2, s, slen(s)); }
static inline void out_c(char c) { sc_write(1, &c, 1); }

static inline void out_u64(u64 v) {
    char buf[24];
    int i = 0;
    if (v == 0) { out_c('0'); return; }
    while (v > 0) { buf[i++] = (char)('0' + (v % 10)); v /= 10; }
    while (i > 0) out_c(buf[--i]);
}
static inline void out_i64(i64 v) {
    if (v < 0) { out_c('-'); out_u64((u64)(-v)); }
    else out_u64((u64)v);
}
static inline void out_hex(u64 v) {
    static const char H[] = "0123456789abcdef";
    char buf[18];
    buf[0] = '0'; buf[1] = 'x';
    int i = 0;
    if (v == 0) { out_str("0x0"); return; }
    char rev[16];
    while (v > 0) { rev[i++] = H[v & 0xf]; v >>= 4; }
    int k = 2;
    while (i > 0) buf[k++] = rev[--i];
    sc_write(1, buf, (u64)k);
}
static inline void out_kv(const char *k, i64 v) {
    out_str(k); out_c('='); out_i64(v); out_c('\n');
}
static inline void out_kvh(const char *k, u64 v) {
    out_str(k); out_c('='); out_hex(v); out_c('\n');
}

static inline void fill_page(u64 addr, u64 tag) {
    volatile u64 *p = (volatile u64 *)addr;
    for (u64 i = 0; i < PAGE / 8; i++) {
        p[i] = tag ^ (i * 0x9e3779b97f4a7c15UL);
    }
}
static inline int check_page(u64 addr, u64 tag) {
    volatile u64 *p = (volatile u64 *)addr;
    for (u64 i = 0; i < PAGE / 8; i++) {
        if (p[i] != (tag ^ (i * 0x9e3779b97f4a7c15UL))) return 0;
    }
    return 1;
}
static inline int check_zero_page(u64 addr) {
    volatile u64 *p = (volatile u64 *)addr;
    for (u64 i = 0; i < PAGE / 8; i++) {
        if (p[i] != 0) return 0;
    }
    return 1;
}

static inline u64 parse_u64(const char *s) {
    u64 v = 0;
    while (*s >= '0' && *s <= '9') {
        v = v * 10 + (u64)(*s - '0');
        s++;
    }
    return v;
}

extern int cmain(int argc, char **argv);
__asm__(
    ".text\n"
    ".globl _start\n"
    "_start:\n"
    "  xor %rbp, %rbp\n"
    "  mov (%rsp), %rdi\n"
    "  lea 8(%rsp), %rsi\n"
    "  and $-16, %rsp\n"
    "  call cmain\n"
    "  mov %eax, %edi\n"
    "  mov $231, %eax\n"
    "  syscall\n"
);

#endif
