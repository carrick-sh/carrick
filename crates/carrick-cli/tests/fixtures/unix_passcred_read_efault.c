/*
 * Native oracle probe for AF_UNIX SOCK_STREAM + SO_PASSCRED read(EFAULT)
 * semantics (#4282). Freestanding (-nostdlib -static -no-pie) so the exact
 * same fixture runs on Linux arm64 and Linux x86_64.
 *
 * A forked child writes 'a'; the parent waits for it and writes 'b'; the parent
 * calls read(fd, (void *)1, 1) expecting -EFAULT, then reads two bytes with
 * recvmsg + SCM_CREDENTIALS and prints the result.
 */

typedef unsigned long u64;
typedef long i64;
typedef int i32;
typedef unsigned int u32;

#define AF_UNIX 1
#define SOCK_STREAM 1
#define SOL_SOCKET 1
#define SO_PASSCRED 16
#define SCM_CREDENTIALS 2
#define SIGCHLD 17

struct iovec {
    void *iov_base;
    u64 iov_len;
};

struct msghdr {
    void *msg_name;
    u32 msg_namelen;
    u32 _pad0;
    struct iovec *msg_iov;
    u64 msg_iovlen;
    void *msg_control;
    u64 msg_controllen;
    i32 msg_flags;
    i32 _pad1;
};

struct cmsghdr {
    u64 cmsg_len;
    i32 cmsg_level;
    i32 cmsg_type;
};

struct ucred {
    i32 pid;
    u32 uid;
    u32 gid;
};

#if defined(__aarch64__)

#define NR_READ 63
#define NR_WRITE 64
#define NR_EXIT_GROUP 94
#define NR_GETPID 172
#define NR_SOCKETPAIR 199
#define NR_SETSOCKOPT 208
#define NR_RECVMSG 212
#define NR_CLONE 220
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

#elif defined(__x86_64__)

#define NR_READ 0
#define NR_WRITE 1
#define NR_GETPID 39
#define NR_RECVMSG 47
#define NR_SOCKETPAIR 53
#define NR_SETSOCKOPT 54
#define NR_FORK 57
#define NR_WAIT4 61
#define NR_EXIT_GROUP 231

static inline i64 sc6(u64 nr, u64 a0, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5) {
    i64 ret;
    register u64 r10 __asm__("r10") = a3;
    register u64 r8 __asm__("r8") = a4;
    register u64 r9 __asm__("r9") = a5;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(nr), "D"(a0), "S"(a1), "d"(a2), "r"(r10), "r"(r8), "r"(r9)
                     : "rcx", "r11", "memory");
    return ret;
}

static inline i64 sys_fork(void) {
    return sc6(NR_FORK, 0, 0, 0, 0, 0, 0);
}

#else
#error unsupported architecture
#endif

static void write_str(const char *s) {
    u64 n = 0;
    while (s[n]) {
        n++;
    }
    (void)sc6(NR_WRITE, 1, (u64)s, n, 0, 0, 0);
}

static void write_i64(i64 v) {
    char buf[32];
    int i = 0;
    if (v < 0) {
        write_str("-");
        v = -v;
    }
    if (v == 0) {
        write_str("0");
        return;
    }
    while (v > 0 && i < 32) {
        buf[i++] = (char)('0' + (v % 10));
        v /= 10;
    }
    while (i > 0) {
        i--;
        (void)sc6(NR_WRITE, 1, (u64)&buf[i], 1, 0, 0, 0);
    }
}

static i64 recv_one(i32 fd, char *out_byte, i32 *out_pid) {
    char cbuf[64];
    for (u64 i = 0; i < sizeof(cbuf); i++) {
        cbuf[i] = 0;
    }
    struct iovec iov;
    iov.iov_base = out_byte;
    iov.iov_len = 1;
    struct msghdr msg;
    msg.msg_name = 0;
    msg.msg_namelen = 0;
    msg._pad0 = 0;
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf;
    msg.msg_controllen = sizeof(cbuf);
    msg.msg_flags = 0;
    msg._pad1 = 0;

    i64 n = sc6(NR_RECVMSG, (u64)(i64)fd, (u64)&msg, 0, 0, 0, 0);
    if (n != 1) {
        return n;
    }
    *out_pid = -1;
    if (msg.msg_controllen >= sizeof(struct cmsghdr) + sizeof(struct ucred)) {
        struct cmsghdr *cm = (struct cmsghdr *)cbuf;
        if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_CREDENTIALS) {
            struct ucred *cred = (struct ucred *)(cbuf + sizeof(struct cmsghdr));
            *out_pid = cred->pid;
        }
    }
    return 1;
}

__attribute__((used)) static void run_probe(void) {
    i32 fds[2] = {-1, -1};
    i64 rc = sc6(NR_SOCKETPAIR, AF_UNIX, SOCK_STREAM, 0, (u64)fds, 0, 0);
    if (rc != 0) {
        write_str("socketpair_err=");
        write_i64(rc);
        write_str("\n");
        sc6(NR_EXIT_GROUP, 1, 0, 0, 0, 0, 0);
    }
    i32 one = 1;
    rc = sc6(NR_SETSOCKOPT, (u64)(i64)fds[0], SOL_SOCKET, SO_PASSCRED, (u64)&one, sizeof(one), 0);
    if (rc != 0) {
        write_str("setsockopt_err=");
        write_i64(rc);
        write_str("\n");
        sc6(NR_EXIT_GROUP, 2, 0, 0, 0, 0, 0);
    }
    i64 child = sys_fork();
    if (child < 0) {
        sc6(NR_EXIT_GROUP, 3, 0, 0, 0, 0, 0);
    }
    if (child == 0) {
        char a = 'a';
        i64 wr = sc6(NR_WRITE, (u64)(i64)fds[1], (u64)&a, 1, 0, 0, 0);
        sc6(NR_EXIT_GROUP, wr == 1 ? 0 : 4, 0, 0, 0, 0, 0);
    }
    i32 status = 0;
    i64 wp = sc6(NR_WAIT4, (u64)child, (u64)&status, 0, 0, 0, 0);
    if (wp != child || status != 0) {
        write_str("wait_err=");
        write_i64(wp);
        write_str(" status=");
        write_i64(status);
        write_str("\n");
        sc6(NR_EXIT_GROUP, 5, 0, 0, 0, 0, 0);
    }
    char b = 'b';
    if (sc6(NR_WRITE, (u64)(i64)fds[1], (u64)&b, 1, 0, 0, 0) != 1) {
        sc6(NR_EXIT_GROUP, 6, 0, 0, 0, 0, 0);
    }
    volatile u64 bad_addr = 1;
    i64 bad = sc6(NR_READ, (u64)(i64)fds[0], bad_addr, 1, 0, 0, 0);

    char b1 = '?', b2 = '?';
    i32 p1 = -1, p2 = -1;
    i64 r1 = recv_one(fds[0], &b1, &p1);
    i64 r2 = recv_one(fds[0], &b2, &p2);
    i64 self_pid = sc6(NR_GETPID, 0, 0, 0, 0, 0, 0);

    write_str("read_bad=");
    write_i64(bad);
    write_str(" r1=");
    write_i64(r1);
    write_str(" first_byte=");
    (void)sc6(NR_WRITE, 1, (u64)&b1, 1, 0, 0, 0);
    write_str(" first_is_child=");
    write_i64(p1 == (i32)child ? 1 : 0);
    write_str(" r2=");
    write_i64(r2);
    write_str(" second_byte=");
    (void)sc6(NR_WRITE, 1, (u64)&b2, 1, 0, 0, 0);
    write_str(" second_is_parent=");
    write_i64(p2 == (i32)self_pid ? 1 : 0);
    write_str("\n");
    sc6(NR_EXIT_GROUP, (r1 == 1 && r2 == 1) ? 0 : 7, 0, 0, 0, 0, 0);
}

#if defined(__x86_64__)
__asm__(
    ".global _start\n"
    "_start:\n"
    "  and $-16, %rsp\n"
    "  call run_probe\n"
    "  ud2\n"
);
#elif defined(__aarch64__)
__asm__(
    ".global _start\n"
    "_start:\n"
    "  bl run_probe\n"
    "  brk #0\n"
);
#endif
