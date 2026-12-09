// #3834 live KVM / soft-x86 witness: run root and a fork child both open and
// read `/proc/modules` (empty, read-only) and exercise `socket(2)` across
// unserved families (EAFNOSUPPORT), unsupported protocols in served families
// (EPROTONOSUPPORT), unsupported AF_NETLINK socket type (ESOCKTNOSUPPORT),
// invalid socket type/flags (EINVAL), valid carrier sockets (fd), and unrouted
// AF_UNIX (ENOSYS).
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static const char *who;

static long call(long ret) { return ret < 0 ? -errno : ret; }

static void report_errno(const char *name, long ret) {
    printf("%s.%s %ld\n", who, name, call(ret));
}

static void report_fd(const char *name, long ret) {
    long r = call(ret);
    if (r >= 0) {
        printf("%s.%s fd\n", who, name);
        syscall(SYS_close, (int)r);
    } else {
        printf("%s.%s %ld\n", who, name, r);
    }
}

static void run_checks(void) {
    // 1. `/proc/modules` open + read (empty) + read-only enforcement.
    long fd = call(syscall(SYS_openat, AT_FDCWD, "/proc/modules", O_RDONLY, 0));
    if (fd >= 0) {
        char buf[64];
        long n = call(syscall(SYS_read, (int)fd, buf, sizeof buf));
        printf("%s.proc_modules.open_read fd %ld\n", who, n);
        syscall(SYS_close, (int)fd);
    } else {
        printf("%s.proc_modules.open_read %ld\n", who, fd);
    }
    report_errno("proc_modules.wronly", syscall(SYS_openat, AT_FDCWD, "/proc/modules", O_WRONLY, 0));
    report_errno("proc_modules.dir",
                 syscall(SYS_openat, AT_FDCWD, "/proc/modules", O_RDONLY | O_DIRECTORY, 0));

    // 2. Known-but-unserved & unknown address families -> EAFNOSUPPORT (-97).
    report_errno("sock.unspec", syscall(SYS_socket, 0, SOCK_STREAM, 0));
    report_errno("sock.rds", syscall(SYS_socket, 21, SOCK_SEQPACKET, 0));
    report_errno("sock.can", syscall(SYS_socket, 29, SOCK_RAW, 1));
    report_errno("sock.tipc", syscall(SYS_socket, 30, SOCK_STREAM, 0));
    report_errno("sock.bt", syscall(SYS_socket, 31, SOCK_STREAM, 3));
    report_errno("sock.alg", syscall(SYS_socket, 38, SOCK_SEQPACKET, 0));
    report_errno("sock.vsock", syscall(SYS_socket, 40, SOCK_STREAM, 0));
    report_errno("sock.qipcrtr", syscall(SYS_socket, 42, SOCK_DGRAM, 0));
    report_errno("sock.unknown", syscall(SYS_socket, 999, SOCK_STREAM, 0));

    // 3. Invalid socket type / flags -> EINVAL (-22) before family check.
    report_errno("sock.can_bad_type", syscall(SYS_socket, 29, 99, 0));
    report_errno("sock.inet_bad_type", syscall(SYS_socket, AF_INET, 99, 0));
    report_errno("sock.inet_bad_flags", syscall(SYS_socket, AF_INET, SOCK_STREAM | 0x01000000, 0));
    report_errno("sock.netlink_bad_type", syscall(SYS_socket, AF_NETLINK, 99, 0));

    // 4. Unsupported protocols within served families -> EPROTONOSUPPORT (-93).
    report_errno("sock.inet_stream_udp", syscall(SYS_socket, AF_INET, SOCK_STREAM, IPPROTO_UDP));
    report_errno("sock.inet_dgram_tcp", syscall(SYS_socket, AF_INET, SOCK_DGRAM, IPPROTO_TCP));
    report_errno("sock.inet_raw_zero", syscall(SYS_socket, AF_INET, SOCK_RAW, 0));
    report_errno("sock.inet6_stream_udp", syscall(SYS_socket, AF_INET6, SOCK_STREAM, IPPROTO_UDP));
    report_errno("sock.netlink_bad_proto", syscall(SYS_socket, AF_NETLINK, SOCK_DGRAM, 99));

    // 5. Unsupported AF_NETLINK socket type -> ESOCKTNOSUPPORT (-94).
    report_errno("sock.netlink_stream", syscall(SYS_socket, AF_NETLINK, SOCK_STREAM, 0));

    // 6. Supported carrier sockets -> valid fd.
    report_fd("sock.inet_sctp", syscall(SYS_socket, AF_INET, SOCK_STREAM, 132));
    report_fd("sock.netlink_route", syscall(SYS_socket, AF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC, 0));

    // 7. Named AF_UNIX still has no in-ring owner (#2847) -> counted ENOSYS (-38).
    report_errno("sock.unix", syscall(SYS_socket, AF_UNIX, SOCK_STREAM, 0));
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    who = "root";
    run_checks();

    pid_t pid = fork();
    if (pid < 0) {
        printf("fork.err %d\n", -errno);
        return 1;
    }
    if (pid == 0) {
        who = "child";
        run_checks();
        _exit(0);
    }
    int status = 0;
    if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        printf("wait.bad 0x%x\n", status);
        return 1;
    }
    return 0;
}
