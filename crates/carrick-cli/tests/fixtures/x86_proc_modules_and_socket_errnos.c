// #3834 live KVM / soft-x86 witness: run root and a fork child both open and
// read kernel-wide `/proc` nodes (`/proc/modules`, `/proc/version`,
// `/proc/filesystems`, `/proc/cpuinfo`) while task-relative `/proc/self/status`
// stays refused (`ENOSYS`), and exercise `socket(2)` across unserved families
// (`EAFNOSUPPORT`), unsupported protocols in served families (`EPROTONOSUPPORT`),
// unsupported socket types (`ESOCKTNOSUPPORT`), invalid socket type/flags
// (`EINVAL`), valid carrier sockets (`fd`), and unrouted `AF_UNIX` (`ENOSYS`).
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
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

static void report_proc_read(const char *tag, const char *path) {
    long fd = call(syscall(SYS_openat, AT_FDCWD, path, O_RDONLY, 0));
    if (fd < 0) {
        printf("%s.%s %ld\n", who, tag, fd);
        return;
    }
    char buf[512];
    long n = call(syscall(SYS_read, (int)fd, buf, sizeof buf - 1));
    syscall(SYS_close, (int)fd);
    if (n < 0) {
        printf("%s.%s read_err %ld\n", who, tag, n);
        return;
    }
    buf[n] = '\0';
    // Escape newlines so each record stays one line.
    printf("%s.%s fd %ld ", who, tag, n);
    for (long i = 0; i < n; i++) {
        if (buf[i] == '\n') {
            fputs("\\n", stdout);
        } else if (buf[i] == '\t') {
            fputs("\\t", stdout);
        } else {
            putchar((unsigned char)buf[i]);
        }
    }
    putchar('\n');
}

static void run_checks(void) {
    // 1. Kernel-wide `/proc` nodes open + read identically to ARM's host-task
    //    path, with read-only / O_DIRECTORY enforcement; task-relative
    //    `/proc/self/status` stays refused (`ENOSYS`).
    report_proc_read("proc_modules", "/proc/modules");
    report_errno("proc_modules.wronly", syscall(SYS_openat, AT_FDCWD, "/proc/modules", O_WRONLY, 0));
    report_errno("proc_modules.dir",
                 syscall(SYS_openat, AT_FDCWD, "/proc/modules", O_RDONLY | O_DIRECTORY, 0));
    report_proc_read("proc_version", "/proc/version");
    report_proc_read("proc_filesystems", "/proc/filesystems");
    {
        long fd = call(syscall(SYS_openat, AT_FDCWD, "/proc/cpuinfo", O_RDONLY, 0));
        if (fd < 0) {
            printf("%s.proc_cpuinfo %ld\n", who, fd);
        } else {
            char buf[2048];
            long n = call(syscall(SYS_read, (int)fd, buf, sizeof buf - 1));
            syscall(SYS_close, (int)fd);
            if (n >= 0) {
                buf[n] = '\0';
                int is_x86 = strstr(buf, "vendor_id") != NULL && strstr(buf, "CPU implementer") == NULL;
                printf("%s.proc_cpuinfo fd x86=%d\n", who, is_x86);
            } else {
                printf("%s.proc_cpuinfo read_err %ld\n", who, n);
            }
        }
    }
    report_errno("proc_self_status",
                 syscall(SYS_openat, AT_FDCWD, "/proc/self/status", O_RDONLY, 0));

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

    // 3. Invalid socket type / flags / negative INET protocol -> EINVAL (-22).
    report_errno("sock.can_bad_type", syscall(SYS_socket, 29, 99, 0));
    report_errno("sock.inet_bad_type", syscall(SYS_socket, AF_INET, 99, 0));
    report_errno("sock.inet_bad_flags", syscall(SYS_socket, AF_INET, SOCK_STREAM | 0x01000000, 0));
    report_errno("sock.netlink_bad_type", syscall(SYS_socket, AF_NETLINK, 99, 0));
    report_errno("sock.inet_stream_neg", syscall(SYS_socket, AF_INET, SOCK_STREAM, -1));
    report_errno("sock.inet_dgram_neg", syscall(SYS_socket, AF_INET, SOCK_DGRAM, -1));
    report_errno("sock.inet_rdm_neg", syscall(SYS_socket, AF_INET, SOCK_RDM, -1));
    report_errno("sock.inet_seqpacket_neg", syscall(SYS_socket, AF_INET, SOCK_SEQPACKET, -1));
    report_errno("sock.inet6_stream_neg", syscall(SYS_socket, AF_INET6, SOCK_STREAM, -1));

    // 4. Unsupported protocols within served families -> EPROTONOSUPPORT (-93).
    report_errno("sock.inet_stream_udp", syscall(SYS_socket, AF_INET, SOCK_STREAM, IPPROTO_UDP));
    report_errno("sock.inet_dgram_tcp", syscall(SYS_socket, AF_INET, SOCK_DGRAM, IPPROTO_TCP));
    report_errno("sock.inet_dgram_icmpv6", syscall(SYS_socket, AF_INET, SOCK_DGRAM, IPPROTO_ICMPV6));
    report_errno("sock.inet_raw_zero", syscall(SYS_socket, AF_INET, SOCK_RAW, 0));
    report_errno("sock.inet6_stream_udp", syscall(SYS_socket, AF_INET6, SOCK_STREAM, IPPROTO_UDP));
    report_errno("sock.inet6_dgram_icmp", syscall(SYS_socket, AF_INET6, SOCK_DGRAM, IPPROTO_ICMP));
    report_errno("sock.netlink_bad_proto", syscall(SYS_socket, AF_NETLINK, SOCK_DGRAM, 99));

    // 5. Unsupported socket types for served families -> ESOCKTNOSUPPORT (-94).
    report_errno("sock.netlink_stream", syscall(SYS_socket, AF_NETLINK, SOCK_STREAM, 0));
    report_errno("sock.netlink_seqpacket", syscall(SYS_socket, AF_NETLINK, SOCK_SEQPACKET, 0));
    report_errno("sock.netlink_rdm", syscall(SYS_socket, AF_NETLINK, SOCK_RDM, 0));
    report_errno("sock.inet_rdm", syscall(SYS_socket, AF_INET, SOCK_RDM, 0));
    report_errno("sock.inet6_rdm", syscall(SYS_socket, AF_INET6, SOCK_RDM, 0));
    report_errno("sock.inet_seqpacket", syscall(SYS_socket, AF_INET, SOCK_SEQPACKET, 0));
    report_errno("sock.inet6_seqpacket", syscall(SYS_socket, AF_INET6, SOCK_SEQPACKET, 0));
    report_errno("sock.inet_seqpacket_sctp", syscall(SYS_socket, AF_INET, SOCK_SEQPACKET, 132));
    report_errno("sock.inet6_seqpacket_sctp", syscall(SYS_socket, AF_INET6, SOCK_SEQPACKET, 132));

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
