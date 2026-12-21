#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static int recv_one(int fd, char *out_byte, pid_t *out_pid) {
    char cbuf[CMSG_SPACE(sizeof(struct ucred))];
    struct iovec iov = {
        .iov_base = out_byte,
        .iov_len = 1,
    };
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf;
    msg.msg_controllen = sizeof(cbuf);
    ssize_t n = recvmsg(fd, &msg, 0);
    if (n != 1) {
        fprintf(stderr, "recvmsg returned %zd errno=%d\n", n, errno);
        return -1;
    }
    *out_pid = -1;
    for (struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg); cmsg; cmsg = CMSG_NXTHDR(&msg, cmsg)) {
        if (cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_CREDENTIALS) {
            struct ucred cred;
            memcpy(&cred, CMSG_DATA(cmsg), sizeof(cred));
            *out_pid = cred.pid;
        }
    }
    return 0;
}

int main(void) {
    int fds[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds) != 0) {
        perror("socketpair");
        return 1;
    }
    int one = 1;
    if (setsockopt(fds[0], SOL_SOCKET, SO_PASSCRED, &one, sizeof(one)) != 0) {
        perror("setsockopt SO_PASSCRED");
        return 1;
    }
    pid_t child = fork();
    if (child < 0) {
        perror("fork");
        return 1;
    }
    if (child == 0) {
        if (write(fds[1], "a", 1) != 1) {
            _exit(2);
        }
        _exit(0);
    }
    int status = 0;
    if (waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "waitpid failed status=0x%x\n", status);
        return 1;
    }
    if (write(fds[1], "b", 1) != 1) {
        perror("parent write");
        return 1;
    }
    volatile uintptr_t bad_addr = 1;
    errno = 0;
    ssize_t bad = read(fds[0], (void *)bad_addr, 1);
    int bad_errno = errno;
    char b1 = 0, b2 = 0;
    pid_t p1 = -1, p2 = -1;
    if (recv_one(fds[0], &b1, &p1) != 0) {
        return 1;
    }
    if (recv_one(fds[0], &b2, &p2) != 0) {
        return 1;
    }
    printf("read_bad=%zd errno=%d first_byte=%c first_is_child=%d second_byte=%c second_is_parent=%d\n",
           bad, bad_errno, b1, p1 == child, b2, p2 == getpid());
    return 0;
}
