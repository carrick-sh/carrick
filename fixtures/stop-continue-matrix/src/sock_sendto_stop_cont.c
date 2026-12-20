#include "scm_common.h"

struct sock_out {
    long ret;
    int err;
};

static size_t scm_fill_sock(int wfd) {
    int sndbuf = 4096;
    (void)setsockopt(wfd, SOL_SOCKET, SO_SNDBUF, &sndbuf, (socklen_t)sizeof(sndbuf));
    int flags = fcntl(wfd, F_GETFL, 0);
    if (flags < 0 || fcntl(wfd, F_SETFL, flags | O_NONBLOCK) != 0) {
        scm_die("fcntl F_SETFL O_NONBLOCK");
    }
    uint8_t chunk[4096];
    memset(chunk, 'F', sizeof(chunk));
    size_t total = 0;
    while (total < 16U * 1024U * 1024U) {
        ssize_t n = send(wfd, chunk, sizeof(chunk), MSG_NOSIGNAL);
        if (n > 0) {
            total += (size_t)n;
            continue;
        }
        if (n < 0 && errno == EAGAIN) {
            break;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        scm_die("fill socket send");
    }
    if (fcntl(wfd, F_SETFL, flags) != 0) {
        scm_die("fcntl restore flags");
    }
    return total;
}

int main(void) {
    scm_setup_parent();

    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0) {
        scm_die("socketpair");
    }
    size_t filled = scm_fill_sock(sv[0]);
    if (filled == 0) {
        scm_die("fill socket empty");
    }

    int ready[2], res[2], ack[2];
    scm_make_pipe(ready);
    scm_make_pipe(res);
    scm_make_pipe(ack);

    pid_t pid = fork();
    if (pid < 0) {
        scm_die("fork");
    }
    if (pid != 0) {
        scm_active_child = pid;
    }
    if (pid == 0) {
        close(sv[1]);
        close(ready[0]);
        close(res[0]);
        close(ack[1]);
        uint8_t byte = 'T';
        scm_signal_byte(ready[1], 'R');
        struct scm_res r = scm_raw_syscall(SYS_sendto, sv[0], (long)&byte, 1, 0, 0, 0);
        close(sv[0]);
        struct sock_out out = { .ret = r.ret, .err = r.err };
        scm_write_all(res[1], &out, sizeof(out));
        scm_child_wait_exit_gate(ack[0]);
        _exit(0);
    }

    close(sv[0]);
    close(ready[1]);
    close(res[1]);
    close(ack[0]);
    if (!scm_wait_byte(ready[0], 5000)) {
        scm_reap_on_fail(pid);
        printf("ready_ok=0\n");
        return 1;
    }

    long allowed[1] = { SYS_sendto };
    scm_require_blocked(pid, pid, allowed, 1, "blocked_ok");

    int st = 0;
    if (kill(pid, SIGSTOP) != 0) {
        scm_reap_on_fail(pid);
        scm_die("kill SIGSTOP");
    }
    pid_t w = scm_waitpid_retry(pid, &st, WUNTRACED);
    scm_print_wait_stop("stop", w, pid, st);

    scm_hold_stop_ms(SCM_STOP_HOLD_MS);

    if (kill(pid, SIGCONT) != 0) {
        scm_reap_on_fail(pid);
        scm_die("kill SIGCONT");
    }
    st = 0;
    w = scm_waitpid_retry(pid, &st, WCONTINUED);
    scm_print_wait_cont("cont", w, pid, st);

    struct pollfd pfd = { .fd = res[0], .events = POLLIN, .revents = 0 };
    int early_return = (poll(&pfd, 1, SCM_EARLY_RET_PROBE_MS) > 0);
    if (!early_return) {
        scm_require_blocked(pid, pid, allowed, 1, "wake_blocked_ok");
    }

    size_t drained = 0;
    int tail_ok = 0;
    int extra_bytes = 0;
    uint8_t tail_byte = 0;
    uint8_t buf[4096];
    int got_res = 0;
    int sock_eof = 0;
    struct sock_out out;
    memset(&out, 0, sizeof(out));
    int64_t deadline = scm_now_ns() + 8000LL * 1000000LL;
    while (!got_res || !sock_eof) {
        int64_t left_ms = (deadline - scm_now_ns() + 999999LL) / 1000000LL;
        if (left_ms <= 0) {
            scm_reap_on_fail(pid);
            printf("result_ok=0\n");
            return 1;
        }
        struct pollfd fds[2];
        int nfds = 0;
        int sock_idx = -1, res_idx = -1;
        if (!sock_eof) {
            sock_idx = nfds;
            fds[nfds].fd = sv[1];
            fds[nfds].events = POLLIN;
            fds[nfds].revents = 0;
            nfds++;
        }
        if (!got_res) {
            res_idx = nfds;
            fds[nfds].fd = res[0];
            fds[nfds].events = POLLIN;
            fds[nfds].revents = 0;
            nfds++;
        }
        int pr = poll(fds, (nfds_t)nfds, (int)left_ms);
        if (pr < 0 && errno == EINTR) {
            continue;
        }
        if (pr <= 0) {
            scm_reap_on_fail(pid);
            printf("result_ok=0\n");
            return 1;
        }
        if (sock_idx >= 0 && (fds[sock_idx].revents & (POLLIN | POLLHUP | POLLERR))) {
            ssize_t n = recv(sv[1], buf, sizeof(buf), 0);
            if (n == 0) {
                sock_eof = 1;
            } else if (n > 0) {
                for (ssize_t i = 0; i < n; i++) {
                    if (drained < filled) {
                        drained++;
                    } else if (!tail_ok) {
                        tail_byte = buf[i];
                        tail_ok = 1;
                    } else {
                        extra_bytes = 1;
                    }
                }
            } else if (errno != EINTR) {
                scm_reap_on_fail(pid);
                scm_die("drain recv");
            }
        }
        if (res_idx >= 0 && (fds[res_idx].revents & (POLLIN | POLLHUP | POLLERR))) {
            if (!scm_read_all_timeout(res[0], &out, sizeof(out), 2000)) {
                scm_reap_on_fail(pid);
                printf("result_ok=0\n");
                return 1;
            }
            got_res = 1;
        }
    }

    close(ack[1]);
    st = 0;
    w = scm_waitpid_retry(pid, &st, 0);
    scm_print_wait_exit(w, pid, st);
    printf("ret=%ld errno=%d byte=%u\n", out.ret, out.err, (unsigned)(tail_ok ? tail_byte : 0));
    printf("early_return=%d drained_all=%d no_dup_byte=%d\n",
           early_return, drained == filled, !extra_bytes);
    close(sv[1]);
    return 0;
}
