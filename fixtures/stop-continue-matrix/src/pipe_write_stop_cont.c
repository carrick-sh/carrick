#include "scm_common.h"

struct pipe_write_out {
    long ret;
    int err;
};

static size_t scm_fill_pipe(int wfd) {
    int flags = fcntl(wfd, F_GETFL, 0);
    if (flags < 0 || fcntl(wfd, F_SETFL, flags | O_NONBLOCK) != 0) {
        scm_die("fcntl F_SETFL O_NONBLOCK");
    }
    uint8_t chunk[4096];
    memset(chunk, 'F', sizeof(chunk));
    size_t total = 0;
    while (total < 16U * 1024U * 1024U) {
        ssize_t n = write(wfd, chunk, sizeof(chunk));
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
        scm_die("fill pipe write");
    }
    if (fcntl(wfd, F_SETFL, flags) != 0) {
        scm_die("fcntl restore flags");
    }
    return total;
}

int main(void) {
    scm_setup_parent();

    int ready[2], data[2], res[2], ack[2];
    scm_make_pipe(ready);
    scm_make_pipe(data);
    scm_make_pipe(res);
    scm_make_pipe(ack);

    size_t filled = scm_fill_pipe(data[1]);
    if (filled == 0) {
        scm_die("fill pipe empty");
    }

    pid_t pid = fork();
    if (pid < 0) {
        scm_die("fork");
    }
    if (pid != 0) {
        scm_active_child = pid;
    }
    if (pid == 0) {
        close(ready[0]);
        close(data[0]);
        close(res[0]);
        close(ack[1]);
        uint8_t byte = 'W';
        scm_signal_byte(ready[1], 'R');
        struct scm_res r = scm_raw_syscall(SYS_write, data[1], (long)&byte, 1, 0, 0, 0);
        close(data[1]);
        struct pipe_write_out out = { .ret = r.ret, .err = r.err };
        scm_write_all(res[1], &out, sizeof(out));
        scm_child_wait_exit_gate(ack[0]);
        _exit(0);
    }

    close(ready[1]);
    close(data[1]);
    close(res[1]);
    close(ack[0]);
    if (!scm_wait_byte(ready[0], 5000)) {
        scm_reap_on_fail(pid);
        printf("ready_ok=0\n");
        return 1;
    }

    long allowed[1] = { SYS_write };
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
    size_t drained = 0;
    int tail_ok = 0;
    int extra_bytes = 0;

    if (!early_return) {
        scm_require_blocked(pid, pid, allowed, 1, "wake_blocked_ok");
    }

    /* Drain the pre-filled bytes plus any byte(s) written by the child until EOF. */
    uint8_t buf[4096];
    int got_res = 0;
    int data_eof = 0;
    struct pipe_write_out out;
    memset(&out, 0, sizeof(out));
    int64_t deadline = scm_now_ns() + 8000LL * 1000000LL;
    uint8_t tail_byte = 0;
    while (!got_res || !data_eof) {
        int64_t left_ms = (deadline - scm_now_ns() + 999999LL) / 1000000LL;
        if (left_ms <= 0) {
            scm_reap_on_fail(pid);
            printf("result_ok=0\n");
            return 1;
        }
        struct pollfd fds[2];
        int nfds = 0;
        int data_idx = -1, res_idx = -1;
        if (!data_eof) {
            data_idx = nfds;
            fds[nfds].fd = data[0];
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
        if (data_idx >= 0 && (fds[data_idx].revents & (POLLIN | POLLHUP | POLLERR))) {
            ssize_t n = read(data[0], buf, sizeof(buf));
            if (n == 0) {
                data_eof = 1;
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
                scm_die("drain read");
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
    close(data[0]);
    return 0;
}
