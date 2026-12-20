#include "scm_common.h"

struct partial_out {
    long ret;
    int err;
};

static uint8_t scm_pattern_byte(size_t i) {
    return (uint8_t)(((i * 37U) + 13U) & 0xffU);
}

int main(void) {
    scm_setup_parent();

    int ready[2], data[2], res[2], ack[2];
    scm_make_pipe(ready);
    scm_make_pipe(data);
    scm_make_pipe(res);
    scm_make_pipe(ack);

    int cap = fcntl(data[1], F_GETPIPE_SZ);
    if (cap < 4096) {
        cap = 65536;
    }
    size_t total = (size_t)cap + 4096U;
    size_t recv_cap = total + 65536U;
    uint8_t *pattern = (uint8_t *)malloc(total);
    uint8_t *recv_buf = (uint8_t *)malloc(recv_cap);
    if (pattern == NULL || recv_buf == NULL) {
        scm_die("malloc");
    }
    for (size_t i = 0; i < total; i++) {
        pattern[i] = scm_pattern_byte(i);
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
        scm_signal_byte(ready[1], 'R');
        /* Writes the pipe capacity immediately, then blocks with partial progress. */
        struct scm_res r = scm_raw_syscall(SYS_write, data[1], (long)pattern, (long)total, 0, 0, 0);
        close(data[1]);
        struct partial_out out = { .ret = r.ret, .err = r.err };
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

    struct pollfd pre_in = { .fd = data[0], .events = POLLIN, .revents = 0 };
    if (poll(&pre_in, 1, 0) <= 0 || !(pre_in.revents & POLLIN)) {
        scm_exit_precondition(pid, "partial_buffered_ok");
    }
    printf("partial_buffered_ok=1\n");
    fflush(stdout);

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

    size_t got_bytes = 0;
    int overflow = 0;
    int got_res = 0;
    int data_eof = 0;
    struct partial_out out;
    memset(&out, 0, sizeof(out));
    int64_t deadline = scm_now_ns() + 8000LL * 1000000LL;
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
            uint8_t tmp[8192];
            ssize_t n = read(data[0], tmp, sizeof(tmp));
            if (n == 0) {
                data_eof = 1;
            } else if (n > 0) {
                if (got_bytes + (size_t)n <= recv_cap) {
                    memcpy(recv_buf + got_bytes, tmp, (size_t)n);
                    got_bytes += (size_t)n;
                } else {
                    overflow = 1;
                    got_bytes += (size_t)n;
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

    int ret_is_full = (out.ret == (long)total);
    int ret_is_partial = (out.ret > 0 && out.ret < (long)total);
    int bytes_read_eq_ret = (!overflow && out.ret > 0 && got_bytes == (size_t)out.ret);
    int prefix_match = (bytes_read_eq_ret && got_bytes <= total && memcmp(recv_buf, pattern, got_bytes) == 0);
    printf("errno=%d early_return=%d ret_is_full=%d ret_is_partial=%d\n",
           out.err, early_return, ret_is_full, ret_is_partial);
    printf("bytes_read_eq_ret=%d prefix_bytes_match=%d no_dup_or_loss=%d\n",
           bytes_read_eq_ret, prefix_match, bytes_read_eq_ret && prefix_match);
    free(pattern);
    free(recv_buf);
    close(data[0]);
    return 0;
}
