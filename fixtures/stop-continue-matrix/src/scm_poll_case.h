/*
 * Parameterized runner for poll/ppoll/select/pselect6/epoll_wait/epoll_pwait
 * stop/continue matrix rows.
 */
#ifndef SCM_POLL_CASE_H
#define SCM_POLL_CASE_H

#include "scm_common.h"

enum scm_poll_kind {
    SCM_KIND_POLL = 1,
    SCM_KIND_PPOLL = 2,
    SCM_KIND_SELECT = 3,
    SCM_KIND_PSELECT6 = 4,
    SCM_KIND_EPOLL_WAIT = 5,
    SCM_KIND_EPOLL_PWAIT = 6,
};

struct scm_poll_cfg {
    enum scm_poll_kind kind;
    int64_t timeout_ms;
    int64_t stop_ms;
    int block_usr1_in_mask;  /* 1 = pass {SIGUSR1} temp mask and send SIGUSR1 while stopped */
    int no_stop_sigcont;     /* 1 = send default SIGCONT with no prior SIGSTOP */
    int timeout_retention;   /* 1 = write data after original timeout expires; expect ret=0 */
    int data_after_cont_ms;  /* when timeout_retention=1, delay after cont before writing */
};

struct scm_poll_out {
    long ret;
    int err;
    int sigusr1_hits;
    int mask_after_eq_orig;
    int64_t t_start_ns;
    int64_t t_end_ns;
};

static volatile sig_atomic_t scm_poll_usr1_hits = 0;

static void scm_poll_on_usr1(int sig) {
    (void)sig;
    scm_poll_usr1_hits++;
}

static inline void scm_poll_allowed_syscalls(
    enum scm_poll_kind kind, int allow_restart, long out[3], size_t *n_out) {
    size_t n = 0;
    switch (kind) {
    case SCM_KIND_POLL:
#ifdef SYS_poll
        out[n++] = SYS_poll;
#else
        out[n++] = SYS_ppoll;
#endif
        break;
    case SCM_KIND_PPOLL:
        out[n++] = SYS_ppoll;
        break;
    case SCM_KIND_SELECT:
#ifdef __x86_64__
        out[n++] = SYS_select;
#else
        out[n++] = SYS_pselect6;
#endif
        break;
    case SCM_KIND_PSELECT6:
        out[n++] = SYS_pselect6;
        break;
    case SCM_KIND_EPOLL_WAIT:
#ifdef SYS_epoll_wait
        out[n++] = SYS_epoll_wait;
#endif
        out[n++] = SYS_epoll_pwait;
        break;
    case SCM_KIND_EPOLL_PWAIT:
        out[n++] = SYS_epoll_pwait;
        break;
    }
    if (allow_restart) {
        out[n++] = SYS_restart_syscall;
    }
    *n_out = n;
}

static inline int scm_run_poll_case(const struct scm_poll_cfg *cfg) {
    scm_setup_parent();

    int ready[2], data[2], res[2], ack[2];
    scm_make_pipe(ready);
    scm_make_pipe(data);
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
        close(ready[0]);
        close(data[1]);
        close(res[0]);
        close(ack[1]);
        scm_poll_usr1_hits = 0;

        scm_kset_t orig = scm_kset_empty();
        scm_set_kmask(orig);

        if (cfg->block_usr1_in_mask) {
            if (scm_install_handler(SIGUSR1, scm_poll_on_usr1, 0) != 0) {
                scm_die("sigaction SIGUSR1");
            }
        }

        scm_kset_t temp = scm_kset_empty();
        if (cfg->block_usr1_in_mask) {
            scm_kset_add(&temp, SIGUSR1);
        }

        int epfd = -1;
        if (cfg->kind == SCM_KIND_EPOLL_WAIT || cfg->kind == SCM_KIND_EPOLL_PWAIT) {
            epfd = epoll_create1(EPOLL_CLOEXEC);
            if (epfd < 0) {
                scm_die("epoll_create1");
            }
            struct epoll_event ev;
            memset(&ev, 0, sizeof(ev));
            ev.events = EPOLLIN;
            ev.data.fd = data[0];
            if (epoll_ctl(epfd, EPOLL_CTL_ADD, data[0], &ev) != 0) {
                scm_die("epoll_ctl");
            }
        }

        struct scm_poll_out out;
        memset(&out, 0, sizeof(out));
        out.t_start_ns = scm_now_ns();
        scm_send_ready(ready[1], out.t_start_ns);

        struct scm_res r = { .ret = -99, .err = 0 };
        if (cfg->kind == SCM_KIND_POLL) {
            struct pollfd pfd = { .fd = data[0], .events = POLLIN, .revents = 0 };
#ifdef SYS_poll
            r = scm_raw_syscall(SYS_poll, (long)&pfd, 1, cfg->timeout_ms, 0, 0, 0);
#else
            errno = 0;
            int pr = poll(&pfd, 1, (int)cfg->timeout_ms);
            r.ret = pr;
            r.err = (pr == -1) ? errno : 0;
#endif
        } else if (cfg->kind == SCM_KIND_PPOLL) {
            struct pollfd pfd = { .fd = data[0], .events = POLLIN, .revents = 0 };
            struct timespec ts = scm_ms_to_ts(cfg->timeout_ms);
            const scm_kset_t *mp = cfg->block_usr1_in_mask ? &temp : NULL;
            r = scm_raw_syscall(
                SYS_ppoll, (long)&pfd, 1, (long)&ts, (long)mp, (long)sizeof(scm_kset_t), 0);
        } else if (cfg->kind == SCM_KIND_SELECT) {
            fd_set rfds;
            FD_ZERO(&rfds);
            FD_SET(data[0], &rfds);
            struct timeval tv;
            tv.tv_sec = (time_t)(cfg->timeout_ms / 1000);
            tv.tv_usec = (suseconds_t)((cfg->timeout_ms % 1000) * 1000);
#ifdef __x86_64__
            r = scm_raw_syscall(SYS_select, data[0] + 1, (long)&rfds, 0, 0, (long)&tv, 0);
#else
            /* arm64 has no SYS_select; glibc select() lowers to SYS_pselect6. */
            errno = 0;
            int sr = select(data[0] + 1, &rfds, NULL, NULL, &tv);
            r.ret = sr;
            r.err = (sr == -1) ? errno : 0;
#endif
        } else if (cfg->kind == SCM_KIND_PSELECT6) {
            fd_set rfds;
            FD_ZERO(&rfds);
            FD_SET(data[0], &rfds);
            struct timespec ts = scm_ms_to_ts(cfg->timeout_ms);
            struct scm_sigset_argpack pack = {
                .ss = cfg->block_usr1_in_mask ? &temp : NULL,
                .ss_len = sizeof(scm_kset_t),
            };
            r = scm_raw_syscall(
                SYS_pselect6, data[0] + 1, (long)&rfds, 0, 0, (long)&ts, (long)&pack);
        } else if (cfg->kind == SCM_KIND_EPOLL_WAIT) {
            struct epoll_event ev;
            memset(&ev, 0, sizeof(ev));
            errno = 0;
            int er = epoll_wait(epfd, &ev, 1, (int)cfg->timeout_ms);
            r.ret = er;
            r.err = (er == -1) ? errno : 0;
        } else if (cfg->kind == SCM_KIND_EPOLL_PWAIT) {
            struct epoll_event ev;
            memset(&ev, 0, sizeof(ev));
            const scm_kset_t *mp = cfg->block_usr1_in_mask ? &temp : NULL;
            r = scm_raw_syscall(
                SYS_epoll_pwait, epfd, (long)&ev, 1, cfg->timeout_ms, (long)mp, (long)sizeof(scm_kset_t));
        }

        out.t_end_ns = scm_now_ns();
        out.ret = r.ret;
        out.err = r.err;
        out.sigusr1_hits = (int)scm_poll_usr1_hits;
        out.mask_after_eq_orig = (scm_get_kmask().bits == orig.bits);
        if (epfd >= 0) {
            close(epfd);
        }
        scm_write_all(res[1], &out, sizeof(out));
        scm_child_wait_exit_gate(ack[0]);
        _exit(0);
    }

    close(ready[1]);
    close(data[0]);
    close(res[1]);
    close(ack[0]);

    int64_t t_child_start_ns = 0;
    if (!scm_wait_ready(ready[0], 5000, &t_child_start_ns)) {
        scm_reap_on_fail(pid);
        printf("ready_ok=0\n");
        return 1;
    }
    long allowed[3];
    size_t n_allowed = 0;
    scm_poll_allowed_syscalls(cfg->kind, 0, allowed, &n_allowed);
    scm_require_blocked(pid, pid, allowed, n_allowed, "blocked_ok");

    int64_t t_cont_ns = 0;
    int early_return = 0;
    int timed_out_before_data = 0;
    if (cfg->no_stop_sigcont) {
        if (kill(pid, SIGCONT) != 0) {
            scm_reap_on_fail(pid);
            scm_die("kill SIGCONT");
        }
        printf("stop_sent=0 cont_sent=1\n");
    } else {
        int st = 0;
        if (kill(pid, SIGSTOP) != 0) {
            scm_reap_on_fail(pid);
            scm_die("kill SIGSTOP");
        }
        pid_t w = scm_waitpid_retry(pid, &st, WUNTRACED);
        int64_t t_stopped_ns = scm_now_ns();
        scm_print_wait_stop("stop", w, pid, st);
        scm_check_pre_stop_budget(pid, t_child_start_ns, t_stopped_ns, SCM_PRE_STOP_MAX_MS);

        scm_hold_stop_ms(cfg->stop_ms);

        if (cfg->block_usr1_in_mask) {
            if (kill(pid, SIGUSR1) != 0) {
                scm_reap_on_fail(pid);
                scm_die("kill SIGUSR1");
            }
        }

        t_cont_ns = scm_now_ns();
        scm_check_stop_hold_budget(pid, t_stopped_ns, t_cont_ns, cfg->stop_ms);
        if (kill(pid, SIGCONT) != 0) {
            scm_reap_on_fail(pid);
            scm_die("kill SIGCONT");
        }
        st = 0;
        w = scm_waitpid_retry(pid, &st, WCONTINUED);
        scm_print_wait_cont("cont", w, pid, st);

        struct pollfd pfd = { .fd = res[0], .events = POLLIN, .revents = 0 };
        if (cfg->timeout_retention) {
            int pr = poll(&pfd, 1, cfg->data_after_cont_ms);
            timed_out_before_data = (pr > 0);
            if (!timed_out_before_data) {
                scm_signal_byte(data[1], 'W');
            }
        } else {
            int pr = poll(&pfd, 1, SCM_EARLY_RET_PROBE_MS);
            early_return = (pr > 0);
            if (!early_return) {
                int64_t now_ms = (scm_now_ns() - t_child_start_ns) / 1000000LL;
                if (now_ms >= cfg->timeout_ms - 300) {
                    scm_exit_precondition(pid, "parent_starved_past_timeout");
                }
                long allowed_restart[3];
                size_t n_restart = 0;
                scm_poll_allowed_syscalls(cfg->kind, 1, allowed_restart, &n_restart);
                scm_require_blocked(pid, pid, allowed_restart, n_restart, "wake_blocked_ok");
                scm_signal_byte(data[1], 'W');
            }
        }
    }

    struct scm_poll_out out;
    memset(&out, 0, sizeof(out));
    if (!scm_read_all_timeout(res[0], &out, sizeof(out), 8000)) {
        scm_reap_on_fail(pid);
        printf("result_ok=0\n");
        return 1;
    }

    close(ack[1]);
    int st = 0;
    pid_t w = scm_waitpid_retry(pid, &st, 0);
    scm_print_wait_exit(w, pid, st);

    int64_t elapsed_ms = (out.t_end_ns - out.t_start_ns) / 1000000LL;
    int64_t after_cont_ms = cfg->no_stop_sigcont ? elapsed_ms : (out.t_end_ns - t_cont_ns) / 1000000LL;
    printf("ret=%ld errno=%d\n", out.ret, out.err);
    if (cfg->timeout_retention) {
        int64_t prompt_mid_ms = (cfg->timeout_ms - cfg->stop_ms) / 2;
        printf("timed_out_before_data=%d\n", timed_out_before_data);
        printf("elapsed_ge_timeout=%d\n", elapsed_ms >= cfg->timeout_ms - 50);
        printf("after_cont_ge_mid=%d\n", after_cont_ms >= prompt_mid_ms);
        printf("after_cont_lt_data=%d\n", after_cont_ms < cfg->data_after_cont_ms);
    } else if (!cfg->no_stop_sigcont) {
        printf("early_return=%d\n", early_return);
    } else {
        printf("elapsed_ge_timeout=%d\n", elapsed_ms >= cfg->timeout_ms - 50);
    }
    if (cfg->block_usr1_in_mask) {
        printf("sigusr1_hits=%d mask_after_eq_orig=%d\n", out.sigusr1_hits, out.mask_after_eq_orig);
    }
    close(data[1]);
    return 0;
}

#endif /* SCM_POLL_CASE_H */
