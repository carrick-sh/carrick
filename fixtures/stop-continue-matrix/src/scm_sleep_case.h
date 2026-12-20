/*
 * Parameterized runner for nanosleep / clock_nanosleep stop/continue matrix rows.
 */
#ifndef SCM_SLEEP_CASE_H
#define SCM_SLEEP_CASE_H

#include "scm_common.h"

#define SCM_SENTINEL_SEC  77
#define SCM_SENTINEL_NSEC 88L

struct scm_sleep_cfg {
    int use_clock_nanosleep;   /* 0 = SYS_nanosleep, 1 = SYS_clock_nanosleep */
    clockid_t clk;             /* CLOCK_MONOTONIC or CLOCK_REALTIME */
    int abs_time;              /* TIMER_ABSTIME when use_clock_nanosleep=1 */
    int64_t req_ms;
    int64_t stop_ms;
    int sigcont_mode;          /* 0 = default, 1 = handler (no SA_RESTART), 2 = handler (SA_RESTART) */
    int send_usr1_stopped;     /* 1 = install USR1 (SA_RESTART) and send while stopped */
    int bad_rem;               /* 1 = pass (struct timespec *)0x1 for rem */
    int double_stop;           /* 1 = stop twice, holding stop_ms each time */
    int double_stop_usr1;      /* 1 = with double_stop, send SIGUSR1 (SA_RESTART) during stop 2 */
    int no_stop_sigcont;       /* 1 = send default SIGCONT with no prior SIGSTOP */
};

struct scm_sleep_out {
    long ret;
    int err;
    int sigcont_hits;
    int sigusr1_hits;
    int64_t t_start_ns;
    int64_t t_end_ns;
    struct timespec rem;
};

static volatile sig_atomic_t scm_sleep_cont_hits = 0;
static volatile sig_atomic_t scm_sleep_usr1_hits = 0;

static void scm_sleep_on_cont(int sig) {
    (void)sig;
    scm_sleep_cont_hits++;
}

static void scm_sleep_on_usr1(int sig) {
    (void)sig;
    scm_sleep_usr1_hits++;
}

static inline int scm_run_sleep_case(const struct scm_sleep_cfg *cfg) {
    scm_setup_parent();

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
        close(ready[0]);
        close(res[0]);
        close(ack[1]);
        scm_sleep_cont_hits = 0;
        scm_sleep_usr1_hits = 0;
        if (cfg->sigcont_mode == 1) {
            if (scm_install_handler(SIGCONT, scm_sleep_on_cont, 0) != 0) {
                scm_die("sigaction SIGCONT");
            }
        } else if (cfg->sigcont_mode == 2) {
            if (scm_install_handler(SIGCONT, scm_sleep_on_cont, SA_RESTART) != 0) {
                scm_die("sigaction SIGCONT SA_RESTART");
            }
        }
        if (cfg->send_usr1_stopped || cfg->double_stop_usr1) {
            if (scm_install_handler(SIGUSR1, scm_sleep_on_usr1, SA_RESTART) != 0) {
                scm_die("sigaction SIGUSR1 SA_RESTART");
            }
        }

        struct timespec req;
        if (cfg->use_clock_nanosleep && cfg->abs_time) {
            req = scm_clock_add_ms(cfg->clk, cfg->req_ms);
        } else {
            req = scm_ms_to_ts(cfg->req_ms);
        }
        struct timespec rem = { .tv_sec = SCM_SENTINEL_SEC, .tv_nsec = SCM_SENTINEL_NSEC };
        struct timespec *rem_ptr = cfg->bad_rem ? (struct timespec *)(uintptr_t)0x1 : &rem;

        struct scm_sleep_out out;
        memset(&out, 0, sizeof(out));
        out.t_start_ns = scm_now_ns();
        scm_send_ready(ready[1], out.t_start_ns);

        struct scm_res r;
        if (cfg->use_clock_nanosleep) {
            int flags = cfg->abs_time ? TIMER_ABSTIME : 0;
            r = scm_raw_syscall(
                SYS_clock_nanosleep, (long)cfg->clk, (long)flags, (long)&req, (long)rem_ptr, 0, 0);
        } else {
            r = scm_raw_syscall(SYS_nanosleep, (long)&req, (long)rem_ptr, 0, 0, 0, 0);
        }
        out.t_end_ns = scm_now_ns();
        out.ret = r.ret;
        out.err = r.err;
        out.sigcont_hits = (int)scm_sleep_cont_hits;
        out.sigusr1_hits = (int)scm_sleep_usr1_hits;
        out.rem = rem;
        scm_write_all(res[1], &out, sizeof(out));
        scm_child_wait_exit_gate(ack[0]);
        _exit(0);
    }

    close(ready[1]);
    close(res[1]);
    close(ack[0]);

    int64_t t_child_start_ns = 0;
    if (!scm_wait_ready(ready[0], 5000, &t_child_start_ns)) {
        scm_reap_on_fail(pid);
        printf("ready_ok=0\n");
        return 1;
    }

    long allowed1[1];
    allowed1[0] = cfg->use_clock_nanosleep ? SYS_clock_nanosleep : SYS_nanosleep;
    scm_require_blocked(pid, pid, allowed1, 1, "blocked_ok");

    int64_t t_stop_ns = 0;
    int64_t t_cont_ns = 0;
    int64_t total_stop_ms = 0;

    if (cfg->no_stop_sigcont) {
        if (kill(pid, SIGCONT) != 0) {
            scm_reap_on_fail(pid);
            scm_die("kill SIGCONT");
        }
        printf("stop_sent=0 cont_sent=1\n");
    } else {
        int st = 0;
        t_stop_ns = scm_now_ns();
        if (kill(pid, SIGSTOP) != 0) {
            scm_reap_on_fail(pid);
            scm_die("kill SIGSTOP");
        }
        pid_t w = scm_waitpid_retry(pid, &st, WUNTRACED);
        int64_t t_stopped_ns = scm_now_ns();
        scm_print_wait_stop("stop1", w, pid, st);
        scm_check_pre_stop_budget(pid, t_child_start_ns, t_stopped_ns, SCM_PRE_STOP_MAX_MS);
        scm_hold_stop_ms(cfg->stop_ms);
        total_stop_ms += cfg->stop_ms;
        if (cfg->send_usr1_stopped) {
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
        scm_print_wait_cont("cont1", w, pid, st);

        if (cfg->double_stop) {
            int64_t t_cont1_ns = t_cont_ns;
            if (cfg->double_stop_usr1) {
                long allowed2[1] = { SYS_restart_syscall };
                scm_require_blocked(pid, pid, allowed2, 1, "stop2_blocked_ok");
            } else {
                long allowed2[2] = { allowed1[0], SYS_restart_syscall };
                scm_require_blocked(pid, pid, allowed2, 2, "stop2_blocked_ok");
            }
            if (kill(pid, SIGSTOP) != 0) {
                scm_reap_on_fail(pid);
                scm_die("kill SIGSTOP 2");
            }
            st = 0;
            w = scm_waitpid_retry(pid, &st, WUNTRACED);
            int64_t t_stopped2_ns = scm_now_ns();
            scm_print_wait_stop("stop2", w, pid, st);
            scm_check_pre_stop_budget(pid, t_cont1_ns, t_stopped2_ns, SCM_PRE_STOP_MAX_MS);
            scm_hold_stop_ms(cfg->stop_ms);
            total_stop_ms += cfg->stop_ms;
            if (cfg->double_stop_usr1) {
                if (kill(pid, SIGUSR1) != 0) {
                    scm_reap_on_fail(pid);
                    scm_die("kill SIGUSR1 2");
                }
            }
            t_cont_ns = scm_now_ns();
            scm_check_stop_hold_budget(pid, t_stopped2_ns, t_cont_ns, cfg->stop_ms);
            if (kill(pid, SIGCONT) != 0) {
                scm_reap_on_fail(pid);
                scm_die("kill SIGCONT 2");
            }
            st = 0;
            w = scm_waitpid_retry(pid, &st, WCONTINUED);
            scm_print_wait_cont("cont2", w, pid, st);
        }
    }

    struct scm_sleep_out out;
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
    int64_t stop_hold_actual_ms = cfg->no_stop_sigcont ? 0 : (t_cont_ns - t_stop_ns) / 1000000LL;

    int rem_untouched = (out.rem.tv_sec == SCM_SENTINEL_SEC && out.rem.tv_nsec == SCM_SENTINEL_NSEC);
    int64_t rem_ms = scm_ts_to_ns(out.rem) / 1000000LL;

    printf("ret=%ld errno=%d\n", out.ret, out.err);
    printf("sigcont_hits=%d sigusr1_hits=%d\n", out.sigcont_hits, out.sigusr1_hits);
    if (!cfg->bad_rem) {
        printf("rem_untouched=%d\n", rem_untouched);
        if (!rem_untouched) {
            int rem_gt_zero = (out.rem.tv_sec > 0 || (out.rem.tv_sec == 0 && out.rem.tv_nsec > 0));
            /* Linux hrtimer slack (~50 us) lets rem slightly exceed req if stopped immediately. */
            int rem_le_req_plus_1ms = scm_ts_to_ns(out.rem) <= (cfg->req_ms + 1) * 1000000LL;
            printf("rem_gt_zero=%d rem_le_req_plus_1ms=%d\n", rem_gt_zero, rem_le_req_plus_1ms);
            if (cfg->double_stop) {
                /*
                 * Stop #1 holds stop_ms (~rem = req_ms); stop #2 happens right
                 * after cont #1 (~rem = req_ms - stop_ms); cont #2 would give
                 * ~req_ms - 2*stop_ms. Midpoints sit halfway on both sides.
                 */
                int64_t hi_mid = cfg->req_ms - cfg->stop_ms / 2;
                int64_t lo_mid = cfg->req_ms - cfg->stop_ms - cfg->stop_ms / 2;
                int rem_updated_second_stop = (rem_ms < hi_mid) && (rem_ms > lo_mid);
                printf("rem_updated_second_stop=%d\n", rem_updated_second_stop);
            } else if (!cfg->no_stop_sigcont) {
                /* Midpoint between stop-time rem (~req_ms) and continue-time rem (~req_ms - hold). */
                int rem_reflects_stop_time = rem_ms > (cfg->req_ms - stop_hold_actual_ms / 2);
                printf("rem_reflects_stop_time=%d\n", rem_reflects_stop_time);
            }
        }
    }
    printf("elapsed_ge_req=%d\n", elapsed_ms >= cfg->req_ms - 50);
    if (!cfg->no_stop_sigcont) {
        int64_t expected_after_cont_ms = cfg->req_ms - total_stop_ms;
        int64_t prompt_mid_ms = expected_after_cont_ms / 2;
        int64_t reset_mid_ms = cfg->req_ms - total_stop_ms / 2;
        printf("after_cont_ge_mid=%d\n", after_cont_ms >= prompt_mid_ms);
        if (!cfg->send_usr1_stopped && !cfg->bad_rem && !cfg->double_stop_usr1) {
            printf("deadline_not_reset=%d\n", after_cont_ms < reset_mid_ms);
        }
        if (cfg->send_usr1_stopped || cfg->bad_rem || cfg->double_stop_usr1) {
            printf("returned_promptly_after_cont=%d\n", after_cont_ms < prompt_mid_ms);
        }
    }
    return 0;
}

#endif /* SCM_SLEEP_CASE_H */
