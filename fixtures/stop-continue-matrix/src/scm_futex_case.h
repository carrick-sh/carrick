/*
 * Parameterized runner for FUTEX_WAIT stop/continue matrix rows.
 */
#ifndef SCM_FUTEX_CASE_H
#define SCM_FUTEX_CASE_H

#include "scm_common.h"

struct scm_futex_cfg {
    int64_t timeout_ms;      /* 0 = untimed (NULL timeout), >0 = relative timeout */
    int64_t stop_ms;         /* how long to hold child stopped */
    int sigcont_mode;        /* 0 = default, 1 = handler (no SA_RESTART), 2 = handler (SA_RESTART) */
    int send_usr1_mode;      /* 0 = none, 1 = USR1 (no SA_RESTART), 2 = USR1 (SA_RESTART) */
    int expect_expiry;       /* 1 = do not wake; let timeout expire */
    int use_wait_bitset;     /* 1 = FUTEX_WAIT_BITSET with absolute timeout */
    int use_realtime;        /* 1 = FUTEX_CLOCK_REALTIME (with use_wait_bitset) */
};

struct scm_futex_out {
    long ret;
    int err;
    int sigcont_hits;
    int sigusr1_hits;
    int64_t t_start_ns;
    int64_t t_end_ns;
};

static volatile sig_atomic_t scm_futex_cont_hits = 0;
static volatile sig_atomic_t scm_futex_usr1_hits = 0;

static void scm_futex_on_cont(int sig) {
    (void)sig;
    scm_futex_cont_hits++;
}

static void scm_futex_on_usr1(int sig) {
    (void)sig;
    scm_futex_usr1_hits++;
}

static inline int scm_run_futex_case(const struct scm_futex_cfg *cfg) {
    scm_setup_parent();

    int *word = (int *)mmap(
        NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (word == MAP_FAILED) {
        scm_die("mmap");
    }
    __atomic_store_n(word, 0, __ATOMIC_SEQ_CST);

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
        scm_futex_cont_hits = 0;
        scm_futex_usr1_hits = 0;
        if (cfg->sigcont_mode == 1) {
            if (scm_install_handler(SIGCONT, scm_futex_on_cont, 0) != 0) {
                scm_die("sigaction SIGCONT");
            }
        } else if (cfg->sigcont_mode == 2) {
            if (scm_install_handler(SIGCONT, scm_futex_on_cont, SA_RESTART) != 0) {
                scm_die("sigaction SIGCONT SA_RESTART");
            }
        }
        if (cfg->send_usr1_mode == 1) {
            if (scm_install_handler(SIGUSR1, scm_futex_on_usr1, 0) != 0) {
                scm_die("sigaction SIGUSR1");
            }
        } else if (cfg->send_usr1_mode == 2) {
            if (scm_install_handler(SIGUSR1, scm_futex_on_usr1, SA_RESTART) != 0) {
                scm_die("sigaction SIGUSR1 SA_RESTART");
            }
        }

        struct scm_futex_out out;
        memset(&out, 0, sizeof(out));
        struct timespec ts;
        const struct timespec *tsp = NULL;
        if (cfg->timeout_ms > 0) {
            if (cfg->use_wait_bitset) {
                clockid_t clk = cfg->use_realtime ? CLOCK_REALTIME : CLOCK_MONOTONIC;
                ts = scm_clock_add_ms(clk, cfg->timeout_ms);
            } else {
                ts = scm_ms_to_ts(cfg->timeout_ms);
            }
            tsp = &ts;
        }
        out.t_start_ns = scm_now_ns();
        scm_send_ready(ready[1], out.t_start_ns);
        struct scm_res r = cfg->use_wait_bitset
                               ? scm_futex_wait_bitset_res(word, 0, tsp, 0, cfg->use_realtime)
                               : scm_futex_wait_res(word, 0, tsp, 0);
        out.t_end_ns = scm_now_ns();
        out.ret = r.ret;
        out.err = r.err;
        out.sigcont_hits = (int)scm_futex_cont_hits;
        out.sigusr1_hits = (int)scm_futex_usr1_hits;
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
    long allowed[1] = { SYS_futex };
    scm_require_blocked(pid, pid, allowed, 1, "blocked_ok");

    int st = 0;
    if (kill(pid, SIGSTOP) != 0) {
        scm_reap_on_fail(pid);
        scm_die("kill SIGSTOP");
    }
    pid_t w = scm_waitpid_retry(pid, &st, WUNTRACED);
    int64_t t_stopped_ns = scm_now_ns();
    scm_print_wait_stop("stop", w, pid, st);
    if (cfg->expect_expiry) {
        int64_t max_pre = (cfg->stop_ms > cfg->timeout_ms) ? 300L : SCM_PRE_STOP_MAX_MS;
        scm_check_pre_stop_budget(pid, t_child_start_ns, t_stopped_ns, max_pre);
    }

    scm_hold_stop_ms(cfg->stop_ms);

    if (cfg->send_usr1_mode != 0) {
        if (kill(pid, SIGUSR1) != 0) {
            scm_reap_on_fail(pid);
            scm_die("kill SIGUSR1");
        }
    }

    int64_t t_cont_ns = scm_now_ns();
    if (cfg->expect_expiry && cfg->stop_ms <= cfg->timeout_ms) {
        scm_check_stop_hold_budget(pid, t_stopped_ns, t_cont_ns, cfg->stop_ms);
    }
    if (kill(pid, SIGCONT) != 0) {
        scm_reap_on_fail(pid);
        scm_die("kill SIGCONT");
    }
    st = 0;
    w = scm_waitpid_retry(pid, &st, WCONTINUED);
    scm_print_wait_cont("cont", w, pid, st);

    int early_return = 0;
    if (!cfg->expect_expiry) {
        struct pollfd pfd = { .fd = res[0], .events = POLLIN, .revents = 0 };
        int pr = poll(&pfd, 1, SCM_EARLY_RET_PROBE_MS);
        early_return = (pr > 0);
        if (!early_return) {
            long allowed_restart[2] = { SYS_futex, SYS_restart_syscall };
            scm_require_blocked(pid, pid, allowed_restart, 2, "wake_blocked_ok");
            __atomic_store_n(word, 1, __ATOMIC_SEQ_CST);
            scm_futex_wake(word, 1, 0);
        }
    }

    struct scm_futex_out out;
    memset(&out, 0, sizeof(out));
    if (!scm_read_all_timeout(res[0], &out, sizeof(out), 8000)) {
        scm_reap_on_fail(pid);
        printf("result_ok=0\n");
        return 1;
    }

    close(ack[1]);
    st = 0;
    w = scm_waitpid_retry(pid, &st, 0);
    scm_print_wait_exit(w, pid, st);

    int64_t elapsed_ms = (out.t_end_ns - out.t_start_ns) / 1000000LL;
    int64_t after_cont_ms = (out.t_end_ns - t_cont_ns) / 1000000LL;

    printf("ret=%ld errno=%d\n", out.ret, out.err);
    printf("sigcont_hits=%d sigusr1_hits=%d\n", out.sigcont_hits, out.sigusr1_hits);
    if (!cfg->expect_expiry) {
        printf("early_return=%d\n", early_return);
    } else {
        printf("elapsed_ge_timeout=%d\n", elapsed_ms >= cfg->timeout_ms - 50);
        if (cfg->stop_ms > cfg->timeout_ms) {
            /* Midpoint between expired-while-stopped (~0 ms) and reset (~timeout_ms). */
            printf("after_cont_prompt=%d\n", after_cont_ms < cfg->timeout_ms / 2);
        } else {
            int64_t expected_after_cont_ms = cfg->timeout_ms - cfg->stop_ms;
            int64_t prompt_mid_ms = expected_after_cont_ms / 2;
            int64_t reset_mid_ms = cfg->timeout_ms - cfg->stop_ms / 2;
            if (cfg->send_usr1_mode == 0) {
                printf("after_cont_ge_mid=%d\n", after_cont_ms >= prompt_mid_ms);
                printf("deadline_not_reset=%d\n", after_cont_ms < reset_mid_ms);
            } else {
                printf("after_cont_prompt=%d\n", after_cont_ms < prompt_mid_ms);
            }
        }
    }
    munmap(word, 4096);
    return 0;
}

#endif /* SCM_FUTEX_CASE_H */
