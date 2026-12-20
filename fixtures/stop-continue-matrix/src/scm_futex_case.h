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

    int ready[2], res[2];
    scm_make_pipe(ready);
    scm_make_pipe(res);

    pid_t pid = fork();
    if (pid < 0) {
        scm_die("fork");
    }
    if (pid == 0) {
        close(ready[0]);
        close(res[0]);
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

        struct timespec ts = scm_ms_to_ts(cfg->timeout_ms);
        const struct timespec *tsp = (cfg->timeout_ms > 0) ? &ts : NULL;

        struct scm_futex_out out;
        memset(&out, 0, sizeof(out));
        out.t_start_ns = scm_now_ns();
        scm_signal_byte(ready[1], 'R');
        struct scm_res r = scm_futex_wait_res(word, 0, tsp, 0);
        out.t_end_ns = scm_now_ns();
        out.ret = r.ret;
        out.err = r.err;
        out.sigcont_hits = (int)scm_futex_cont_hits;
        out.sigusr1_hits = (int)scm_futex_usr1_hits;
        scm_write_all(res[1], &out, sizeof(out));
        _exit(0);
    }

    close(ready[1]);
    close(res[1]);

    if (!scm_wait_byte(ready[0], 5000)) {
        scm_reap_on_fail(pid);
        printf("ready_ok=0\n");
        return 1;
    }
    long allowed[1] = { SYS_futex };
    scm_wait_blocked(pid, pid, allowed, 1);

    int st = 0;
    if (kill(pid, SIGSTOP) != 0) {
        scm_reap_on_fail(pid);
        scm_die("kill SIGSTOP");
    }
    pid_t w = scm_waitpid_retry(pid, &st, WUNTRACED);
    scm_print_wait_stop("stop", w, pid, st);

    scm_hold_stop_ms(cfg->stop_ms);

    if (cfg->send_usr1_mode != 0) {
        if (kill(pid, SIGUSR1) != 0) {
            scm_reap_on_fail(pid);
            scm_die("kill SIGUSR1");
        }
    }

    int64_t t_cont_ns = scm_now_ns();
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
            /* Stopped past expiry: deadline kept -> returns promptly after continue. */
            printf("after_cont_prompt=%d\n", after_cont_ms < 250);
        } else if (cfg->send_usr1_mode == 0) {
            printf("after_cont_ge_250=%d\n", after_cont_ms >= 250);
            printf("deadline_not_reset=%d\n", after_cont_ms < cfg->timeout_ms - 250);
        } else {
            printf("after_cont_prompt=%d\n", after_cont_ms < 250);
        }
    }
    munmap(word, 4096);
    return 0;
}

#endif /* SCM_FUTEX_CASE_H */
