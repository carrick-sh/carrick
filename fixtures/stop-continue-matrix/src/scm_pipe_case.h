/*
 * Parameterized runner for blocking pipe read(2) stop/continue matrix rows.
 */
#ifndef SCM_PIPE_CASE_H
#define SCM_PIPE_CASE_H

#include "scm_common.h"

struct scm_pipe_cfg {
    int stop_sig;            /* SIGSTOP or SIGTSTP */
    int sigcont_mode;        /* 0 = default, 1 = handler (no SA_RESTART), 2 = handler (SA_RESTART) */
    int send_usr1_mode;      /* 0 = none, 1 = USR1 (no SA_RESTART), 2 = USR1 (SA_RESTART) */
};

struct scm_pipe_out {
    long ret;
    int err;
    uint8_t byte;
    int sigcont_hits;
    int sigusr1_hits;
};

static volatile sig_atomic_t scm_pipe_cont_hits = 0;
static volatile sig_atomic_t scm_pipe_usr1_hits = 0;

static void scm_pipe_on_cont(int sig) {
    (void)sig;
    scm_pipe_cont_hits++;
}

static void scm_pipe_on_usr1(int sig) {
    (void)sig;
    scm_pipe_usr1_hits++;
}

static inline int scm_run_pipe_case(const struct scm_pipe_cfg *cfg) {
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
        scm_pipe_cont_hits = 0;
        scm_pipe_usr1_hits = 0;

        /*
         * POSIX discards default SIGTSTP in an orphaned process group. Place
         * the child in its own process group so the parent (same session,
         * different pgrp) keeps the group non-orphaned even as PID 1.
         */
        if (cfg->stop_sig == SIGTSTP) {
            if (setpgid(0, 0) != 0) {
                scm_die("setpgid");
            }
        }

        if (cfg->sigcont_mode == 1) {
            if (scm_install_handler(SIGCONT, scm_pipe_on_cont, 0) != 0) {
                scm_die("sigaction SIGCONT");
            }
        } else if (cfg->sigcont_mode == 2) {
            if (scm_install_handler(SIGCONT, scm_pipe_on_cont, SA_RESTART) != 0) {
                scm_die("sigaction SIGCONT SA_RESTART");
            }
        }
        if (cfg->send_usr1_mode == 1) {
            if (scm_install_handler(SIGUSR1, scm_pipe_on_usr1, 0) != 0) {
                scm_die("sigaction SIGUSR1");
            }
        } else if (cfg->send_usr1_mode == 2) {
            if (scm_install_handler(SIGUSR1, scm_pipe_on_usr1, SA_RESTART) != 0) {
                scm_die("sigaction SIGUSR1 SA_RESTART");
            }
        }

        uint8_t byte = 0;
        scm_signal_byte(ready[1], 'R');
        struct scm_res r = scm_raw_syscall(SYS_read, data[0], (long)&byte, 1, 0, 0, 0);

        struct scm_pipe_out out;
        memset(&out, 0, sizeof(out));
        out.ret = r.ret;
        out.err = r.err;
        out.byte = byte;
        out.sigcont_hits = (int)scm_pipe_cont_hits;
        out.sigusr1_hits = (int)scm_pipe_usr1_hits;
        scm_write_all(res[1], &out, sizeof(out));
        scm_child_wait_exit_gate(ack[0]);
        _exit(0);
    }

    close(ready[1]);
    close(data[0]);
    close(res[1]);
    close(ack[0]);

    if (!scm_wait_byte(ready[0], 5000)) {
        scm_reap_on_fail(pid);
        printf("ready_ok=0\n");
        return 1;
    }
    long allowed[1] = { SYS_read };
    scm_require_blocked(pid, pid, allowed, 1, "blocked_ok");

    int st = 0;
    if (kill(pid, cfg->stop_sig) != 0) {
        scm_reap_on_fail(pid);
        scm_die("kill stop_sig");
    }
    pid_t w = scm_waitpid_retry(pid, &st, WUNTRACED);
    scm_print_wait_stop("stop", w, pid, st);

    scm_hold_stop_ms(SCM_STOP_HOLD_MS);

    if (cfg->send_usr1_mode != 0) {
        if (kill(pid, SIGUSR1) != 0) {
            scm_reap_on_fail(pid);
            scm_die("kill SIGUSR1");
        }
    }
    if (kill(pid, SIGCONT) != 0) {
        scm_reap_on_fail(pid);
        scm_die("kill SIGCONT");
    }
    st = 0;
    w = scm_waitpid_retry(pid, &st, WCONTINUED);
    scm_print_wait_cont("cont", w, pid, st);

    struct pollfd pfd = { .fd = res[0], .events = POLLIN, .revents = 0 };
    int pr = poll(&pfd, 1, SCM_EARLY_RET_PROBE_MS);
    int early_return = (pr > 0);
    if (!early_return) {
        scm_require_blocked(pid, pid, allowed, 1, "wake_blocked_ok");
        scm_signal_byte(data[1], 'Z');
    }

    struct scm_pipe_out out;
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

    printf("ret=%ld errno=%d byte=%u\n", out.ret, out.err, (unsigned)out.byte);
    printf("early_return=%d\n", early_return);
    printf("sigcont_hits=%d sigusr1_hits=%d\n", out.sigcont_hits, out.sigusr1_hits);
    close(data[1]);
    return 0;
}

#endif /* SCM_PIPE_CASE_H */
