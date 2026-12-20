#include "scm_suspend_case.h"

struct susp_out {
    long ret;
    int err;
    int hits;
    int first_sig;
    int last_sig;
    int mask_after_eq_orig;
};

int main(void) {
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
        scm_susp_hits = 0;
        scm_susp_first = 0;
        scm_susp_last = 0;
        if (scm_install_handler(SIGUSR1, scm_susp_handler, 0) != 0 ||
            scm_install_handler(SIGUSR2, scm_susp_handler, 0) != 0) {
            scm_die("sigaction");
        }
        scm_kset_t orig = scm_kset_empty();
        if (scm_set_kmask(orig) != 0) {
            scm_die("rt_sigprocmask");
        }
        scm_kset_t temp = scm_kset_empty();
        scm_kset_add(&temp, SIGUSR1);
        scm_signal_byte(ready[1], 'R');
        struct scm_res r = scm_raw_syscall(SYS_rt_sigsuspend, (long)&temp, (long)sizeof(temp), 0, 0, 0, 0);
        struct susp_out out = {
            .ret = r.ret,
            .err = r.err,
            .hits = (int)scm_susp_hits,
            .first_sig = (int)scm_susp_first,
            .last_sig = (int)scm_susp_last,
            .mask_after_eq_orig = (scm_get_kmask().bits == orig.bits),
        };
        scm_write_all(res[1], &out, sizeof(out));
        scm_child_wait_exit_gate(ack[0]);
        _exit(0);
    }

    close(ready[1]);
    close(res[1]);
    close(ack[0]);
    if (!scm_wait_byte(ready[0], 5000)) {
        scm_reap_on_fail(pid);
        printf("ready_ok=0\n");
        return 1;
    }
    long allowed[1] = { SYS_rt_sigsuspend };
    scm_require_blocked(pid, pid, allowed, 1, "blocked_ok");

    int st = 0;
    kill(pid, SIGSTOP);
    pid_t w = scm_waitpid_retry(pid, &st, WUNTRACED);
    scm_print_wait_stop("stop", w, pid, st);
    scm_hold_stop_ms(SCM_STOP_HOLD_MS);
    /* SIGUSR1 is blocked by sigsuspend's temporary mask; it must stay deferred. */
    kill(pid, SIGUSR1);
    kill(pid, SIGCONT);
    w = scm_waitpid_retry(pid, &st, WCONTINUED);
    scm_print_wait_cont("cont", w, pid, st);

    struct pollfd pfd = { .fd = res[0], .events = POLLIN, .revents = 0 };
    int early_return = (poll(&pfd, 1, SCM_EARLY_RET_PROBE_MS) > 0);
    if (!early_return) {
        scm_require_blocked(pid, pid, allowed, 1, "wake_blocked_ok");
        kill(pid, SIGUSR2);
    }

    struct susp_out out;
    memset(&out, 0, sizeof(out));
    if (!scm_read_all_timeout(res[0], &out, sizeof(out), 8000)) {
        scm_reap_on_fail(pid);
        printf("result_ok=0\n");
        return 1;
    }
    close(ack[1]);
    w = scm_waitpid_retry(pid, &st, 0);
    scm_print_wait_exit(w, pid, st);
    printf("ret=%ld errno=%d early_return=%d\n", out.ret, out.err, early_return);
    printf("hits=%d first_sig=%d last_sig=%d mask_after_eq_orig=%d\n",
           out.hits, out.first_sig, out.last_sig, out.mask_after_eq_orig);
    return 0;
}
