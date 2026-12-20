#include "scm_common.h"

struct sigtimed_out {
    long ret;
    int err;
    int si_signo;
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
        scm_kset_t waitset = scm_kset_empty();
        scm_kset_add(&waitset, SIGUSR1);
        if (scm_set_kmask(waitset) != 0) {
            scm_die("rt_sigprocmask");
        }
        siginfo_t info;
        memset(&info, 0, sizeof(info));
        struct timespec ts = scm_ms_to_ts(SCM_WAIT_TIMEOUT_MS);
        scm_signal_byte(ready[1], 'R');
        struct scm_res r = scm_raw_syscall(
            SYS_rt_sigtimedwait, (long)&waitset, (long)&info, (long)&ts, (long)sizeof(waitset), 0, 0);
        struct sigtimed_out out = {
            .ret = r.ret,
            .err = r.err,
            .si_signo = (r.ret > 0) ? info.si_signo : 0,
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
    long allowed[1] = { SYS_rt_sigtimedwait };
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
        long allowed_restart[2] = { SYS_rt_sigtimedwait, SYS_restart_syscall };
        scm_require_blocked(pid, pid, allowed_restart, 2, "wake_blocked_ok");
        kill(pid, SIGUSR1);
    }

    struct sigtimed_out out;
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
    printf("ret=%ld errno=%d si_signo=%d\n", out.ret, out.err, out.si_signo);
    printf("early_return=%d\n", early_return);
    return 0;
}
