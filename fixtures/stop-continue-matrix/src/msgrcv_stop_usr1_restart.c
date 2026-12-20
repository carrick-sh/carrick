#include "scm_sysv_case.h"

struct msg_out {
    long ret;
    int err;
    int usr1_hits;
};

int main(void) {
    scm_setup_parent();
    int qid = msgget(IPC_PRIVATE, IPC_CREAT | 0600);
    if (qid < 0) {
        scm_die("msgget");
    }

    int ready[2], res[2], ack[2];
    scm_make_pipe(ready);
    scm_make_pipe(res);
    scm_make_pipe(ack);

    pid_t pid = fork();
    if (pid < 0) {
        scm_cleanup_msgq(qid);
        scm_die("fork");
    }
    if (pid != 0) {
        scm_active_child = pid;
    }
    if (pid == 0) {
        close(ready[0]);
        close(res[0]);
        close(ack[1]);
        scm_sysv_usr1_hits = 0;
        if (scm_install_handler(SIGUSR1, scm_sysv_on_usr1, SA_RESTART) != 0) {
            scm_die("sigaction SIGUSR1 SA_RESTART");
        }
        struct scm_msgbuf m;
        memset(&m, 0, sizeof(m));
        scm_signal_byte(ready[1], 'R');
        errno = 0;
        ssize_t n = msgrcv(qid, &m, sizeof(m.mtext), 1, 0);
        struct msg_out out = {
            .ret = (long)n,
            .err = (n == -1) ? errno : 0,
            .usr1_hits = (int)scm_sysv_usr1_hits,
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
        scm_cleanup_msgq(qid);
        printf("ready_ok=0\n");
        return 1;
    }
    long allowed[1] = { SYS_msgrcv };
    if (!scm_wait_blocked(pid, pid, allowed, 1)) {
        scm_cleanup_msgq(qid);
        scm_exit_precondition(pid, "blocked_ok");
    }
    printf("blocked_ok=1\n");
    fflush(stdout);

    int st = 0;
    kill(pid, SIGSTOP);
    pid_t w = scm_waitpid_retry(pid, &st, WUNTRACED);
    scm_print_wait_stop("stop", w, pid, st);
    scm_hold_stop_ms(SCM_STOP_HOLD_MS);
    kill(pid, SIGUSR1);
    kill(pid, SIGCONT);
    w = scm_waitpid_retry(pid, &st, WCONTINUED);
    scm_print_wait_cont("cont", w, pid, st);

    struct pollfd pfd = { .fd = res[0], .events = POLLIN, .revents = 0 };
    int early_return = (poll(&pfd, 1, SCM_EARLY_RET_PROBE_MS) > 0);
    if (!early_return) {
        if (!scm_wait_blocked(pid, pid, allowed, 1)) {
            scm_cleanup_msgq(qid);
            scm_exit_precondition(pid, "wake_blocked_ok");
        }
        printf("wake_blocked_ok=1\n");
        fflush(stdout);
        struct scm_msgbuf m = { .mtype = 1, .mtext = "ok" };
        msgsnd(qid, &m, 2, 0);
    }

    struct msg_out out;
    memset(&out, 0, sizeof(out));
    int ok = scm_read_all_timeout(res[0], &out, sizeof(out), 8000);
    if (!ok) {
        scm_reap_on_fail(pid);
        scm_cleanup_msgq(qid);
        printf("result_ok=0\n");
        return 1;
    }
    close(ack[1]);
    w = scm_waitpid_retry(pid, &st, 0);
    scm_cleanup_msgq(qid);
    scm_print_wait_exit(w, pid, st);
    printf("ret=%ld errno=%d usr1_hits=%d early_return=%d\n",
           out.ret, out.err, out.usr1_hits, early_return);
    return 0;
}
