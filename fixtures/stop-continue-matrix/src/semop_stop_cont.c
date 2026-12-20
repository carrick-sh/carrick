#include "scm_sysv_case.h"

struct sem_out {
    long ret;
    int err;
};

int main(void) {
    scm_setup_parent();
    int sid = semget(IPC_PRIVATE, 1, IPC_CREAT | 0600);
    if (sid < 0) {
        scm_die("semget");
    }

    int ready[2], res[2];
    scm_make_pipe(ready);
    scm_make_pipe(res);

    pid_t pid = fork();
    if (pid < 0) {
        scm_cleanup_sem(sid);
        scm_die("fork");
    }
    if (pid == 0) {
        close(ready[0]);
        close(res[0]);
        struct sembuf op = { .sem_num = 0, .sem_op = -1, .sem_flg = 0 };
        scm_signal_byte(ready[1], 'R');
        errno = 0;
        int rc = semop(sid, &op, 1);
        struct sem_out out = {
            .ret = rc,
            .err = (rc == -1) ? errno : 0,
        };
        scm_write_all(res[1], &out, sizeof(out));
        _exit(0);
    }

    close(ready[1]);
    close(res[1]);
    if (!scm_wait_byte(ready[0], 5000)) {
        scm_reap_on_fail(pid);
        scm_cleanup_sem(sid);
        printf("ready_ok=0\n");
        return 1;
    }
    long allowed[1] = { SYS_semop };
    scm_wait_blocked(pid, pid, allowed, 1);

    int st = 0;
    kill(pid, SIGSTOP);
    pid_t w = scm_waitpid_retry(pid, &st, WUNTRACED);
    scm_print_wait_stop("stop", w, pid, st);
    scm_hold_stop_ms(SCM_STOP_HOLD_MS);
    kill(pid, SIGCONT);
    w = scm_waitpid_retry(pid, &st, WCONTINUED);
    scm_print_wait_cont("cont", w, pid, st);

    struct pollfd pfd = { .fd = res[0], .events = POLLIN, .revents = 0 };
    int early_return = (poll(&pfd, 1, SCM_EARLY_RET_PROBE_MS) > 0);
    if (!early_return) {
        struct sembuf up = { .sem_num = 0, .sem_op = 1, .sem_flg = 0 };
        semop(sid, &up, 1);
    }

    struct sem_out out;
    memset(&out, 0, sizeof(out));
    int ok = scm_read_all_timeout(res[0], &out, sizeof(out), 8000);
    if (!ok) {
        scm_reap_on_fail(pid);
        scm_cleanup_sem(sid);
        printf("result_ok=0\n");
        return 1;
    }
    w = scm_waitpid_retry(pid, &st, 0);
    scm_cleanup_sem(sid);
    scm_print_wait_exit(w, pid, st);
    printf("ret=%ld errno=%d early_return=%d\n", out.ret, out.err, early_return);
    return 0;
}
