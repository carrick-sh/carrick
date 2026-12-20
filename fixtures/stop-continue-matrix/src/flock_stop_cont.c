#include "scm_common.h"

#include <sys/file.h>

struct lock_out {
    long ret;
    int err;
};

int main(void) {
    scm_setup_parent();

    char path[] = "/tmp/scm-flock-XXXXXX";
    int pfd_lock = mkstemp(path);
    if (pfd_lock < 0) {
        scm_die("mkstemp");
    }
    if (flock(pfd_lock, LOCK_EX) != 0) {
        close(pfd_lock);
        unlink(path);
        scm_die("parent flock LOCK_EX");
    }

    int ready[2], res[2], ack[2];
    scm_make_pipe(ready);
    scm_make_pipe(res);
    scm_make_pipe(ack);

    pid_t pid = fork();
    if (pid < 0) {
        close(pfd_lock);
        unlink(path);
        scm_die("fork");
    }
    if (pid != 0) {
        scm_active_child = pid;
    }
    if (pid == 0) {
        close(pfd_lock);
        close(ready[0]);
        close(res[0]);
        close(ack[1]);
        /* Independent open file description is required for flock() contention. */
        int cfd = open(path, O_RDWR | O_CLOEXEC);
        if (cfd < 0) {
            scm_die("child open");
        }
        scm_signal_byte(ready[1], 'R');
        struct scm_res r = scm_raw_syscall(SYS_flock, cfd, LOCK_EX, 0, 0, 0, 0);
        close(cfd);
        struct lock_out out = { .ret = r.ret, .err = r.err };
        scm_write_all(res[1], &out, sizeof(out));
        scm_child_wait_exit_gate(ack[0]);
        _exit(0);
    }

    close(ready[1]);
    close(res[1]);
    close(ack[0]);
    if (!scm_wait_byte(ready[0], 5000)) {
        scm_reap_on_fail(pid);
        close(pfd_lock);
        unlink(path);
        printf("ready_ok=0\n");
        return 1;
    }

    long allowed[1] = { SYS_flock };
    if (!scm_wait_blocked(pid, pid, allowed, 1)) {
        close(pfd_lock);
        unlink(path);
        scm_exit_precondition(pid, "blocked_ok");
    }
    printf("blocked_ok=1\n");
    fflush(stdout);

    int st = 0;
    if (kill(pid, SIGSTOP) != 0) {
        scm_reap_on_fail(pid);
        close(pfd_lock);
        unlink(path);
        scm_die("kill SIGSTOP");
    }
    pid_t w = scm_waitpid_retry(pid, &st, WUNTRACED);
    scm_print_wait_stop("stop", w, pid, st);

    scm_hold_stop_ms(SCM_STOP_HOLD_MS);

    if (kill(pid, SIGCONT) != 0) {
        scm_reap_on_fail(pid);
        close(pfd_lock);
        unlink(path);
        scm_die("kill SIGCONT");
    }
    st = 0;
    w = scm_waitpid_retry(pid, &st, WCONTINUED);
    scm_print_wait_cont("cont", w, pid, st);

    struct pollfd pfd = { .fd = res[0], .events = POLLIN, .revents = 0 };
    int early_return = (poll(&pfd, 1, SCM_EARLY_RET_PROBE_MS) > 0);
    if (!early_return) {
        if (!scm_wait_blocked(pid, pid, allowed, 1)) {
            close(pfd_lock);
            unlink(path);
            scm_exit_precondition(pid, "wake_blocked_ok");
        }
        printf("wake_blocked_ok=1\n");
        fflush(stdout);
        if (flock(pfd_lock, LOCK_UN) != 0) {
            scm_reap_on_fail(pid);
            close(pfd_lock);
            unlink(path);
            scm_die("parent flock LOCK_UN");
        }
    }

    struct lock_out out;
    memset(&out, 0, sizeof(out));
    if (!scm_read_all_timeout(res[0], &out, sizeof(out), 8000)) {
        scm_reap_on_fail(pid);
        close(pfd_lock);
        unlink(path);
        printf("result_ok=0\n");
        return 1;
    }

    close(ack[1]);
    st = 0;
    w = scm_waitpid_retry(pid, &st, 0);
    close(pfd_lock);
    unlink(path);
    scm_print_wait_exit(w, pid, st);
    printf("ret=%ld errno=%d early_return=%d\n", out.ret, out.err, early_return);
    return 0;
}
