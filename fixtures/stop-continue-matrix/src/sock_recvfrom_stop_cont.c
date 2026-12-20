#include "scm_common.h"

struct sock_out {
    long ret;
    int err;
    uint8_t byte;
};

int main(void) {
    scm_setup_parent();

    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0) {
        scm_die("socketpair");
    }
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
        close(sv[1]);
        close(ready[0]);
        close(res[0]);
        close(ack[1]);
        uint8_t byte = 0;
        scm_signal_byte(ready[1], 'R');
        struct scm_res r = scm_raw_syscall(SYS_recvfrom, sv[0], (long)&byte, 1, 0, 0, 0);
        close(sv[0]);
        struct sock_out out = { .ret = r.ret, .err = r.err, .byte = byte };
        scm_write_all(res[1], &out, sizeof(out));
        scm_child_wait_exit_gate(ack[0]);
        _exit(0);
    }

    close(sv[0]);
    close(ready[1]);
    close(res[1]);
    close(ack[0]);
    if (!scm_wait_byte(ready[0], 5000)) {
        scm_reap_on_fail(pid);
        printf("ready_ok=0\n");
        return 1;
    }

    long allowed[1] = { SYS_recvfrom };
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
        scm_require_blocked(pid, pid, allowed, 1, "wake_blocked_ok");
        uint8_t b = 'S';
        ssize_t sn = send(sv[1], &b, 1, 0);
        if (sn != 1) {
            scm_reap_on_fail(pid);
            scm_die("send");
        }
    }

    struct sock_out out;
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
    printf("ret=%ld errno=%d byte=%u early_return=%d\n",
           out.ret, out.err, (unsigned)out.byte, early_return);
    close(sv[1]);
    return 0;
}
