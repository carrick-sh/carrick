#include "scm_common.h"

static volatile sig_atomic_t chld_count = 0;
static volatile sig_atomic_t chld_codes[8];

static void on_sigchld(int sig, siginfo_t *info, void *ucontext) {
    (void)sig;
    (void)ucontext;
    int idx = (int)chld_count;
    if (idx < 8 && info != NULL) {
        chld_codes[idx] = info->si_code;
    }
    chld_count++;
}

int main(void) {
    scm_setup_parent();
    if (scm_install_siginfo(SIGCHLD, on_sigchld, 0) != 0) {
        scm_die("sigaction SIGCHLD");
    }

    int ready[2], go[2];
    scm_make_pipe(ready);
    scm_make_pipe(go);

    pid_t pid = fork();
    if (pid < 0) {
        scm_die("fork");
    }
    if (pid != 0) {
        scm_active_child = pid;
    }
    if (pid == 0) {
        close(ready[0]);
        close(go[1]);
        uint8_t b = 0;
        scm_signal_byte(ready[1], 'R');
        ssize_t n = read(go[0], &b, 1);
        (void)n;
        _exit(0);
    }

    close(ready[1]);
    close(go[0]);
    if (!scm_wait_byte(ready[0], 5000)) {
        scm_reap_on_fail(pid);
        printf("ready_ok=0\n");
        return 1;
    }
    long allowed[1] = { SYS_read };
    scm_require_blocked(pid, pid, allowed, 1, "blocked_ok");

    int st = 0;
    kill(pid, SIGSTOP);
    pid_t w = scm_waitpid_retry(pid, &st, WUNTRACED);
    scm_print_wait_stop("stop", w, pid, st);
    scm_hold_stop_ms(SCM_STOP_HOLD_MS);
    int chld_after_stop = (int)chld_count;

    kill(pid, SIGCONT);
    w = scm_waitpid_retry(pid, &st, WCONTINUED);
    scm_print_wait_cont("cont", w, pid, st);
    scm_hold_stop_ms(100);
    int chld_after_cont = (int)chld_count;

    scm_require_blocked(pid, pid, allowed, 1, "wake_blocked_ok");
    scm_signal_byte(go[1], 'G');
    w = scm_waitpid_retry(pid, &st, 0);
    scm_print_wait_exit(w, pid, st);
    scm_hold_stop_ms(100);
    int chld_after_exit = (int)chld_count;

    printf("chld_after_stop=%d chld_after_cont=%d chld_after_exit=%d\n",
           chld_after_stop, chld_after_cont, chld_after_exit);
    printf("codes=%d,%d,%d\n",
           (int)chld_codes[0], (int)chld_codes[1], (int)chld_codes[2]);
    printf("stop_is_cld_stopped=%d cont_is_cld_continued=%d exit_is_cld_exited=%d\n",
           chld_codes[0] == CLD_STOPPED,
           chld_codes[1] == CLD_CONTINUED,
           chld_codes[2] == CLD_EXITED);
    close(go[1]);
    return 0;
}
