#include "scm_common.h"

struct mt_tid_msg {
    int role; /* 0 = pipe read, 1 = futex wait, 2 = nanosleep */
    pid_t tid;
};

struct mt_out {
    long pipe_ret;
    int pipe_err;
    uint8_t pipe_byte;
    long futex_ret;
    int futex_err;
    long sleep_ret;
    int sleep_err;
    int sleep_elapsed_ge_req;
    int sleep_deadline_not_reset;
};

static int mt_tid_fd = -1;
static int mt_data_fd = -1;
static int *mt_futex_word = NULL;
static int64_t mt_sleep_start_ns = 0;
static struct scm_res mt_futex_res;
static struct scm_res mt_sleep_res;
static int64_t mt_sleep_end_ns = 0;

static void *mt_futex_thread(void *arg) {
    (void)arg;
    struct mt_tid_msg msg = { .role = 1, .tid = (pid_t)syscall(SYS_gettid) };
    scm_write_all(mt_tid_fd, &msg, sizeof(msg));
    mt_futex_res = scm_futex_wait_res(mt_futex_word, 0, NULL, 0);
    return NULL;
}

static void *mt_sleep_thread(void *arg) {
    (void)arg;
    struct timespec req = scm_ms_to_ts(SCM_SLEEP_REQ_MS);
    struct timespec rem = { .tv_sec = 0, .tv_nsec = 0 };
    mt_sleep_start_ns = scm_now_ns();
    struct mt_tid_msg msg = { .role = 2, .tid = (pid_t)syscall(SYS_gettid) };
    scm_write_all(mt_tid_fd, &msg, sizeof(msg));
    mt_sleep_res = scm_raw_syscall(SYS_nanosleep, (long)&req, (long)&rem, 0, 0, 0, 0);
    mt_sleep_end_ns = scm_now_ns();
    return NULL;
}

int main(void) {
    scm_setup_parent();

    int *fword = (int *)mmap(
        NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (fword == MAP_FAILED) {
        scm_die("mmap");
    }
    __atomic_store_n(fword, 0, __ATOMIC_SEQ_CST);

    int tid_pipe[2], data_pipe[2], res_pipe[2];
    scm_make_pipe(tid_pipe);
    scm_make_pipe(data_pipe);
    scm_make_pipe(res_pipe);

    pid_t pid = fork();
    if (pid < 0) {
        scm_die("fork");
    }
    if (pid == 0) {
        close(tid_pipe[0]);
        close(data_pipe[1]);
        close(res_pipe[0]);
        mt_tid_fd = tid_pipe[1];
        mt_data_fd = data_pipe[0];
        mt_futex_word = fword;

        pthread_t t_futex, t_sleep;
        if (pthread_create(&t_futex, NULL, mt_futex_thread, NULL) != 0 ||
            pthread_create(&t_sleep, NULL, mt_sleep_thread, NULL) != 0) {
            scm_die("pthread_create");
        }

        uint8_t byte = 0;
        struct mt_tid_msg msg = { .role = 0, .tid = (pid_t)syscall(SYS_gettid) };
        scm_write_all(mt_tid_fd, &msg, sizeof(msg));
        struct scm_res pipe_res = scm_raw_syscall(SYS_read, mt_data_fd, (long)&byte, 1, 0, 0, 0);

        pthread_join(t_futex, NULL);
        pthread_join(t_sleep, NULL);

        int64_t sleep_elapsed_ms = (mt_sleep_end_ns - mt_sleep_start_ns) / 1000000LL;
        struct mt_out out = {
            .pipe_ret = pipe_res.ret,
            .pipe_err = pipe_res.err,
            .pipe_byte = byte,
            .futex_ret = mt_futex_res.ret,
            .futex_err = mt_futex_res.err,
            .sleep_ret = mt_sleep_res.ret,
            .sleep_err = mt_sleep_res.err,
            .sleep_elapsed_ge_req = (sleep_elapsed_ms >= SCM_SLEEP_REQ_MS - 50),
            .sleep_deadline_not_reset = (sleep_elapsed_ms < SCM_SLEEP_REQ_MS + SCM_SLEEP_STOP_MS - 250),
        };
        scm_write_all(res_pipe[1], &out, sizeof(out));
        _exit(0);
    }

    close(tid_pipe[1]);
    close(data_pipe[0]);
    close(res_pipe[1]);

    pid_t tids[3] = {0, 0, 0};
    for (int i = 0; i < 3; i++) {
        struct mt_tid_msg msg;
        if (!scm_read_all_timeout(tid_pipe[0], &msg, sizeof(msg), 5000) ||
            msg.role < 0 || msg.role >= 3) {
            scm_reap_on_fail(pid);
            printf("ready_ok=0\n");
            return 1;
        }
        tids[msg.role] = msg.tid;
    }

    long r_pipe[1] = { SYS_read };
    long r_futex[1] = { SYS_futex };
    long r_sleep[1] = { SYS_nanosleep };
    scm_wait_blocked(pid, tids[0], r_pipe, 1);
    scm_wait_blocked(pid, tids[1], r_futex, 1);
    scm_wait_blocked(pid, tids[2], r_sleep, 1);

    int st = 0;
    if (kill(pid, SIGSTOP) != 0) {
        scm_reap_on_fail(pid);
        scm_die("kill SIGSTOP");
    }
    pid_t w = scm_waitpid_retry(pid, &st, WUNTRACED);
    scm_print_wait_stop("stop", w, pid, st);

    int st2 = 0;
    pid_t extra_stop = scm_waitpid_retry(pid, &st2, WUNTRACED | WNOHANG);
    int all_stopped_state = 1;
    for (int i = 0; i < 3; i++) {
        if (!scm_wait_proc_state(pid, tids[i], 'T')) {
            all_stopped_state = 0;
        }
    }

    scm_hold_stop_ms(SCM_SLEEP_STOP_MS);

    if (kill(pid, SIGCONT) != 0) {
        scm_reap_on_fail(pid);
        scm_die("kill SIGCONT");
    }
    st = 0;
    w = scm_waitpid_retry(pid, &st, WCONTINUED);
    scm_print_wait_cont("cont", w, pid, st);

    int st3 = 0;
    pid_t extra_cont = scm_waitpid_retry(pid, &st3, WCONTINUED | WNOHANG);

    struct pollfd pfd = { .fd = res_pipe[0], .events = POLLIN, .revents = 0 };
    int early_return = (poll(&pfd, 1, SCM_EARLY_RET_PROBE_MS) > 0);
    if (!early_return) {
        scm_signal_byte(data_pipe[1], 'M');
        __atomic_store_n(fword, 1, __ATOMIC_SEQ_CST);
        scm_futex_wake(fword, 1, 0);
    }

    struct mt_out out;
    memset(&out, 0, sizeof(out));
    if (!scm_read_all_timeout(res_pipe[0], &out, sizeof(out), 8000)) {
        scm_reap_on_fail(pid);
        printf("result_ok=0\n");
        return 1;
    }
    w = scm_waitpid_retry(pid, &st, 0);
    scm_print_wait_exit(w, pid, st);
    printf("extra_stop=%d extra_cont=%d all_threads_stopped=%d early_return=%d\n",
           extra_stop != 0, extra_cont != 0, all_stopped_state, early_return);
    printf("pipe_ret=%ld pipe_errno=%d pipe_byte=%u\n",
           out.pipe_ret, out.pipe_err, (unsigned)out.pipe_byte);
    printf("futex_ret=%ld futex_errno=%d\n", out.futex_ret, out.futex_err);
    printf("sleep_ret=%ld sleep_errno=%d sleep_elapsed_ge_req=%d sleep_deadline_not_reset=%d\n",
           out.sleep_ret, out.sleep_err, out.sleep_elapsed_ge_req, out.sleep_deadline_not_reset);
    munmap(fword, 4096);
    close(data_pipe[1]);
    return 0;
}
