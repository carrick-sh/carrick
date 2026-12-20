#include "scm_poll_case.h"
int main(void) {
    struct scm_poll_cfg cfg = {
        .kind = SCM_KIND_EPOLL_WAIT,
        .timeout_ms = 1000,
        .no_stop_sigcont = 1,
    };
    return scm_run_poll_case(&cfg);
}
