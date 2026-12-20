#include "scm_poll_case.h"
int main(void) {
    struct scm_poll_cfg cfg = {
        .kind = SCM_KIND_EPOLL_WAIT,
        .timeout_ms = SCM_WAIT_TIMEOUT_MS,
        .stop_ms = SCM_STOP_HOLD_MS,
    };
    return scm_run_poll_case(&cfg);
}
