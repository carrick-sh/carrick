#include "scm_sleep_case.h"
int main(void) {
    struct scm_sleep_cfg cfg = {
        .req_ms = SCM_SLEEP_REQ_MS,
        .stop_ms = SCM_SLEEP_STOP_MS,
        .send_usr1_stopped = 1,
    };
    return scm_run_sleep_case(&cfg);
}
