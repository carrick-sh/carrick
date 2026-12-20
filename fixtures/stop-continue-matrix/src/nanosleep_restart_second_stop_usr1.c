#include "scm_sleep_case.h"
int main(void) {
    struct scm_sleep_cfg cfg = {
        .req_ms = SCM_DOUBLE_REQ_MS,
        .stop_ms = SCM_DOUBLE_STOP_MS,
        .double_stop = 1,
        .double_stop_usr1 = 1,
    };
    return scm_run_sleep_case(&cfg);
}
