#include "scm_poll_case.h"
int main(void) {
    struct scm_poll_cfg cfg = {
        .kind = SCM_KIND_PSELECT6,
        .timeout_ms = SCM_TIMEOUT_RET_REQ_MS,
        .stop_ms = SCM_TIMEOUT_RET_STOP_MS,
        .timeout_retention = 1,
        .data_after_cont_ms = SCM_TIMEOUT_RET_DATA_MS,
    };
    return scm_run_poll_case(&cfg);
}
