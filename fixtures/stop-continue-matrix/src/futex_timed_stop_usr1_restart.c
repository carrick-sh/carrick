#include "scm_futex_case.h"
int main(void) {
    struct scm_futex_cfg cfg = {
        .timeout_ms = SCM_SLEEP_REQ_MS,
        .stop_ms = SCM_SLEEP_STOP_MS,
        .send_usr1_mode = 2,
        .expect_expiry = 1,
    };
    return scm_run_futex_case(&cfg);
}
