#include "scm_futex_case.h"
int main(void) {
    struct scm_futex_cfg cfg = {
        .timeout_ms = SCM_FUTEX_PAST_REQ_MS,
        .stop_ms = SCM_FUTEX_PAST_STOP_MS,
        .expect_expiry = 1,
        .use_wait_bitset = 1,
    };
    return scm_run_futex_case(&cfg);
}
