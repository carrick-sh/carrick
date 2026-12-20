#include "scm_futex_case.h"
int main(void) {
    struct scm_futex_cfg cfg = { .timeout_ms = 0, .stop_ms = SCM_STOP_HOLD_MS, .send_usr1_mode = 1 };
    return scm_run_futex_case(&cfg);
}
