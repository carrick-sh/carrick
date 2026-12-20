#include "scm_sleep_case.h"
int main(void) {
    struct scm_sleep_cfg cfg = {
        .use_clock_nanosleep = 1,
        .clk = CLOCK_MONOTONIC,
        .abs_time = 1,
        .req_ms = SCM_SLEEP_REQ_MS,
        .stop_ms = SCM_SLEEP_STOP_MS,
        .sigcont_mode = 2,
    };
    return scm_run_sleep_case(&cfg);
}
