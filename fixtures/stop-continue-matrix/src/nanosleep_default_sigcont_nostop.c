#include "scm_sleep_case.h"
int main(void) {
    struct scm_sleep_cfg cfg = {
        .req_ms = 1000,
        .no_stop_sigcont = 1,
    };
    return scm_run_sleep_case(&cfg);
}
