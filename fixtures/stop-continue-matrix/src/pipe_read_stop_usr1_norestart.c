#include "scm_pipe_case.h"
int main(void) {
    struct scm_pipe_cfg cfg = { .stop_sig = SIGSTOP, .send_usr1_mode = 1 };
    return scm_run_pipe_case(&cfg);
}
