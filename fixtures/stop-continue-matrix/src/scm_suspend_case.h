/*
 * Shared signal tracking helpers for rt_sigsuspend / pause matrix rows.
 */
#ifndef SCM_SUSPEND_CASE_H
#define SCM_SUSPEND_CASE_H

#include "scm_common.h"

static volatile sig_atomic_t scm_susp_hits = 0;
static volatile sig_atomic_t scm_susp_first = 0;
static volatile sig_atomic_t scm_susp_last = 0;

static void scm_susp_handler(int sig) {
    if (scm_susp_first == 0) {
        scm_susp_first = sig;
    }
    scm_susp_last = sig;
    scm_susp_hits++;
}

#endif /* SCM_SUSPEND_CASE_H */
