/*
 * Shared helpers for SysV IPC (msgrcv, msgsnd, semop) stop/continue rows.
 */
#ifndef SCM_SYSV_CASE_H
#define SCM_SYSV_CASE_H

#include "scm_common.h"

struct scm_msgbuf {
    long mtype;
    char mtext[16];
};

static volatile sig_atomic_t scm_sysv_usr1_hits = 0;

__attribute__((unused)) static void scm_sysv_on_usr1(int sig) {
    (void)sig;
    scm_sysv_usr1_hits++;
}

static inline int scm_fill_msgq(int qid) {
    struct msqid_ds ds;
    memset(&ds, 0, sizeof(ds));
    if (msgctl(qid, IPC_STAT, &ds) != 0) {
        return -1;
    }
    /* Shrink queue capacity unprivileged so filling takes a single message. */
    ds.msg_qbytes = 16;
    if (msgctl(qid, IPC_SET, &ds) != 0) {
        return -1;
    }
    struct scm_msgbuf m = { .mtype = 1, .mtext = "fill" };
    int count = 0;
    while (count < 4096) {
        if (msgsnd(qid, &m, sizeof(m.mtext), IPC_NOWAIT) == 0) {
            count++;
            continue;
        }
        if (errno == EAGAIN) {
            return count;
        }
        return -1;
    }
    return -1;
}

#endif /* SCM_SYSV_CASE_H */
