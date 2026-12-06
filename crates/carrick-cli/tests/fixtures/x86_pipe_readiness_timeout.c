// Readiness waits with a timeout over an in-zone pipe (#3668): the caller
// holds both ends of a fresh pipe and asks select, pselect6, poll and
// ppoll about the read end. Python's `select.select([r], [], [], 0.01)`
// is the first row. Every line is `name result ...`, where a failure
// prints as `-errno`; the native run is the oracle. The descriptors are
// dup2'd to fixed numbers so the oracle and a run name the same ones.
//
// Rows, each for select (x86_64 only), pselect6, poll (x86_64 only) and
// ppoll:
//   empty.*   nothing written, 10 ms timeout: 0, every set clear.
//   zero.*    nothing written, zero timeout: 0.
//   ready.*   one byte written: 1, the read end readable.
//   hup.*     the write end closed: 1 (select: readable; poll: POLLHUP).
//   bad.*     a descriptor that is not open: select -EBADF (-9), poll
//             POLLNVAL on that entry.
//   badbeside.* the closed descriptor beside the open pipe: still -EBADF.
#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/select.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#define RD 20
#define WR 21
#define CLOSED 23
#define HIGH_CLOSED 40

static long call(long ret) { return ret < 0 ? -errno : ret; }

static void sets(const char *name, long ret, int nfds, fd_set *r, fd_set *w) {
    printf("%s %ld r=", name, ret);
    for (int fd = 0; fd < nfds; fd++)
        if (ret >= 0 && FD_ISSET(fd, r)) printf("%d,", fd);
    printf(" w=");
    for (int fd = 0; fd < nfds; fd++)
        if (ret >= 0 && FD_ISSET(fd, w)) printf("%d,", fd);
    printf("\n");
}

static void fill(fd_set *r, fd_set *w, const int *reads, int nreads, const int *writes,
                 int nwrites) {
    FD_ZERO(r);
    FD_ZERO(w);
    for (int i = 0; i < nreads; i++) FD_SET(reads[i], r);
    for (int i = 0; i < nwrites; i++) FD_SET(writes[i], w);
}

static void selects(const char *row, int nfds, const int *reads, int nreads, const int *writes,
                    int nwrites, long ms) {
    char name[64];
    fd_set r, w;
#ifdef SYS_select
    fill(&r, &w, reads, nreads, writes, nwrites);
    struct timeval tv = {ms / 1000, (ms % 1000) * 1000L};
    long ret = call(syscall(SYS_select, nfds, &r, &w, NULL, &tv));
    snprintf(name, sizeof name, "%s.select", row);
    sets(name, ret, nfds, &r, &w);
#endif
    fill(&r, &w, reads, nreads, writes, nwrites);
    struct timespec ts = {ms / 1000, (ms % 1000) * 1000000L};
    long pret = call(syscall(SYS_pselect6, nfds, &r, &w, NULL, &ts, NULL));
    snprintf(name, sizeof name, "%s.pselect6", row);
    sets(name, pret, nfds, &r, &w);
}

static void entries(const char *name, long ret, const struct pollfd *fds, int n) {
    printf("%s %ld", name, ret);
    for (int i = 0; i < n; i++) printf(" %d:%#x", fds[i].fd, (unsigned)fds[i].revents);
    printf("\n");
}

static void polls(const char *row, const int *watch, int n, long ms) {
    char name[64];
    struct pollfd fds[4];
#ifdef SYS_poll
    for (int i = 0; i < n; i++) fds[i] = (struct pollfd){watch[i], POLLIN, 0};
    long ret = call(syscall(SYS_poll, fds, n, (int)ms));
    snprintf(name, sizeof name, "%s.poll", row);
    entries(name, ret, fds, n);
#endif
    for (int i = 0; i < n; i++) fds[i] = (struct pollfd){watch[i], POLLIN, 0};
    struct timespec ts = {ms / 1000, (ms % 1000) * 1000000L};
    long pret = call(syscall(SYS_ppoll, fds, n, &ts, NULL, 8));
    snprintf(name, sizeof name, "%s.ppoll", row);
    entries(name, pret, fds, n);
}

static void all(const char *row, long ms) {
    static const int rd[] = {RD};
    selects(row, RD + 1, rd, 1, NULL, 0, ms);
    polls(row, rd, 1, ms);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    int fds[2];
    printf("pipe %ld\n", call(syscall(SYS_pipe2, fds, 0)));
    close(HIGH_CLOSED);
    // Fresh pipe at fds 3 and 4 (compact table capacity 8) beside closed fd 40
    // with nfds = 41: select and pselect6 must return EBADF, both with zero
    // timeout and with a 10 ms timeout.
    int fresh_beside[] = {fds[0], HIGH_CLOSED};
    selects("freshbad", HIGH_CLOSED + 1, fresh_beside, 2, NULL, 0, 0);
    selects("freshbadtmo", HIGH_CLOSED + 1, fresh_beside, 2, NULL, 0, 10);
    printf("dup.rd %ld\n", call(syscall(SYS_dup3, fds[0], RD, 0)));
    printf("dup.wr %ld\n", call(syscall(SYS_dup3, fds[1], WR, 0)));
    close(fds[0]);
    close(fds[1]);
    close(CLOSED);

    all("empty", 10);

    // CPython's select.select([r], [], [], 0.01): all three sets present,
    // only the read set naming a descriptor (#3668's own call).
    {
        fd_set r, w, x;
        FD_ZERO(&r);
        FD_ZERO(&w);
        FD_ZERO(&x);
        FD_SET(RD, &r);
        struct timespec ts = {0, 10000000L};
        long ret = call(syscall(SYS_pselect6, RD + 1, &r, &w, &x, &ts, NULL));
        sets("python.pselect6", ret, RD + 1, &r, &w);
    }
    all("zero", 0);

    // The write end alone: an empty pipe is writable.
    static const int wr[] = {WR};
    selects("writable", WR + 1, NULL, 0, wr, 1, 10);

    char byte = 'x';
    printf("write %ld\n", call(syscall(SYS_write, WR, &byte, 1)));
    all("ready", 10);
    printf("read %ld\n", call(syscall(SYS_read, RD, &byte, 1)));
    all("drained", 10);

    // A descriptor that is not open: select refuses the whole call, poll
    // marks the entry. Alone, and beside the open pipe.
    static const int closed[] = {CLOSED}, beside[] = {RD, CLOSED};
    selects("bad", CLOSED + 1, closed, 1, NULL, 0, 10);
    polls("bad", closed, 1, 10);
    selects("badbeside", CLOSED + 1, beside, 2, NULL, 0, 10);
    polls("badbeside", beside, 2, 10);
    // Closed fd 40 above the 32-slot post-dup table capacity, beside RD.
    static const int high_beside[] = {RD, HIGH_CLOSED};
    selects("badhigh", HIGH_CLOSED + 1, high_beside, 2, NULL, 0, 10);
    polls("badhigh", high_beside, 2, 10);
    // The pipe is still usable after the refused calls.
    all("after", 0);

    printf("close.wr %ld\n", call(syscall(SYS_close, WR)));
    all("hup", 10);
    // The closed write end is now itself a bad descriptor.
    selects("closedend", WR + 1, wr, 1, NULL, 0, 0);
    return 0;
}
