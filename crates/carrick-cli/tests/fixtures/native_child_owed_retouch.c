/* #3312: a live native child discards touched private pages (MADV_DONTNEED
 * leaves the range an owed return), touches part of the range again (new
 * frames inside the owed range), then edits the range (mprotect settles the
 * owed return) and exits with exit_group while a sibling thread still runs
 * (the child MM retires). The parent stays live and waits. Linux keeps the
 * new bytes and the discarded pages read zero.
 *
 * Exit status: 0 on success; 10+ a child stage failed (named with its errno
 * on stderr); 1 a parent stage. `nothread` as argv[1] skips the sibling.
 * Written against man pages only (madvise(2), mprotect(2), fork(2)).
 */
#define _GNU_SOURCE
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <errno.h>
#include <sys/wait.h>
#include <unistd.h>

#define PAGE 4096UL
#define PAGES 16UL
#define ROUNDS 8
#define CHILDREN 4

static volatile int stop;
static int with_sibling = 1;
static int child_maps = 1;

static int report_fd = -1;
static int dump_maps;

/* `maps`: copy /proc/self/maps to `fd` (diagnosis of #3408's placement). */
static void copy_maps(int fd, const char *who) {
    char buf[4096];
    int len = snprintf(buf, sizeof buf, "--- %s /proc/self/maps\n", who);
    if (len > 0)
        (void)!write(fd, buf, (size_t)len);
    FILE *maps = fopen("/proc/self/maps", "r");
    if (!maps)
        return;
    size_t got;
    while ((got = fread(buf, 1, sizeof buf, maps)) > 0)
        (void)!write(fd, buf, got);
    fclose(maps);
}

/* Name the failing stage and its errno, then exit with `code`. The line goes
 * to stderr with a raw write(2), and through a pipe to the parent, which
 * prints it: the child's own output may not reach the run's stderr. */
static int fail(int code, const char *stage, int error) {
    char line[160];
    char reason[64];
    const char *text = strerror_r(error, reason, sizeof reason);
    int len = snprintf(line, sizeof line, "child stage %s failed: errno %d (%s)\n", stage,
                       error, text);
    if (len > 0) {
        (void)!write(2, line, (size_t)len);
        if (report_fd >= 0)
            (void)!write(report_fd, line, (size_t)len);
    }
    if (dump_maps)
        copy_maps(2, "child");
    return code;
}
static volatile unsigned long spins;

static void *sibling(void *arg) {
    (void)arg;
    /* A live second thread of the child MM, on another CPU when one is free. */
    while (!stop) {
        spins++;
        if ((spins & 1023) == 0)
            (void)getpid();
    }
    return NULL;
}

static int child_rounds(void) {
    pthread_t thread;
    if (!child_maps)
        _exit(0);
    if (with_sibling) {
        int rc = pthread_create(&thread, NULL, sibling, NULL);
        if (rc != 0)
            return fail(10, "pthread_create", rc);
    }
    for (int round = 0; round < ROUNDS; round++) {
        unsigned char *map = mmap(NULL, PAGES * PAGE, PROT_READ | PROT_WRITE,
                                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (map == MAP_FAILED)
            return fail(11, "mmap", errno);
        for (unsigned long page = 0; page < PAGES; page++)
            map[page * PAGE] = (unsigned char)(0x40 + page);
        if (madvise(map, PAGES * PAGE, MADV_DONTNEED) != 0)
            return fail(12, "madvise", errno);
        /* Touch the first half again: new frames inside the owed range. */
        for (unsigned long page = 0; page < PAGES / 2; page++)
            map[page * PAGE] = (unsigned char)(0x80 + page);
        /* An edit of the owed range settles its return. */
        if (mprotect(map, PAGES * PAGE, PROT_READ | PROT_WRITE) != 0)
            return fail(13, "mprotect", errno);
        for (unsigned long page = 0; page < PAGES; page++) {
            unsigned char want = page < PAGES / 2 ? (unsigned char)(0x80 + page) : 0;
            if (map[page * PAGE] != want) {
                char line[96];
                int len = snprintf(line, sizeof line, "round %d page %lu reads %#x, want %#x\n",
                                   round, page, map[page * PAGE], want);
                if (len > 0 && report_fd >= 0)
                    (void)!write(report_fd, line, (size_t)len);
                return 14;
            }
        }
        if (munmap(map, PAGES * PAGE) != 0)
            return fail(15, "munmap", errno);
    }
    /* exit_group with the sibling still running: the child MM retires. */
    _exit(0);
}

int main(int argc, char **argv) {
    /* `nothread`: the same discard, retouch and settlement in a
     * single-threaded child. */
    if (argc > 1 && strcmp(argv[1], "nothread") == 0)
        with_sibling = 0;
    /* The same mode for a run that passes no arguments. */
#ifdef OWED_RETOUCH_NOTHREAD
    with_sibling = 0;
#endif
    /* `childnone`: the child exits at once, mapping nothing; its census is
     * the baseline a `nothread` census is compared against. */
    if (argc > 1 && strcmp(argv[1], "maps") == 0) {
        with_sibling = 0;
        dump_maps = 1;
        copy_maps(2, "parent");
    }
    if (argc > 1 && strcmp(argv[1], "childnone") == 0) {
        with_sibling = 0;
        child_maps = 0;
    }
    for (int child = 0; child < CHILDREN; child++) {
        int report[2];
        if (pipe(report) != 0)
            return 1;
        pid_t pid = fork();
        if (pid < 0)
            return 1;
        if (pid == 0) {
            close(report[0]);
            report_fd = report[1];
            _exit(child_rounds());
        }
        close(report[1]);
        char why[256];
        ssize_t got = read(report[0], why, sizeof why - 1);
        close(report[0]);
        if (got > 0) {
            why[got] = 0;
            printf("child %d: %s", child, why);
        }
        int status = 0;
        if (waitpid(pid, &status, 0) != pid)
            return 1;
        if (!WIFEXITED(status)) {
            printf("child %d signaled %d\n", child, WTERMSIG(status));
            return 1;
        }
        if (WEXITSTATUS(status) != 0) {
            printf("child %d exited %d\n", child, WEXITSTATUS(status));
            return 1;
        }
    }
    printf("owed retouch ok\n");
    return 0;
}
