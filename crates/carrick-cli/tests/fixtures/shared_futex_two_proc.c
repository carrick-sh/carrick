/*
 * Two-process non-private (MAP_SHARED) futex conformance witness (#4275).
 *
 * Portable across x86_64 and aarch64. Exercises:
 *   1. MAP_SHARED | MAP_ANONYMOUS wait/wake in both directions (child waits /
 *      parent wakes, parent waits / child wakes).
 *   2. MAP_SHARED regular file mapping at DIFFERENT virtual addresses and
 *      DIFFERENT mapping offsets (same file offset) in both directions.
 *   3. Different file/page offset wake must not wake the waiter (ETIMEDOUT).
 *   4. Different backing object mapped at the SAME virtual address must not
 *      wake the waiter (ETIMEDOUT).
 *   5. FUTEX_WAIT_PRIVATE vs non-private FUTEX_WAKE (and vice versa) on the
 *      same MAP_SHARED page must stay disjoint (ETIMEDOUT).
 *   6. Relative FUTEX_WAIT timeout returns ETIMEDOUT.
 *   7. FUTEX_WAIT_BITSET absolute CLOCK_MONOTONIC: past expiry returns
 *      ETIMEDOUT, non-matching bitset does not wake, matching bitset wakes.
 *   8. FUTEX_WAIT_BITSET | FUTEX_CLOCK_REALTIME absolute CLOCK_REALTIME: past
 *      expiry returns ETIMEDOUT, non-matching bitset does not wake, matching
 *      bitset wakes.
 *
 * Synchronization uses pipes and FUTEX_WAKE probes without mutating the futex
 * word (so a late waiter still observes *word == 0 and returns 0, never
 * EAGAIN). No sleeps are used for ordering.
 *
 * Exits 7 when every check passes.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/futex.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define PAGE_SIZE_BYTES 4096UL
#define WORD_OFF 64UL

struct raw_res {
    long ret;
    int err;
};

static struct raw_res sys_futex(volatile int *addr, int op, int val,
                                const struct timespec *ts, volatile int *addr2,
                                int val3) {
    errno = 0;
    long r = syscall(SYS_futex, addr, op, val, ts, addr2, val3);
    struct raw_res out = { .ret = r, .err = (r < 0) ? errno : 0 };
    return out;
}

static int64_t now_ns(clockid_t clk) {
    struct timespec ts;
    if (clock_gettime(clk, &ts) != 0) {
        perror("clock_gettime");
        _exit(90);
    }
    return (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
}

static struct timespec ns_to_ts(int64_t ns) {
    struct timespec ts;
    ts.tv_sec = ns / 1000000000LL;
    ts.tv_nsec = ns % 1000000000LL;
    return ts;
}

static void write_byte(int fd, char b) {
    ssize_t n;
    do {
        n = write(fd, &b, 1);
    } while (n < 0 && errno == EINTR);
    if (n != 1) {
        perror("write_byte");
        _exit(90);
    }
}

static void read_byte(int fd) {
    char b = 0;
    ssize_t n;
    do {
        n = read(fd, &b, 1);
    } while (n < 0 && errno == EINTR);
    if (n != 1) {
        perror("read_byte");
        _exit(90);
    }
}

static void write_all(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, p + off, len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            perror("write_all");
            _exit(90);
        }
        off += (size_t)n;
    }
}

static void read_all(int fd, void *buf, size_t len) {
    uint8_t *p = (uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        ssize_t n = read(fd, p + off, len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            perror("read_all");
            _exit(90);
        }
        if (n == 0) {
            fprintf(stderr, "short read on result pipe\n");
            _exit(90);
        }
        off += (size_t)n;
    }
}

static void wait_child_ok(pid_t pid, const char *name) {
    int st = 0;
    pid_t w;
    do {
        w = waitpid(pid, &st, 0);
    } while (w < 0 && errno == EINTR);
    if (w != pid || !WIFEXITED(st) || WEXITSTATUS(st) != 0) {
        printf("%s_child_ok=0 status=0x%x\n", name, st);
        fflush(stdout);
        exit(1);
    }
}

/* Probe FUTEX_WAKE without changing *word until one waiter wakes or deadline. */
static struct raw_res wake_until_one(volatile int *word, int op, int bitset,
                                     int64_t budget_ms) {
    int64_t deadline = now_ns(CLOCK_MONOTONIC) + budget_ms * 1000000LL;
    struct raw_res last = { .ret = 0, .err = 0 };
    while (now_ns(CLOCK_MONOTONIC) < deadline) {
        last = sys_futex(word, op, 1, NULL, NULL, bitset);
        if (last.ret != 0 || last.err != 0) {
            return last;
        }
        sched_yield();
    }
    return last;
}

static int test_child_waits_parent_wakes(const char *name,
                                         volatile int *parent_word,
                                         volatile int *child_word,
                                         int wait_op, int wake_op,
                                         int wait_bitset, int wake_bitset,
                                         clockid_t clk, int abs_timeout,
                                         int check_wrong_bitset,
                                         int wrong_bitset) {
    int ready[2], res[2];
    if (pipe(ready) != 0 || pipe(res) != 0) {
        perror("pipe");
        return 0;
    }
    __atomic_store_n(parent_word, 0, __ATOMIC_SEQ_CST);
    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        return 0;
    }
    if (pid == 0) {
        close(ready[0]);
        close(res[0]);
        struct timespec ts = abs_timeout
            ? ns_to_ts(now_ns(clk) + 3000000000LL)
            : ns_to_ts(3000000000LL);
        write_byte(ready[1], 'R');
        struct raw_res r = sys_futex(child_word, wait_op, 0, &ts, NULL, wait_bitset);
        write_all(res[1], &r, sizeof(r));
        _exit(0);
    }
    close(ready[1]);
    close(res[1]);
    read_byte(ready[0]);
    int wrong_ok = 1;
    if (check_wrong_bitset) {
        struct raw_res bad = sys_futex(parent_word, wake_op, 1, NULL, NULL, wrong_bitset);
        wrong_ok = (bad.ret == 0 && bad.err == 0);
    }
    struct raw_res kr = wake_until_one(parent_word, wake_op, wake_bitset, 2500);
    struct raw_res wr = { .ret = -1, .err = -1 };
    read_all(res[0], &wr, sizeof(wr));
    wait_child_ok(pid, name);
    close(ready[0]);
    close(res[0]);
    int ok = wrong_ok && wr.ret == 0 && wr.err == 0 && kr.ret == 1 && kr.err == 0;
    printf("%s=%d wait_ret=%ld wait_err=%d wake_ret=%ld wake_err=%d wrong_ok=%d\n",
           name, ok, wr.ret, wr.err, kr.ret, kr.err, wrong_ok);
    return ok;
}

static int test_parent_waits_child_wakes(const char *name,
                                         volatile int *parent_word,
                                         volatile int *child_word,
                                         int wait_op, int wake_op,
                                         int wait_bitset, int wake_bitset) {
    int ready[2], res[2];
    if (pipe(ready) != 0 || pipe(res) != 0) {
        perror("pipe");
        return 0;
    }
    __atomic_store_n(parent_word, 0, __ATOMIC_SEQ_CST);
    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        return 0;
    }
    if (pid == 0) {
        close(ready[1]);
        close(res[0]);
        read_byte(ready[0]);
        struct raw_res kr = wake_until_one(child_word, wake_op, wake_bitset, 2500);
        write_all(res[1], &kr, sizeof(kr));
        _exit(0);
    }
    close(ready[0]);
    close(res[1]);
    struct timespec ts = ns_to_ts(3000000000LL);
    write_byte(ready[1], 'R');
    struct raw_res wr = sys_futex(parent_word, wait_op, 0, &ts, NULL, wait_bitset);
    struct raw_res kr = { .ret = -1, .err = -1 };
    read_all(res[0], &kr, sizeof(kr));
    wait_child_ok(pid, name);
    close(ready[1]);
    close(res[0]);
    int ok = wr.ret == 0 && wr.err == 0 && kr.ret == 1 && kr.err == 0;
    printf("%s=%d wait_ret=%ld wait_err=%d wake_ret=%ld wake_err=%d\n",
           name, ok, wr.ret, wr.err, kr.ret, kr.err);
    return ok;
}

/* Negative case: parent repeatedly wakes parent_word while child waits 150ms. */
static int test_no_wake_case(const char *name, volatile int *parent_word,
                             volatile int *child_word, int wait_op,
                             int wake_op, int wait_bitset, int wake_bitset) {
    int ready[2], done[2];
    if (pipe(ready) != 0 || pipe(done) != 0) {
        perror("pipe");
        return 0;
    }
    int fl = fcntl(done[0], F_GETFL, 0);
    if (fl < 0 || fcntl(done[0], F_SETFL, fl | O_NONBLOCK) != 0) {
        perror("fcntl");
        return 0;
    }
    __atomic_store_n(parent_word, 0, __ATOMIC_SEQ_CST);
    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        return 0;
    }
    if (pid == 0) {
        close(ready[0]);
        close(done[0]);
        struct timespec ts = ns_to_ts(150000000LL);
        write_byte(ready[1], 'R');
        struct raw_res wr = sys_futex(child_word, wait_op, 0, &ts, NULL, wait_bitset);
        write_all(done[1], &wr, sizeof(wr));
        _exit(0);
    }
    close(ready[1]);
    close(done[1]);
    read_byte(ready[0]);
    int64_t total_woken = 0;
    int wake_err = 0;
    int64_t deadline = now_ns(CLOCK_MONOTONIC) + 3000000000LL;
    struct raw_res wr = { .ret = -1, .err = -1 };
    int got = 0;
    while (now_ns(CLOCK_MONOTONIC) < deadline) {
        struct raw_res kr = sys_futex(parent_word, wake_op, 1, NULL, NULL, wake_bitset);
        if (kr.ret > 0) total_woken += kr.ret;
        if (kr.err != 0) wake_err = kr.err;
        uint8_t first = 0;
        ssize_t n = read(done[0], &first, 1);
        if (n == 1) {
            uint8_t *p = (uint8_t *)&wr;
            p[0] = first;
            (void)fcntl(done[0], F_SETFL, fl);
            read_all(done[0], p + 1, sizeof(wr) - 1);
            got = 1;
            break;
        }
        sched_yield();
    }
    wait_child_ok(pid, name);
    close(ready[0]);
    close(done[0]);
    int ok = got && wr.ret == -1 && wr.err == ETIMEDOUT && total_woken == 0 && wake_err == 0;
    printf("%s=%d wait_ret=%ld wait_err=%d total_woken=%lld wake_err=%d\n",
           name, ok, wr.ret, wr.err, (long long)total_woken, wake_err);
    return ok;
}

static int test_file_diff_va(const char *path, int child_waits) {
    const char *name = child_waits
        ? "file_diff_va_child_wait_parent_wake"
        : "file_diff_va_parent_wait_child_wake";
    int fd = open(path, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0 || ftruncate(fd, 2 * (off_t)PAGE_SIZE_BYTES) != 0) {
        printf("%s=0 setup_errno=%d\n", name, errno);
        if (fd >= 0) close(fd);
        return 0;
    }
    /* Parent maps file offset 0x1000 (1 page). Word is at file offset 0x1040. */
    uint8_t *map_a = (uint8_t *)mmap(NULL, PAGE_SIZE_BYTES, PROT_READ | PROT_WRITE,
                                     MAP_SHARED, fd, (off_t)PAGE_SIZE_BYTES);
    if (map_a == MAP_FAILED) {
        perror("mmap map_a");
        close(fd);
        return 0;
    }
    volatile int *word_a = (volatile int *)(map_a + WORD_OFF);
    __atomic_store_n(word_a, 0, __ATOMIC_SEQ_CST);
    close(fd);

    int ready[2], res[2];
    if (pipe(ready) != 0 || pipe(res) != 0) {
        perror("pipe");
        munmap(map_a, PAGE_SIZE_BYTES);
        return 0;
    }
    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        munmap(map_a, PAGE_SIZE_BYTES);
        return 0;
    }
    if (pid == 0) {
        close(ready[child_waits ? 0 : 1]);
        close(res[0]);
        /* Unmap inherited mapping and reopen + map at offset 0 so word_b
         * lives at a different VA and different mapping offset than word_a. */
        munmap(map_a, PAGE_SIZE_BYTES);
        void *guard = mmap(NULL, PAGE_SIZE_BYTES, PROT_READ,
                           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        int cfd = open(path, O_RDWR | O_CLOEXEC);
        if (cfd < 0) {
            perror("child reopen");
            _exit(90);
        }
        uint8_t *map_b = (uint8_t *)mmap(NULL, 2 * PAGE_SIZE_BYTES,
                                         PROT_READ | PROT_WRITE, MAP_SHARED, cfd, 0);
        close(cfd);
        if (map_b == MAP_FAILED) {
            perror("child mmap");
            _exit(90);
        }
        volatile int *word_b = (volatile int *)(map_b + PAGE_SIZE_BYTES + WORD_OFF);
        if ((uintptr_t)word_b == (uintptr_t)word_a) {
            fprintf(stderr, "word_b unexpectedly equaled word_a (%p)\n", (const void *)word_b);
            _exit(93);
        }
        (void)guard;
        struct raw_res r;
        if (child_waits) {
            struct timespec ts = ns_to_ts(3000000000LL);
            write_byte(ready[1], 'R');
            r = sys_futex(word_b, FUTEX_WAIT, 0, &ts, NULL, 0);
        } else {
            read_byte(ready[0]);
            r = wake_until_one(word_b, FUTEX_WAKE, 0, 2500);
        }
        write_all(res[1], &r, sizeof(r));
        _exit(0);
    }
    close(ready[child_waits ? 1 : 0]);
    close(res[1]);
    struct raw_res wr, kr;
    if (child_waits) {
        read_byte(ready[0]);
        kr = wake_until_one(word_a, FUTEX_WAKE, 0, 2500);
        read_all(res[0], &wr, sizeof(wr));
    } else {
        struct timespec ts = ns_to_ts(3000000000LL);
        write_byte(ready[1], 'R');
        wr = sys_futex(word_a, FUTEX_WAIT, 0, &ts, NULL, 0);
        read_all(res[0], &kr, sizeof(kr));
    }
    wait_child_ok(pid, name);
    close(ready[child_waits ? 0 : 1]);
    close(res[0]);
    munmap(map_a, PAGE_SIZE_BYTES);
    int ok = wr.ret == 0 && wr.err == 0 && kr.ret == 1 && kr.err == 0;
    printf("%s=%d wait_ret=%ld wait_err=%d wake_ret=%ld wake_err=%d\n",
           name, ok, wr.ret, wr.err, kr.ret, kr.err);
    return ok;
}

static int test_diff_object_same_va(const char *path_a, const char *path_b) {
    int fda = open(path_a, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    int fdb = open(path_b, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fda < 0 || fdb < 0 || ftruncate(fda, PAGE_SIZE_BYTES) != 0 ||
        ftruncate(fdb, PAGE_SIZE_BYTES) != 0) {
        printf("diff_object_same_va_no_wake=0 setup_errno=%d\n", errno);
        if (fda >= 0) close(fda);
        if (fdb >= 0) close(fdb);
        return 0;
    }
    uint8_t *map_a = (uint8_t *)mmap(NULL, PAGE_SIZE_BYTES, PROT_READ | PROT_WRITE,
                                     MAP_SHARED, fda, 0);
    close(fda);
    if (map_a == MAP_FAILED) {
        perror("mmap a");
        close(fdb);
        return 0;
    }
    volatile int *word = (volatile int *)(map_a + WORD_OFF);
    __atomic_store_n(word, 0, __ATOMIC_SEQ_CST);

    int ready[2], done[2];
    if (pipe(ready) != 0 || pipe(done) != 0) {
        perror("pipe");
        close(fdb);
        munmap(map_a, PAGE_SIZE_BYTES);
        return 0;
    }
    int fl = fcntl(done[0], F_GETFL, 0);
    if (fl < 0 || fcntl(done[0], F_SETFL, fl | O_NONBLOCK) != 0) {
        perror("fcntl");
        close(fdb);
        munmap(map_a, PAGE_SIZE_BYTES);
        return 0;
    }
    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        close(fdb);
        munmap(map_a, PAGE_SIZE_BYTES);
        return 0;
    }
    if (pid == 0) {
        close(ready[0]);
        close(done[0]);
        void *map_b = mmap(map_a, PAGE_SIZE_BYTES, PROT_READ | PROT_WRITE,
                           MAP_SHARED | MAP_FIXED, fdb, 0);
        close(fdb);
        if (map_b != map_a) {
            perror("child MAP_FIXED");
            _exit(90);
        }
        __atomic_store_n(word, 0, __ATOMIC_SEQ_CST);
        struct timespec ts = ns_to_ts(150000000LL);
        write_byte(ready[1], 'R');
        struct raw_res wr = sys_futex(word, FUTEX_WAIT, 0, &ts, NULL, 0);
        write_all(done[1], &wr, sizeof(wr));
        _exit(0);
    }
    close(fdb);
    close(ready[1]);
    close(done[1]);
    read_byte(ready[0]);
    int64_t total_woken = 0;
    int wake_err = 0;
    int64_t deadline = now_ns(CLOCK_MONOTONIC) + 3000000000LL;
    struct raw_res wr = { .ret = -1, .err = -1 };
    int got = 0;
    while (now_ns(CLOCK_MONOTONIC) < deadline) {
        struct raw_res kr = sys_futex(word, FUTEX_WAKE, 1, NULL, NULL, 0);
        if (kr.ret > 0) total_woken += kr.ret;
        if (kr.err != 0) wake_err = kr.err;
        uint8_t first = 0;
        ssize_t n = read(done[0], &first, 1);
        if (n == 1) {
            uint8_t *p = (uint8_t *)&wr;
            p[0] = first;
            (void)fcntl(done[0], F_SETFL, fl);
            read_all(done[0], p + 1, sizeof(wr) - 1);
            got = 1;
            break;
        }
        sched_yield();
    }
    wait_child_ok(pid, "diff_object_same_va");
    close(ready[0]);
    close(done[0]);
    munmap(map_a, PAGE_SIZE_BYTES);
    int ok = got && wr.ret == -1 && wr.err == ETIMEDOUT && total_woken == 0 && wake_err == 0;
    printf("diff_object_same_va_no_wake=%d wait_ret=%ld wait_err=%d total_woken=%lld wake_err=%d\n",
           ok, wr.ret, wr.err, (long long)total_woken, wake_err);
    return ok;
}

static int test_timeout_case(const char *name, volatile int *word, int op,
                             clockid_t clk, int abs_timeout, int64_t delta_ns) {
    __atomic_store_n(word, 0, __ATOMIC_SEQ_CST);
    struct timespec ts = abs_timeout
        ? ns_to_ts(now_ns(clk) + delta_ns)
        : ns_to_ts(delta_ns);
    struct raw_res wr = sys_futex(word, op, 0, &ts, NULL, FUTEX_BITSET_MATCH_ANY);
    int ok = wr.ret == -1 && wr.err == ETIMEDOUT;
    printf("%s=%d ret=%ld err=%d\n", name, ok, wr.ret, wr.err);
    return ok;
}

int main(int argc, char **argv) {
    const char *dir = (argc > 1) ? argv[1] : "/tmp";
    char path_c[256], path_p[256], path_oa[256], path_ob[256];
    snprintf(path_c, sizeof(path_c), "%s/shared_futex_c", dir);
    snprintf(path_p, sizeof(path_p), "%s/shared_futex_p", dir);
    snprintf(path_oa, sizeof(path_oa), "%s/shared_futex_oa", dir);
    snprintf(path_ob, sizeof(path_ob), "%s/shared_futex_ob", dir);

    uint8_t *anon = (uint8_t *)mmap(NULL, PAGE_SIZE_BYTES, PROT_READ | PROT_WRITE,
                                    MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (anon == MAP_FAILED) {
        perror("mmap anon");
        return 90;
    }
    volatile int *aw = (volatile int *)(anon + WORD_OFF);
    volatile int *aw2 = (volatile int *)(anon + WORD_OFF + 4);
    __atomic_store_n(aw, 0, __ATOMIC_SEQ_CST);
    __atomic_store_n(aw2, 0, __ATOMIC_SEQ_CST);

    int ok = 1;
    ok &= test_child_waits_parent_wakes("anon_child_wait_parent_wake", aw, aw,
                                        FUTEX_WAIT, FUTEX_WAKE, 0, 0,
                                        CLOCK_MONOTONIC, 0, 0, 0);
    ok &= test_parent_waits_child_wakes("anon_parent_wait_child_wake", aw, aw,
                                        FUTEX_WAIT, FUTEX_WAKE, 0, 0);
    ok &= test_file_diff_va(path_c, 1);
    ok &= test_file_diff_va(path_p, 0);
    ok &= test_no_wake_case("anon_diff_offset_no_wake", aw2, aw,
                            FUTEX_WAIT, FUTEX_WAKE, 0, 0);
    ok &= test_diff_object_same_va(path_oa, path_ob);
    ok &= test_no_wake_case("private_wait_shared_wake_disjoint", aw, aw,
                            FUTEX_WAIT_PRIVATE, FUTEX_WAKE, 0, 0);
    ok &= test_no_wake_case("shared_wait_private_wake_disjoint", aw, aw,
                            FUTEX_WAIT, FUTEX_WAKE_PRIVATE, 0, 0);
    ok &= test_timeout_case("anon_timed_rel_etimedout", aw, FUTEX_WAIT,
                            CLOCK_MONOTONIC, 0, 100000000LL);
    ok &= test_timeout_case("bitset_mono_abs_past_etimedout", aw, FUTEX_WAIT_BITSET,
                            CLOCK_MONOTONIC, 1, -10000000LL);
    ok &= test_child_waits_parent_wakes("bitset_mono_abs_wake", aw, aw,
                                        FUTEX_WAIT_BITSET, FUTEX_WAKE_BITSET,
                                        0x4, 0x4, CLOCK_MONOTONIC, 1, 1, 0x2);
    ok &= test_timeout_case("bitset_real_abs_past_etimedout", aw,
                            FUTEX_WAIT_BITSET | FUTEX_CLOCK_REALTIME,
                            CLOCK_REALTIME, 1, -10000000LL);
    ok &= test_child_waits_parent_wakes("bitset_real_abs_wake", aw, aw,
                                        FUTEX_WAIT_BITSET | FUTEX_CLOCK_REALTIME,
                                        FUTEX_WAKE_BITSET, 0x8, 0x8,
                                        CLOCK_REALTIME, 1, 1, 0x1);

    unlink(path_c);
    unlink(path_p);
    unlink(path_oa);
    unlink(path_ob);
    munmap(anon, PAGE_SIZE_BYTES);
    fflush(stdout);
    return ok ? 7 : 1;
}
