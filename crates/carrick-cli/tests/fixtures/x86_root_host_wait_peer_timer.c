/* #3563: timed parks left on the boot CPU's slot expire on time while the
 * run root waits on the host in a read of its stdin.
 *
 * Eight sleepers start and nap in 1 ms steps, so the scheduler spreads them
 * over both CPUs, then each parks once more for 300 ms. The root pins itself
 * to CPU 0 (the boot CPU), naps 50 ms while they settle, and reads stdin, a
 * host pipe the harness writes only after it has seen all eight sleepers'
 * lines. Linux prints eight "S" lines, then "R1". When nothing serves slot
 * 0's timer while the root waits on the host, a sleeper parked there wakes
 * only after the harness gives up and closes stdin: "R0" comes before the
 * last "S".
 *
 * With -DBUSY_PEER a spinner pinned to CPU 1 runs first and never parks
 * until the root's read returns, so the one sleeper, napping 2 s, parks on
 * CPU 0, and CPU 1 takes no idle pass and arms no timer of its own: only
 * the reschedule that announced the lent park makes it take the park over.
 * The sleeper skips the spreading naps (CPU 1 is taken, there is nothing
 * to spread over) and the root waits until it is about to park before its
 * own settling nap, so the sleeper is parked, not still napping or queued
 * on CPU 0, when the root's read takes CPU 0 out of the guest (#3843: on
 * the slower soft CPU the twenty 1 ms naps outlasted the root's 50 ms).
 */
#define _GNU_SOURCE
#include <pthread.h>
#include <sched.h>
#include <time.h>
#include <unistd.h>

#include <stdatomic.h>

#ifdef BUSY_PEER
#define SLEEPERS 1
/* Long enough that the root is in its read before the park ends, even on
 * the soft CPU: a sleeper already woken and queued on CPU 0 is not what
 * this variant witnesses. */
#define NAP_MS 2000
#else
#define SLEEPERS 8
#define NAP_MS 300
#endif

static atomic_int read_done;

static void say(const char *line, size_t len) {
    if (write(1, line, len) != (ssize_t)len)
        _exit(90);
}

#ifdef BUSY_PEER
static atomic_int parking;
#endif

static void *sleeper(void *unused) {
    (void)unused;
#ifdef BUSY_PEER
    atomic_store(&parking, 1);
#else
    struct timespec step = {0, 1000 * 1000};
    for (int i = 0; i < 20; i++)
        nanosleep(&step, 0);
#endif
    struct timespec nap = {NAP_MS / 1000, (NAP_MS % 1000) * 1000 * 1000};
    if (nanosleep(&nap, 0) != 0)
        _exit(92);
    say("S\n", 2);
    return 0;
}

#ifdef BUSY_PEER
static atomic_int spinning;

static void *spinner(void *unused) {
    (void)unused;
    cpu_set_t peer;
    CPU_ZERO(&peer);
    CPU_SET(1, &peer);
    if (sched_setaffinity(0, sizeof peer, &peer) != 0)
        _exit(95);
    /* On CPU 1 from here: the call moves a thread off a CPU its new mask
     * excludes before it returns. */
    atomic_store(&spinning, 1);
    while (!atomic_load(&read_done))
        ;
    return 0;
}
#endif

int main(void) {
    pthread_t threads[SLEEPERS];
#ifdef BUSY_PEER
    /* CPU 1 is taken before the sleeper is born, so the sleeper is born,
     * naps and parks on CPU 0, still free to run on CPU 1. */
    pthread_t busy;
    if (pthread_create(&busy, 0, spinner, 0) != 0)
        return 96;
    while (!atomic_load(&spinning))
        sched_yield();
#endif
    for (int i = 0; i < SLEEPERS; i++)
        if (pthread_create(&threads[i], 0, sleeper, 0) != 0)
            return 93;
    cpu_set_t boot;
    CPU_ZERO(&boot);
    CPU_SET(0, &boot);
    if (sched_setaffinity(0, sizeof boot, &boot) != 0)
        return 91;
#ifdef BUSY_PEER
    while (!atomic_load(&parking))
        sched_yield();
#endif
    struct timespec settle = {0, 50 * 1000 * 1000};
    nanosleep(&settle, 0);
    char byte;
    ssize_t got = read(0, &byte, 1);
    atomic_store(&read_done, 1);
    say(got == 1 ? "R1\n" : "R0\n", 3);
#ifdef BUSY_PEER
    if (pthread_join(busy, 0) != 0)
        return 97;
#endif
    for (int i = 0; i < SLEEPERS; i++)
        if (pthread_join(threads[i], 0) != 0)
            return 94;
    return 7;
}
