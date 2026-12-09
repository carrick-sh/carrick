/* #3843: a timed park lent off the boot CPU while the run root waits on the
 * host honours the sleeping thread's live affinity.
 *
 * A spinner pinned to CPU 1 holds that CPU until the root's read returns.
 * A sleeper, born with every CPU in its mask, pins itself to CPU 0 with
 * sched_setaffinity, then parks in a
 * 1 s nanosleep on CPU 0's timer. The root, pinned to CPU 0 too, waits
 * until the sleeper is about to park, naps 50 ms, and reads stdin, a host
 * pipe the harness writes once it has seen the sleeper's line or after a
 * fixed wait. The sleeper prints "P<cpu>", the CPU (CPUID initial APIC ID)
 * it runs on after its nap; the root prints "R1" after its read.
 *
 * Linux prints "P0" and "R1": a thread pinned to CPU 0 runs only there.
 * When a peer adopts the pinned park because its affinity read as unbound,
 * the sleeper wakes and runs on CPU 1: "P1".
 *
 * With -DMOVE (three CPUs) the sleeper is born pinned to CPU 0 and its
 * affinity moves while its park is lent and refused by both peers. The
 * spinner, 300 ms into the nap, calls sched_setaffinity(sleeper, {T}) for
 * T the third CPU, which it is not running on. CPU T is idle and arms no
 * timer, so only the change itself can prompt it to take the park over. It
 * must run the sleeper on time: Linux and Carrick print "PT" (the sleeper
 * ran on T), then "R1" (the harness writes stdin only after the "P" line).
 * When the change strands the park no CPU serves its timer and no "P" line
 * comes while the root waits.
 */
#define _GNU_SOURCE
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static atomic_int read_done;
static atomic_int spinning;
static atomic_int parking;
static atomic_int sleeper_tid;
static atomic_int target = -1;

static void say(const char *line, size_t len) {
    if (write(1, line, len) != (ssize_t)len)
        _exit(90);
}

static unsigned apic_id(void) {
    unsigned a = 1, b, c = 0, d;
    __asm__ volatile("cpuid" : "+a"(a), "=b"(b), "+c"(c), "=d"(d));
    return b >> 24;
}

static int pin(pid_t tid, int cpu) {
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    return sched_setaffinity(tid, sizeof set, &set);
}

static void *spinner(void *unused) {
    (void)unused;
    if (pin(0, 1) != 0)
        _exit(95);
    atomic_store(&spinning, 1);
#ifdef MOVE
    while (!atomic_load(&parking))
        ;
    /* Whichever of CPUs 1 and 2 this spinner holds, T is the other. */
    int t = 3 - (int)apic_id();
    struct timespec start, now;
    clock_gettime(CLOCK_MONOTONIC, &start);
    do
        clock_gettime(CLOCK_MONOTONIC, &now);
    while ((now.tv_sec - start.tv_sec) * 1000000000L + (now.tv_nsec - start.tv_nsec) <
           300L * 1000 * 1000);
    atomic_store(&target, t);
    if (pin(atomic_load(&sleeper_tid), t) != 0)
        _exit(99);
#endif
    while (!atomic_load(&read_done))
        ;
    return 0;
}

static void *sleeper(void *unused) {
    (void)unused;
    if (pin(0, 0) != 0)
        _exit(92);
    /* sched_setaffinity moves the caller off a CPU its new mask excludes
     * before it returns: the park below is on CPU 0's timer. */
    if (apic_id() != 0)
        _exit(87);
    atomic_store(&sleeper_tid, (int)syscall(SYS_gettid));
    atomic_store(&parking, 1);
    struct timespec nap = {1, 0};
    if (nanosleep(&nap, 0) != 0)
        _exit(93);
    char line[16];
    unsigned cpu = apic_id();
    int len = (int)cpu == atomic_load(&target) ? snprintf(line, sizeof line, "PT\n")
                                               : snprintf(line, sizeof line, "P%u\n", cpu);
    say(line, (size_t)len);
    return 0;
}

int main(void) {
    pthread_t busy, sleeping;
    if (pthread_create(&busy, 0, spinner, 0) != 0)
        return 96;
    while (!atomic_load(&spinning))
        sched_yield();
#ifdef MOVE
    /* Born pinned to CPU 0, so the sleeper is born and parks there (x86
     * CPL0 does not yet move a running thread off a CPU its new mask
     * excludes before sched_setaffinity returns, #3858). */
    if (pin(0, 0) != 0)
        return 91;
    if (pthread_create(&sleeping, 0, sleeper, 0) != 0)
        return 94;
#else
    /* The sleeper is born before the root pins itself: it inherits both
     * CPUs, and only its own sched_setaffinity pins it. */
    if (pthread_create(&sleeping, 0, sleeper, 0) != 0)
        return 94;
    if (pin(0, 0) != 0)
        return 91;
#endif
    while (!atomic_load(&parking))
        sched_yield();
    struct timespec settle = {0, 50 * 1000 * 1000};
    nanosleep(&settle, 0);
    char byte;
    ssize_t got = read(0, &byte, 1);
    atomic_store(&read_done, 1);
    say(got == 1 ? "R1\n" : "R0\n", 3);
    if (pthread_join(busy, 0) != 0 || pthread_join(sleeping, 0) != 0)
        return 89;
    return 7;
}
