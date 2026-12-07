/* #3680: the guest sees every CPU the carrier topology exposes, and one
 * live thread per CPU, each pinned to its own CPU, is alive at once: every
 * worker waits until all have pinned and arrived. Prints `cpus=<n>`. */
#define _GNU_SOURCE
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdio.h>
#include <unistd.h>

#define MAX_WORKERS 64

static atomic_int arrived;
static int cpus;

static void *worker(void *arg) {
    long cpu = (long)arg;
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    if (sched_setaffinity(0, sizeof set, &set) != 0) return (void *)1;
    cpu_set_t back;
    if (sched_getaffinity(0, sizeof back, &back) != 0) return (void *)2;
    if (CPU_COUNT(&back) != 1 || !CPU_ISSET(cpu, &back)) return (void *)3;
    atomic_fetch_add(&arrived, 1);
    while (atomic_load(&arrived) < cpus) sched_yield();
    return 0;
}

int main(void) {
    cpu_set_t set;
    if (sched_getaffinity(0, sizeof set, &set) != 0) return 80;
    cpus = CPU_COUNT(&set);
    if (cpus < 1 || cpus > MAX_WORKERS) return 81;
    for (int cpu = 0; cpu < cpus; cpu++)
        if (!CPU_ISSET(cpu, &set)) return 82;
    pthread_t threads[MAX_WORKERS];
    for (long cpu = 0; cpu < cpus; cpu++)
        if (pthread_create(&threads[cpu], 0, worker, (void *)cpu) != 0) return 83;
    for (int cpu = 0; cpu < cpus; cpu++) {
        void *result = (void *)-1;
        if (pthread_join(threads[cpu], &result) != 0) return 84;
        if (result != 0) return 90 + (int)(long)result;
    }
    printf("cpus=%d\n", cpus);
    return 0;
}
