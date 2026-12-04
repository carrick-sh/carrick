// Guest CPU topology (#3585): the CPU count a guest sees through
// `sched_getaffinity`, `sysconf(_SC_NPROCESSORS_ONLN)` (glibc reads
// `/sys/devices/system/cpu/online`), the `online` file itself and the
// `/proc/cpuinfo` processor rows must equal the host's online CPUs, as the
// Docker oracle shows them. Then THREADS live threads each advance their own
// counter without pause and sample, in ROUNDS short windows, whether every
// other thread's counter moved inside the window. Threads that really run
// at the same time see that in almost every window; on fewer CPUs than
// THREADS one of them is always switched out, so a window sees it move
// only across a rare context switch. The run prints how many threads saw
// the others live in at least an eighth of their windows (a 2-CPU run
// sees 0 of 1000): THREADS when they run
// on THREADS CPUs at once. No CPU number is read, so the witness does not
// depend on getcpu. The native run is the oracle.
#define _GNU_SOURCE
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifndef THREADS
#define THREADS 3
#endif

#ifndef ROUNDS
#define ROUNDS 1000
#endif
#define WINDOW 20000

static atomic_int arrived;
static _Atomic unsigned long counters[THREADS];
static int live_rounds[THREADS];

static void *spin(void *arg) {
    long self = (long)arg;
    atomic_fetch_add(&arrived, 1);
    while (atomic_load(&arrived) < THREADS) {
        atomic_fetch_add_explicit(&counters[self], 1, memory_order_relaxed);
    }
    for (int round = 0; round < ROUNDS; round++) {
        unsigned long before[THREADS];
        for (int i = 0; i < THREADS; i++) {
            before[i] = atomic_load_explicit(&counters[i], memory_order_relaxed);
        }
        for (int step = 0; step < WINDOW; step++) {
            atomic_fetch_add_explicit(&counters[self], 1, memory_order_relaxed);
        }
        int live = 1;
        for (int i = 0; i < THREADS; i++) {
            if (i != self && atomic_load_explicit(&counters[i], memory_order_relaxed) == before[i]) {
                live = 0;
            }
        }
        live_rounds[self] += live;
    }
    // Keep advancing until every thread has finished sampling, so a late
    // sampler never sees a finished peer as switched out.
    atomic_fetch_add(&arrived, 1);
    while (atomic_load(&arrived) < 2 * THREADS) {
        atomic_fetch_add_explicit(&counters[self], 1, memory_order_relaxed);
    }
    return NULL;
}

static int file_cpus(const char *path) {
    char text[256] = {0};
    FILE *file = fopen(path, "r");
    if (!file) {
        return -1;
    }
    size_t len = fread(text, 1, sizeof text - 1, file);
    fclose(file);
    text[len] = 0;
    // "0" or "0-N", the only shapes a contiguous online set takes.
    char *dash = strchr(text, '-');
    return dash ? atoi(dash + 1) + 1 : 1;
}

static int cpuinfo_processors(void) {
    char line[512];
    int count = 0;
    FILE *file = fopen("/proc/cpuinfo", "r");
    if (!file) {
        return -1;
    }
    while (fgets(line, sizeof line, file)) {
        if (strncmp(line, "processor", 9) == 0) {
            count++;
        }
    }
    fclose(file);
    return count;
}

int main(void) {
    cpu_set_t set;
    CPU_ZERO(&set);
    int affinity = sched_getaffinity(0, sizeof set, &set) == 0 ? CPU_COUNT(&set) : -1;
    printf("sched_getaffinity %d\n", affinity);
    printf("nprocessors_onln %ld\n", sysconf(_SC_NPROCESSORS_ONLN));
    printf("sys_online %d\n", file_cpus("/sys/devices/system/cpu/online"));
    printf("cpuinfo_processors %d\n", cpuinfo_processors());
    if (affinity < THREADS) {
        printf("concurrent n/a\n");
        return 0;
    }
    pthread_t threads[THREADS];
    for (long i = 0; i < THREADS; i++) {
        if (pthread_create(&threads[i], NULL, spin, (void *)i) != 0) {
            printf("pthread_create failed\n");
            return 1;
        }
    }
    for (int i = 0; i < THREADS; i++) {
        pthread_join(threads[i], NULL);
    }
    int concurrent = 0;
    for (int i = 0; i < THREADS; i++) {
        concurrent += live_rounds[i] * 8 >= ROUNDS;
    }
    printf("concurrent %d\n", concurrent);
    return 0;
}
