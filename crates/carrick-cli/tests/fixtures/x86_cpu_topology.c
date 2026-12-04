// Guest CPU topology (#3585): the CPU count a guest sees through
// `sched_getaffinity`, `sysconf(_SC_NPROCESSORS_ONLN)` (glibc reads
// `/sys/devices/system/cpu/online`), the `online` file itself and the
// `/proc/cpuinfo` processor rows must equal the host's online CPUs, as the
// Docker oracle shows them. Then THREADS live threads spin at a barrier
// that releases only once every one of them has published the CPU it is
// running on, and each re-reads its CPU before leaving: the run prints how
// many distinct CPUs held a spinning thread at once, capped at THREADS, so
// a guest that runs on fewer CPUs than THREADS prints a smaller number.
// The native run is the oracle.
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

static atomic_int arrived;
static atomic_int published;
static int cpu_of[THREADS];
static int stable[THREADS];

static void *spin(void *arg) {
    long index = (long)arg;
    atomic_fetch_add(&arrived, 1);
    while (atomic_load(&arrived) < THREADS) {
    }
    int cpu = sched_getcpu();
    cpu_of[index] = cpu;
    atomic_fetch_add(&published, 1);
    while (atomic_load(&published) < THREADS) {
    }
    stable[index] = sched_getcpu() == cpu;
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
    int distinct = 0;
    for (int i = 0; i < THREADS; i++) {
        int seen = 0;
        for (int j = 0; j < i; j++) {
            seen |= cpu_of[j] == cpu_of[i];
        }
        distinct += !seen && stable[i];
    }
    printf("concurrent %d\n", distinct);
    return 0;
}
