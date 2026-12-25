// Two processes read a clock by turns. The smallest step from one's reading to the other's, and how often it went back.
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <x86intrin.h>
struct s { volatile unsigned long turn, latest, back, far; volatile long least[2]; };
static unsigned long look(int how) {
    struct timespec t;
    if (how == 0) { _mm_lfence(); return __rdtsc(); }
    if (how == 1) syscall(SYS_clock_gettime, CLOCK_MONOTONIC, &t); else clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000000000ul + t.tv_nsec;
}
int main(int n, char **a) {
    static const char *names[] = {"rdtsc", "syscall", "libc"};
    for (int round = 0; round < 5; round++) for (int how = 0; how < 3; how++) {
        struct s *s = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
        if (s == MAP_FAILED) { perror("mmap"); return 1; }
        s->least[0] = s->least[1] = 1l << 62;
        pid_t p = fork();
        if (p < 0) { perror("fork"); return 1; }
        unsigned long me = p == 0;
        for (unsigned long t = me; t < 200000; t += 2) {
            while (s->turn != t) ;
            unsigned long now = look(how); long step = now - s->latest;
            s->latest = now;
            if (t && step < s->least[me]) s->least[me] = step;
            if (step < 0) { s->back++; if (-step > (long)s->far) s->far = -step; }
            __asm__ volatile("" ::: "memory");
            s->turn = t + 1;
        }
        if (!p) _exit(0);
        waitpid(p, 0, 0);
        printf("PROGRAM %s %s back=%lu furthest=%lu least=%ld/%ld\n", n > 1 ? a[1] : "?", names[how], s->back, s->far, s->least[0], s->least[1]);
        fflush(stdout);
    }
}
