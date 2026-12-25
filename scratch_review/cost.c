#include "rdtsc.h"
static u64 t[20001];
static void sorts(u64 *a, u64 n) { for (u64 g = n/2; g; g /= 2) for (u64 i = g; i < n; i++) { u64 v = a[i], j = i; for (; j >= g && a[j-g] > v; j -= g) a[j] = a[j-g]; a[j] = v; } }
static void say(const char *name, u64 *a, u64 n) { sorts(a, n); out_kv(name, (i64)a[n/2]); }
static u64 unmaps(u64 pages) {
    u64 p = (u64)sc_mmap(0, pages * PAGE, 3, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    for (u64 i = 0; i < pages; i++) *(volatile u64 *)(p + i * PAGE) = 1;
    u64 a = rdtsc(); sc_munmap(p, pages * PAGE); return rdtsc() - a;
}
int cmain(int argc, char **argv) {
    (void)argc; (void)argv;
    for (int i = 0; i < 20000; i++) t[i] = unmaps(1);
    say("munmap1", t, 20000);
    for (int i = 0; i < 25; i++) t[i] = unmaps(16384);
    say("munmap64M", t, 25);
    u64 n = 1024, p = (u64)sc_mmap(0, n * PAGE, 3, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    for (u64 i = 0; i < n; i++) *(volatile u64 *)(p + i * PAGE) = 1;
    static u64 all[200];
    for (int r = 0; r < 200; r++) {
        u64 a = rdtsc();
        i64 c = sc_fork();
        if (c == 0) { for (u64 i = 0; i < n; i++) *(volatile u64 *)(p + i * PAGE) = 2; sc_exit(0); }
        int st; sc_wait4(c, &st, 0);
        u64 b = rdtsc();
        t[r] = b - a;
        // the last owner writes: nothing to copy
        for (u64 i = 0; i < n; i++) *(volatile u64 *)(p + i * PAGE) = 3;
        all[r] = rdtsc() - b;
    }
    say("fork_childwrites1024_exit", t, 200); say("last_owner_writes1024", all, 200);
    // the child holds all pages while the parent copies: each copy replaces a shared page
    for (int r = 0; r < 100; r++) {
        int q[2]; sc_pipe2(q, 0);
        i64 c = sc_fork();
        if (c == 0) { u8 b; sc_close(q[1]); sc_read(q[0], &b, 1); sc_exit(0); }
        sc_close(q[0]);
        u64 a = rdtsc();
        for (u64 i = 0; i < n; i++) *(volatile u64 *)(p + i * PAGE) = 4;
        t[r] = rdtsc() - a;
        sc_close(q[1]); int st; sc_wait4(c, &st, 0);
    }
    say("parent_copies1024", t, 100);
    return 0;
}
