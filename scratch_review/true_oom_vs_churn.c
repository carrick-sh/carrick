#include "rdtsc.h"
// argv: hold_mb churn_mb
int cmain(int argc, char **argv) {
    u64 hold_mb = (argc > 1) ? parse_u64(argv[1]) : 230;
    u64 churn_mb = (argc > 2) ? parse_u64(argv[2]) : 16;
    int stop_p[2];
    if (sc_pipe2(stop_p, O_NONBLOCK) != 0) return 2;
    i64 ch = sc_fork();
    if (ch < 0) return 3;
    if (ch == 0) {
        sc_close(stop_p[1]);
        u8 b;
        while (sc_read(stop_p[0], &b, 1) != 1) {
            i64 m = sc_mmap(0, churn_mb << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (m < 0) continue;
            u64 p = (u64)m;
            for (u64 off = 0; off < (churn_mb << 20); off += PAGE) *(volatile u64 *)(p + off) = off;
            sc_munmap(p, churn_mb << 20);
        }
        sc_exit(0);
    }
    sc_close(stop_p[0]);
    // Also spawn a child that tries to grab hold_mb (more than remaining when churner runs)
    u64 t0 = rdtsc();
    i64 c = sc_fork();
    if (c == 0) {
        i64 m = sc_mmap(0, hold_mb << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (m < 0) sc_exit(42);
        u64 p = (u64)m;
        for (u64 off = 0; off < (hold_mb << 20); off += PAGE) *(volatile u64 *)(p + off) = off;
        sc_exit(0);
    }
    int st = 0; sc_wait4(c, &st, 0);
    u64 t1 = rdtsc();
    u8 b = 1; sc_write(stop_p[1], &b, 1); sc_close(stop_p[1]);
    int cst = 0; sc_wait4(ch, &cst, 0);
    out_kv("child_st", st);
    out_kv("churn_st", cst);
    out_kv("cycles", (i64)(t1 - t0));
    return 0;
}
