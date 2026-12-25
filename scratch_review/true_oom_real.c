#include "rdtsc.h"
// argv: mode chunk_mb (e.g. 160 in 256MB machine, mapped twice = 320MB > 256MB)
int cmain(int argc, char **argv) {
    u64 mode = (argc > 1) ? parse_u64(argv[1]) : 0;
    u64 cmb = (argc > 2) ? parse_u64(argv[2]) : 160;
    u64 len = cmb << 20;

    i64 bgs[4] = {-1,-1,-1,-1};
    int nbgs = 0;
    int stop_p[2] = {-1,-1};
    if (mode == 1) {
        bgs[nbgs++] = sc_fork();
        if (bgs[0] == 0) { volatile u64 x = 1; for (;;) x = x * 3 + 1; }
    } else if (mode == 2 || mode == 3) {
        if (sc_pipe2(stop_p, O_NONBLOCK) != 0) return 2;
        int n = (mode == 3) ? 3 : 1;
        for (int i = 0; i < n; i++) {
            bgs[nbgs] = sc_fork();
            if (bgs[nbgs] == 0) {
                sc_close(stop_p[1]);
                u8 b;
                while (sc_read(stop_p[0], &b, 1) != 1) {
                    if (mode == 2) {
                        i64 m = sc_mmap(0, 2 << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
                        if (m < 0) continue;
                        for (u64 off = 0; off < (2 << 20); off += PAGE) *(volatile u64 *)((u64)m + off) = off;
                        sc_munmap((u64)m, 2 << 20);
                    } else {
                        int pp[2];
                        if (sc_pipe2(pp, 0) == 0) { sc_close(pp[0]); sc_close(pp[1]); }
                        i64 m = sc_mmap(0, PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
                        if (m >= 0) { *(volatile u64 *)m = 1; sc_munmap((u64)m, PAGE); }
                    }
                }
                sc_exit(0);
            }
            nbgs++;
        }
        sc_close(stop_p[0]);
    }
    u64 t0 = rdtsc();
    i64 c = sc_fork();
    if (c == 0) {
        for (int k = 0; k < 4; k++) {
            i64 m = sc_mmap(0, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (m < 0) sc_exit(42);
            for (u64 off = 0; off < len; off += PAGE) *(volatile u64 *)((u64)m + off) = (u64)k ^ off;
        }
        sc_exit(0);
    }
    int st = 0;
    sc_wait4(c, &st, 0);
    u64 t1 = rdtsc();
    if (mode == 2 || mode == 3) {
        u8 buf[4] = {1,1,1,1};
        sc_write(stop_p[1], buf, (u64)nbgs);
        sc_close(stop_p[1]);
    }
    for (int i = 0; i < nbgs; i++) {
        sc_kill(bgs[i], 9);
        int bst = 0; sc_wait4(bgs[i], &bst, 0);
    }
    out_kv("mode", (i64)mode);
    out_kv("child_st", st);
    out_kv("cycles", (i64)(t1 - t0));
    return 0;
}
