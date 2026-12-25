#include "rdtsc.h"
// argv: mode mb
// mode 0: alone, 1: 1 pure-compute spinner, 2: 1 2MB churner, 3: 3 4KB+pipe churners
int cmain(int argc, char **argv) {
    u64 mode = (argc > 1) ? parse_u64(argv[1]) : 0;
    u64 mb = (argc > 2) ? parse_u64(argv[2]) : 1024;
    u64 len = mb << 20;

    i64 bgs[4] = {-1,-1,-1,-1};
    int nbgs = 0;
    int stop_p[2] = {-1,-1};
    if (mode == 1) {
        bgs[nbgs] = sc_fork();
        if (bgs[nbgs] == 0) {
            volatile u64 x = 1;
            for (;;) x = x * 3 + 1;
        }
        nbgs++;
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
                        u64 p = (u64)m;
                        for (u64 off = 0; off < (2 << 20); off += PAGE) *(volatile u64 *)(p + off) = off;
                        sc_munmap(p, 2 << 20);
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
    if (c < 0) return 4;
    if (c == 0) {
        i64 m = sc_mmap(0, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (m < 0) sc_exit(m == -12 ? 42 : 43);
        u64 p = (u64)m;
        for (u64 off = 0; off < len; off += PAGE) *(volatile u64 *)(p + off) = off + 1;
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
        int bst = 0;
        sc_wait4(bgs[i], &bst, 0);
    }
    out_kv("mode", (i64)mode);
    out_kv("child_st", st);
    out_kv("cycles", (i64)(t1 - t0));
    return 0;
}
