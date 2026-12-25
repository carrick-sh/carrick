#include "sys.h"

// argv: mode (0=alone, 1=with spinner, 2=with churner, 3=many_oom)
int cmain(int argc, char **argv) {
    u64 mode = (argc > 1) ? parse_u64(argv[1]) : 0;
    u64 mb = (argc > 2) ? parse_u64(argv[2]) : 1024;
    u64 len = mb << 20;

    i64 bg = -1;
    int stop_p[2] = { -1, -1 };
    if (mode == 1) {
        bg = sc_fork();
        if (bg == 0) {
            volatile u64 x = 1;
            for (u64 i = 0; i < 100000000UL; i++) x = x * 3 + i;
            sc_exit(x == 0 ? 1 : 0);
        }
    } else if (mode == 2) {
        if (sc_pipe2(stop_p, O_NONBLOCK) != 0) return 2;
        bg = sc_fork();
        if (bg == 0) {
            sc_close(stop_p[1]);
            u8 b;
            while (sc_read(stop_p[0], &b, 1) != 1) {
                i64 m = sc_mmap(0, 2 << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
                if (m < 0) continue;
                u64 p = (u64)m;
                for (u64 off = 0; off < (2 << 20); off += PAGE) *(volatile u64 *)(p + off) = off;
                sc_munmap(p, 2 << 20);
            }
            sc_exit(0);
        }
        sc_close(stop_p[0]);
    }

    i64 c = sc_fork();
    if (c < 0) return 3;
    if (c == 0) {
        i64 m = sc_mmap(0, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (m < 0) sc_exit(m == -12 ? 42 : 43);
        u64 p = (u64)m;
        for (u64 off = 0; off < len; off += PAGE) {
            *(volatile u64 *)(p + off) = off + 1;
        }
        sc_exit(0);
    }
    int st = 0;
    sc_wait4(c, &st, 0);
    if (mode == 2) {
        u8 b = 1;
        sc_write(stop_p[1], &b, 1);
        sc_close(stop_p[1]);
    }
    if (bg > 0) {
        sc_kill(bg, 9);
        int bst = 0;
        sc_wait4(bg, &bst, 0);
    }
    out_kv("child_st", st);
    return 0;
}
