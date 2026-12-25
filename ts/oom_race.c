#include "sys.h"

// Reproduces #4964: process A holds most of RAM, writes 1 byte to a pipe,
// and immediately calls munmap(big) on CPU 0. Process B wakes on CPU 1 and
// touches new pages that ONLY fit once A's freed frames leave CPU 0's drain list.
// Compare against real Linux!

int cmain(int argc, char **argv) {
    u64 big_mb = (argc > 1) ? parse_u64(argv[1]) : 44;
    u64 need_mb = (argc > 2) ? parse_u64(argv[2]) : 24;
    u64 rounds = (argc > 3) ? parse_u64(argv[3]) : 30;
    u64 delay_iters = (argc > 4) ? parse_u64(argv[4]) : 0;

    u64 big_len = big_mb << 20;
    u64 need_len = need_mb << 20;
    u64 kills = 0;
    u64 oks = 0;

    for (u64 r = 0; r < rounds; r++) {
        int go[2], ack[2];
        if (sc_pipe2(go, 0) != 0 || sc_pipe2(ack, 0) != 0) {
            out_str("FAIL pipe\n");
            return 2;
        }
        i64 child = sc_fork();
        if (child < 0) {
            out_str("FAIL fork\n");
            return 3;
        }
        if (child == 0) {
            sc_close(go[1]);
            sc_close(ack[0]);
            u8 b = 0;
            if (sc_read(go[0], &b, 1) != 1) sc_exit(20);
            for (volatile u64 d = 0; d < delay_iters; d++) {}
            i64 m = sc_mmap(0, need_len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (m < 0) sc_exit(21);
            u64 p = (u64)m;
            for (u64 off = 0; off < need_len; off += PAGE) {
                *(volatile u64 *)(p + off) = r ^ off ^ 1;
            }
            sc_munmap(p, need_len);
            sc_write(ack[1], &b, 1);
            sc_exit(0);
        }
        sc_close(go[0]);
        sc_close(ack[1]);

        i64 m = sc_mmap(0, big_len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (m < 0) { out_str("FAIL parent mmap\n"); return 4; }
        u64 p = (u64)m;
        for (u64 off = 0; off < big_len; off += PAGE) {
            *(volatile u64 *)(p + off) = r ^ off ^ 2;
        }

        u8 tok = 1;
        sc_write(go[1], &tok, 1);
        // Immediately munmap big_len on this CPU while child wakes on other CPU and touches need_len!
        sc_munmap(p, big_len);
        sc_close(go[1]);

        int st = 0;
        sc_wait4(child, &st, 0);
        sc_close(ack[0]);
        if (st == 0) oks++;
        else {
            kills++;
            if (kills <= 5) {
                out_str("CHILD_END r="); out_u64(r);
                out_str(" st="); out_i64(st); out_c('\n');
            }
        }
    }
    out_kv("oks", (i64)oks);
    out_kv("kills", (i64)kills);
    return kills ? 1 : 0;
}
