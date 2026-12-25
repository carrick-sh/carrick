#include "sys.h"

// Tests pipeline where stage 1 (child A) allocates most of RAM and exits via exit_group(0).
// Stage 2 (child B) waits for EOF on the pipe, then immediately touches need_mb.

int cmain(int argc, char **argv) {
    u64 big_mb = (argc > 1) ? parse_u64(argv[1]) : 44;
    u64 need_mb = (argc > 2) ? parse_u64(argv[2]) : 24;
    u64 rounds = (argc > 3) ? parse_u64(argv[3]) : 30;

    u64 big_len = big_mb << 20;
    u64 need_len = need_mb << 20;
    u64 kills = 0, oks = 0;

    for (u64 r = 0; r < rounds; r++) {
        int p[2];
        if (sc_pipe2(p, 0) != 0) { out_str("FAIL pipe\n"); return 2; }
        i64 cb = sc_fork();
        if (cb < 0) { out_str("FAIL fork b\n"); return 3; }
        if (cb == 0) {
            sc_close(p[1]);
            u8 buf[16];
            i64 n = sc_read(p[0], buf, sizeof(buf));
            if (n != 0) sc_exit(20);
            i64 m = sc_mmap(0, need_len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (m < 0) sc_exit(21);
            u64 a = (u64)m;
            for (u64 off = 0; off < need_len; off += PAGE) {
                *(volatile u64 *)(a + off) = r ^ off ^ 5;
            }
            sc_munmap(a, need_len);
            sc_exit(0);
        }

        i64 ca = sc_fork();
        if (ca < 0) { out_str("FAIL fork a\n"); return 4; }
        if (ca == 0) {
            sc_close(p[0]);
            i64 m = sc_mmap(0, big_len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (m < 0) sc_exit(30);
            u64 a = (u64)m;
            for (u64 off = 0; off < big_len; off += PAGE) {
                *(volatile u64 *)(a + off) = r ^ off ^ 6;
            }
            // Exit WITHOUT explicitly closing p[1] or unmapping m!
            sc_exit(0);
        }

        sc_close(p[0]);
        sc_close(p[1]);
        int sta = 0, stb = 0;
        sc_wait4(ca, &sta, 0);
        sc_wait4(cb, &stb, 0);
        if (sta == 0 && stb == 0) oks++;
        else {
            kills++;
            if (kills <= 5) {
                out_str("PIPE_EXIT_END r="); out_u64(r);
                out_str(" sta="); out_i64(sta);
                out_str(" stb="); out_i64(stb); out_c('\n');
            }
        }
    }
    out_kv("oks", (i64)oks);
    out_kv("kills", (i64)kills);
    return kills ? 1 : 0;
}
