#include "sys.h"

// argv: big_mb need_mb rounds
int cmain(int argc, char **argv) {
    u64 big_mb = (argc > 1) ? parse_u64(argv[1]) : 44;
    u64 need_mb = (argc > 2) ? parse_u64(argv[2]) : 24;
    u64 rounds = (argc > 3) ? parse_u64(argv[3]) : 20;
    u64 big_len = big_mb << 20;
    u64 need_len = need_mb << 20;

    u64 oks = 0, kills = 0, spin_sum = 0;
    for (u64 r = 0; r < rounds; r++) {
        int go[2], done[2];
        if (sc_pipe2(go, 0) != 0 || sc_pipe2(done, 0) != 0) return 2;

        // Pure compute child: starts immediately after optional big munmap!
        i64 spinner = sc_fork();
        if (spinner < 0) return 3;
        if (spinner == 0) {
            sc_close(go[0]); sc_close(go[1]);
            sc_close(done[0]); sc_close(done[1]);
            // Allocate big_mb, unmap it, then immediately pure-compute without syscalling!
            i64 m = sc_mmap(0, big_len / 2, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (m >= 0) {
                u64 p = (u64)m;
                for (u64 off = 0; off < big_len / 2; off += PAGE) *(volatile u64 *)(p + off) = off;
                sc_munmap(p, big_len / 2);
            }
            volatile u64 acc = 1;
            for (u64 i = 0; i < 50000000UL; i++) {
                acc = acc * 6364136223846793005UL + 1442695040888963407UL;
            }
            sc_exit(acc == 0 ? 9 : 0);
        }

        // OOM pressure child: runs concurrently with spinner
        i64 taker = sc_fork();
        if (taker < 0) return 4;
        if (taker == 0) {
            sc_close(go[1]); sc_close(done[0]);
            u8 b = 0;
            sc_read(go[0], &b, 1);
            sc_close(go[0]);
            i64 m = sc_mmap(0, need_len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (m < 0) sc_exit(21);
            u64 p = (u64)m;
            for (u64 off = 0; off < need_len; off += PAGE) *(volatile u64 *)(p + off) = r ^ off;
            sc_munmap(p, need_len);
            sc_write(done[1], &b, 1);
            sc_exit(0);
        }
        sc_close(go[0]); sc_close(done[1]);
        u8 tok = 1;
        sc_write(go[1], &tok, 1);
        sc_close(go[1]);

        int stt = 0, sts = 0;
        sc_wait4(taker, &stt, 0);
        sc_wait4(spinner, &sts, 0);
        if (stt == 0) oks++; else kills++;
        if (sts == 0) spin_sum++;
    }
    out_kv("oks", (i64)oks);
    out_kv("kills", (i64)kills);
    out_kv("spin_ok", (i64)spin_sum);
    return (spin_sum == rounds) ? 0 : 1;
}
