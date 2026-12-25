#include "sys.h"
// argv: waiters big_mb need_mb rounds
// Giver holds big_mb, wakes all `waiters` children at once, then munmaps big_mb.
// Tests FreeFrames Gate settle() loop with many simultaneous waiters.
int cmain(int argc, char **argv) {
    u64 waiters = (argc > 1) ? parse_u64(argv[1]) : 32;
    u64 big_mb = (argc > 2) ? parse_u64(argv[2]) : 220;
    u64 need_mb = (argc > 3) ? parse_u64(argv[3]) : 4;
    u64 rounds = (argc > 4) ? parse_u64(argv[4]) : 5;
    if (waiters > 128) waiters = 128;
    u64 big_len = big_mb << 20;
    u64 need_len = need_mb << 20;

    u64 total_ok = 0, total_kill = 0;
    for (u64 r = 0; r < rounds; r++) {
        int go[2];
        if (sc_pipe2(go, 0) != 0) return 2;
        i64 pids[128];
        for (u64 i = 0; i < waiters; i++) {
            i64 c = sc_fork();
            if (c < 0) return 3;
            if (c == 0) {
                sc_close(go[1]);
                u8 b = 0;
                if (sc_read(go[0], &b, 1) != 1) sc_exit(10);
                sc_close(go[0]);
                i64 m = sc_mmap(0, need_len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
                if (m < 0) sc_exit(21);
                u64 p = (u64)m;
                for (u64 off = 0; off < need_len; off += PAGE) *(volatile u64 *)(p + off) = r ^ i ^ off;
                sc_munmap(p, need_len);
                sc_exit(0);
            }
            pids[i] = c;
        }
        sc_close(go[0]);
        i64 m = sc_mmap(0, big_len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (m < 0) return 4;
        u64 p = (u64)m;
        for (u64 off = 0; off < big_len; off += PAGE) *(volatile u64 *)(p + off) = r ^ off;
        u8 buf[128];
        for (u64 i = 0; i < waiters; i++) buf[i] = 1;
        sc_write(go[1], buf, waiters);
        sc_munmap(p, big_len);
        sc_close(go[1]);
        for (u64 i = 0; i < waiters; i++) {
            int st = 0;
            sc_wait4(pids[i], &st, 0);
            if (st == 0) total_ok++; else total_kill++;
        }
    }
    out_kv("ok", (i64)total_ok);
    out_kv("kill", (i64)total_kill);
    return total_kill ? 1 : 0;
}
