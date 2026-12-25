#include "rdtsc.h"
// argv: big_mb need_mb rounds delay. When did a killed child touch its last pages: before or after munmap began?
int cmain(int argc, char **argv) {
    u64 big = parse_u64(argv[1]) << 20, need = parse_u64(argv[2]) << 20, rounds = parse_u64(argv[3]), delay = parse_u64(argv[4]);
    (void)argc;
    u64 kills = 0, oks = 0, after = 0;
    for (u64 r = 0; r < rounds; r++) {
        int go[2], ts[2];
        if (sc_pipe2(go, 0) || sc_pipe2(ts, 0)) return 2;
        i64 child = sc_fork();
        if (child < 0) return 3;
        if (child == 0) {
            sc_close(go[1]); sc_close(ts[0]);
            u8 b; if (sc_read(go[0], &b, 1) != 1) sc_exit(20);
            for (volatile u64 d = 0; d < delay; d++) {}
            u64 p = (u64)sc_mmap(0, need, 3, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            for (u64 off = 0; off < need; off += PAGE) {
                if (off % (64 * PAGE) == 0) { u64 t = rdtsc(); sc_write(ts[1], &t, 8); }
                *(volatile u64 *)(p + off) = off;
            }
            sc_exit(0);
        }
        sc_close(go[0]); sc_close(ts[1]);
        u64 p = (u64)sc_mmap(0, big, 3, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        for (u64 off = 0; off < big; off += PAGE) *(volatile u64 *)(p + off) = off;
        u8 tok = 1; sc_write(go[1], &tok, 1);
        u64 t0 = rdtsc(); sc_munmap(p, big); u64 t1 = rdtsc();
        sc_close(go[1]);
        int st = 0; sc_wait4(child, &st, 0);
        u64 t, last = 0, n = 0; while (sc_read(ts[0], &t, 8) == 8) { last = t; n++; }
        sc_close(ts[0]);
        if (st == 0) oks++; else {
            kills++; if (last > t0) after++;
            out_str("KILL n64="); out_i64((i64)n); out_str(" last-t0="); out_i64((i64)(last - t0)); out_str(" munmap="); out_i64((i64)(t1 - t0)); out_c(' ');
        }
    }
    out_kv("oks", (i64)oks); out_kv("kills", (i64)kills); out_kv("after", (i64)after);
    return kills ? 1 : 0;
}
