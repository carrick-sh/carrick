#include "rdtsc.h"
// argv: mode (0=munmap, 1=brk, 2=map_fixed) big_mb need_mb rounds delay
int cmain(int argc, char **argv) {
    u64 mode = (argc > 1) ? parse_u64(argv[1]) : 0;
    u64 big_mb = (argc > 2) ? parse_u64(argv[2]) : 236;
    u64 need_mb = (argc > 3) ? parse_u64(argv[3]) : 48;
    u64 rounds = (argc > 4) ? parse_u64(argv[4]) : 50;
    u64 delay = (argc > 5) ? parse_u64(argv[5]) : 0;
    u64 big_len = big_mb << 20;
    u64 need_len = need_mb << 20;

    u64 oks = 0, kills = 0, during_free = 0, before_free = 0, after_free = 0;
    for (u64 r = 0; r < rounds; r++) {
        int go[2], ts_p[2];
        if (sc_pipe2(go, 0) != 0 || sc_pipe2(ts_p, 0) != 0) return 2;
        i64 child = sc_fork();
        if (child < 0) return 3;
        if (child == 0) {
            sc_close(go[1]); sc_close(ts_p[0]);
            u8 b = 0;
            if (sc_read(go[0], &b, 1) != 1) sc_exit(20);
            for (volatile u64 d = 0; d < delay; d++) {}
            u64 tc = rdtsc();
            sc_write(ts_p[1], &tc, 8);
            i64 m = sc_mmap(0, need_len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (m < 0) sc_exit(21);
            u64 p = (u64)m;
            for (u64 off = 0; off < need_len; off += PAGE) *(volatile u64 *)(p + off) = r ^ off;
            u64 te = rdtsc();
            sc_write(ts_p[1], &te, 8);
            sc_munmap(p, need_len);
            sc_exit(0);
        }
        sc_close(go[0]); sc_close(ts_p[1]);
        u64 hb0 = 0, p = 0;
        if (mode == 1) {
            hb0 = sc_brk(0);
            u64 hb1 = sc_brk(hb0 + big_len);
            if (hb1 != hb0 + big_len) return 4;
            u64 start = (hb0 + PAGE - 1) & ~(PAGE - 1);
            for (u64 va = start; va < hb1; va += PAGE) *(volatile u64 *)va = r ^ va;
        } else {
            i64 m = sc_mmap(0, big_len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (m < 0) return 5;
            p = (u64)m;
            for (u64 off = 0; off < big_len; off += PAGE) *(volatile u64 *)(p + off) = r ^ off;
        }
        u8 tok = 1;
        sc_write(go[1], &tok, 1);
        u64 t_free0 = rdtsc();
        if (mode == 0) sc_munmap(p, big_len);
        else if (mode == 1) sc_brk(hb0);
        else sc_mmap(p, big_len, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
        u64 t_free1 = rdtsc();
        sc_close(go[1]);

        int st = 0;
        sc_wait4(child, &st, 0);
        u64 tc = 0, te = 0;
        sc_read(ts_p[0], &tc, 8);
        if (st != 0) {
            kills++;
            if (tc < t_free0) before_free++;
            else if (tc <= t_free1) during_free++;
            else after_free++;
            if (kills <= 5) {
                out_str("KILL r="); out_u64(r);
                out_str(" st="); out_i64(st);
                out_str(" tc-f0="); out_i64((i64)(tc - t_free0));
                out_str(" f1-f0="); out_i64((i64)(t_free1 - t_free0));
                out_c('\n');
            }
        } else {
            sc_read(ts_p[0], &te, 8);
            oks++;
        }
        sc_close(ts_p[0]);
        if (mode == 2) sc_munmap(p, big_len);
    }
    out_kv("mode", (i64)mode);
    out_kv("oks", (i64)oks);
    out_kv("kills", (i64)kills);
    out_kv("before_free", (i64)before_free);
    out_kv("during_free", (i64)during_free);
    out_kv("after_free", (i64)after_free);
    return kills ? 1 : 0;
}
