#include "rdtsc.h"
// argv: big_mb need_mb rounds extra_fds
int cmain(int argc, char **argv) {
    u64 big_mb = (argc > 1) ? parse_u64(argv[1]) : 236;
    u64 need_mb = (argc > 2) ? parse_u64(argv[2]) : 48;
    u64 rounds = (argc > 3) ? parse_u64(argv[3]) : 30;
    u64 extra_fds = (argc > 4) ? parse_u64(argv[4]) : 500;
    u64 big_len = big_mb << 20;
    u64 need_len = need_mb << 20;

    u64 ok = 0, sig9 = 0, other = 0, max_cyc = 0, sum_cyc = 0;
    for (u64 r = 0; r < rounds; r++) {
        int p[2], rdy[2];
        if (sc_pipe2(p, O_CLOEXEC) != 0 || sc_pipe2(rdy, 0) != 0) return 2;

        i64 victim = sc_fork();
        if (victim < 0) return 3;
        if (victim == 0) {
            sc_close(p[1]); sc_close(rdy[0]); sc_close(rdy[1]);
            u8 b;
            while (sc_read(p[0], &b, 1) > 0) {}
            sc_close(p[0]);
            i64 m = sc_mmap(0, need_len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (m < 0) sc_exit(21);
            u64 base = (u64)m;
            for (u64 off = 0; off < need_len; off += PAGE) *(volatile u64 *)(base + off) = r ^ off;
            sc_exit(0);
        }

        i64 giver = sc_fork();
        if (giver < 0) return 4;
        if (giver == 0) {
            sc_close(p[0]); sc_close(rdy[0]);
            for (u64 k = 0; k < extra_fds; k++) {
                int ep[2];
                if (sc_pipe2(ep, O_CLOEXEC) != 0) break;
                sc_close(ep[0]);
            }
            i64 m = sc_mmap(0, big_len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (m < 0) sc_exit(30);
            u64 base = (u64)m;
            for (u64 off = 0; off < big_len; off += PAGE) *(volatile u64 *)(base + off) = r ^ off;
            u8 okb = 1;
            sc_write(rdy[1], &okb, 1);
            sc_close(rdy[1]);
            char *av[2] = { "/small", 0 };
            char *ev[1] = { 0 };
            sc_execve("/small", av, ev);
            sc_exit(31);
        }

        sc_close(p[0]); sc_close(p[1]); sc_close(rdy[1]);
        u8 okb = 0;
        sc_read(rdy[0], &okb, 1);
        sc_close(rdy[0]);

        for (volatile u64 d = 0; d < (r % 10) * 50000; d++) {}
        u64 t0 = rdtsc();
        sc_kill(victim, 9);
        int stv = 0, stg = 0;
        sc_wait4(victim, &stv, 0);
        u64 dt = rdtsc() - t0;
        if (dt > max_cyc) max_cyc = dt;
        sum_cyc += dt;
        sc_wait4(giver, &stg, 0);
        if (stg != 0) other++;
        else if (stv == 0) ok++;
        else if ((stv & 0x7f) == 9) sig9++;
        else other++;
    }
    out_kv("ok", (i64)ok);
    out_kv("sig9", (i64)sig9);
    out_kv("other", (i64)other);
    out_kv("avg_cyc", (i64)(sum_cyc / rounds));
    out_kv("max_cyc", (i64)max_cyc);
    return other ? 1 : 0;
}
