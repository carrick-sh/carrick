#include "sys.h"

// argv: hold_mb churn_mb rounds
int cmain(int argc, char **argv) {
    u64 hold_mb = (argc > 1) ? parse_u64(argv[1]) : 44;
    u64 churn_mb = (argc > 2) ? parse_u64(argv[2]) : 16;
    u64 rounds = (argc > 3) ? parse_u64(argv[3]) : 40;
    u64 hold_len = hold_mb << 20;
    u64 churn_len = churn_mb << 20;

    // Hold most RAM in parent (fork copies page tables only, COW) — actually hold in a helper child so parent stays small!
    int stop_p[2], rdy_p[2];
    if (sc_pipe2(stop_p, 0) != 0 || sc_pipe2(rdy_p, 0) != 0) return 2;
    i64 holder = sc_fork();
    if (holder < 0) return 3;
    if (holder == 0) {
        sc_close(stop_p[1]);
        sc_close(rdy_p[0]);
        i64 m = sc_mmap(0, hold_len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (m < 0) sc_exit(10);
        u64 b = (u64)m;
        for (u64 off = 0; off < hold_len; off += PAGE) *(volatile u64 *)(b + off) = off ^ 0x1234;
        u8 tok = 1;
        sc_write(rdy_p[1], &tok, 1);
        sc_close(rdy_p[1]);
        sc_read(stop_p[0], &tok, 1);
        sc_exit(0);
    }
    sc_close(stop_p[0]);
    sc_close(rdy_p[1]);
    u8 tok = 0;
    if (sc_read(rdy_p[0], &tok, 1) != 1) return 4;
    sc_close(rdy_p[0]);

    // Churner on another CPU repeatedly maps/touches/unmaps churn_mb
    int cstop[2];
    if (sc_pipe2(cstop, O_NONBLOCK) != 0) return 5;
    i64 churner = sc_fork();
    if (churner < 0) return 6;
    if (churner == 0) {
        sc_close(cstop[1]);
        u8 b = 0;
        while (sc_read(cstop[0], &b, 1) != 1) {
            i64 m = sc_mmap(0, churn_len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (m < 0) continue;
            u64 p = (u64)m;
            for (u64 off = 0; off < churn_len; off += PAGE) *(volatile u64 *)(p + off) = off ^ 0xabcd;
            sc_munmap(p, churn_len);
        }
        sc_exit(0);
    }
    sc_close(cstop[0]);

    u64 oks = 0, fork_fail = 0, exec_fail = 0, child_killed = 0;
    for (u64 r = 0; r < rounds; r++) {
        i64 c = sc_fork();
        if (c < 0) {
            fork_fail++;
            continue;
        }
        if (c == 0) {
            char *av[2] = { "/small", 0 };
            char *ev[1] = { 0 };
            i64 er = sc_execve("/small", av, ev);
            sc_exit(er == -12 ? 42 : 43);
        }
        int st = 0;
        sc_wait4(c, &st, 0);
        if (st == 0) oks++;
        else if ((st & 0x7f) == 0 && ((st >> 8) & 0xff) == 42) exec_fail++;
        else child_killed++;
    }
    u8 stopb = 1;
    sc_write(cstop[1], &stopb, 1);
    sc_close(cstop[1]);
    sc_write(stop_p[1], &stopb, 1);
    sc_close(stop_p[1]);
    int sch = 0, sh = 0;
    sc_wait4(churner, &sch, 0);
    sc_wait4(holder, &sh, 0);
    out_kv("oks", (i64)oks);
    out_kv("fork_fail", (i64)fork_fail);
    out_kv("exec_fail", (i64)exec_fail);
    out_kv("child_killed", (i64)child_killed);
    out_kv("churner_st", sch);
    out_kv("holder_st", sh);
    return (child_killed || sch || sh) ? 1 : 0;
}
