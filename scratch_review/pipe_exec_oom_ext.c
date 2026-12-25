#include "sys.h"

// Extended pipe_exec_oom reproducer: stage 1 holds big_mb, optionally holds
// extra_fds O_CLOEXEC pipes (testing >128 fd breathe boundary), and calls execve("/small").
// Stage 2 reads EOF and touches need_mb.

int cmain(int argc, char **argv) {
    u64 big_mb = (argc > 1) ? parse_u64(argv[1]) : 236;
    u64 need_mb = (argc > 2) ? parse_u64(argv[2]) : 48;
    u64 rounds = (argc > 3) ? parse_u64(argv[3]) : 100;
    u64 extra_fds = (argc > 4) ? parse_u64(argv[4]) : 0;

    u64 big_len = big_mb << 20;
    u64 need_len = need_mb << 20;
    u64 oks = 0, kills = 0;

    for (u64 r = 0; r < rounds; r++) {
        int p[2];
        if (sc_pipe2(p, O_CLOEXEC) != 0) return 2;
        i64 a = sc_fork();
        if (a < 0) return 3;
        if (a == 0) {
            sc_close(p[0]);
            for (u64 k = 0; k < extra_fds; k++) {
                int ep[2];
                if (sc_pipe2(ep, O_CLOEXEC) != 0) break;
                sc_close(ep[0]);
            }
            i64 m = sc_mmap(0, big_len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (m < 0) sc_exit(10);
            u64 base = (u64)m;
            for (u64 off = 0; off < big_len; off += PAGE) *(volatile u64 *)(base + off) = r ^ off;
            char *av[2] = { "/small", 0 };
            char *ev[1] = { 0 };
            sc_execve("/small", av, ev);
            sc_exit(11);
        }
        sc_close(p[1]);
        i64 b = sc_fork();
        if (b < 0) return 4;
        if (b == 0) {
            u8 buf[1];
            // Wait until stage 1's O_CLOEXEC pipe closes during execve
            while (sc_read(p[0], buf, 1) > 0) {}
            sc_close(p[0]);
            i64 m = sc_mmap(0, need_len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (m < 0) sc_exit(21);
            u64 base = (u64)m;
            for (u64 off = 0; off < need_len; off += PAGE) *(volatile u64 *)(base + off) = r ^ off ^ 1;
            sc_munmap(base, need_len);
            sc_exit(0);
        }
        sc_close(p[0]);
        int sta = 0, stb = 0;
        sc_wait4(a, &sta, 0);
        sc_wait4(b, &stb, 0);
        if (sta == 0 && stb == 0) oks++;
        else {
            kills++;
            if (kills <= 5) {
                out_str("PIPE_EXEC_END r="); out_u64(r);
                out_str(" sta="); out_i64(sta);
                out_str(" stb="); out_i64(stb); out_c('\n');
            }
        }
    }
    out_kv("need_mb", (i64)need_mb);
    out_kv("extra_fds", (i64)extra_fds);
    out_kv("oks", (i64)oks);
    out_kv("kills", (i64)kills);
    return kills ? 1 : 0;
}
