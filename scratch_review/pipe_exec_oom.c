#include "sys.h"

// Tests pipeline where stage 1 (child A) allocates most of RAM, has an O_CLOEXEC
// pipe write end to stage 2 (child B), and calls execve("/small").
// In carrick, execve queues old Space drop ahead of OpenFile drop on drain_list;
// Space::drop pushes its Lists & Tables behind OpenFile::last, so OpenFile::last
// closes the pipe and wakes B on CPU 1 while all of A's old memory is STILL on
// CPU 0's drain list!

int cmain(int argc, char **argv) {
    u64 big_mb = (argc > 1) ? parse_u64(argv[1]) : 44;
    u64 need_mb = (argc > 2) ? parse_u64(argv[2]) : 24;
    u64 rounds = (argc > 3) ? parse_u64(argv[3]) : 30;

    u64 big_len = big_mb << 20;
    u64 need_len = need_mb << 20;
    u64 kills = 0, oks = 0;

    for (u64 r = 0; r < rounds; r++) {
        int p[2], ready[2];
        if (sc_pipe2(p, O_CLOEXEC) != 0 || sc_pipe2(ready, 0) != 0) {
            out_str("FAIL pipe\n"); return 2;
        }
        i64 cb = sc_fork();
        if (cb < 0) { out_str("FAIL fork b\n"); return 3; }
        if (cb == 0) {
            sc_close(p[1]);
            sc_close(ready[0]);
            sc_close(ready[1]);
            // Block until A's execve closes p[1] via O_CLOEXEC!
            u8 buf[16];
            i64 n = sc_read(p[0], buf, sizeof(buf));
            if (n != 0) sc_exit(20);
            i64 m = sc_mmap(0, need_len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (m < 0) sc_exit(21);
            u64 a = (u64)m;
            for (u64 off = 0; off < need_len; off += PAGE) {
                *(volatile u64 *)(a + off) = r ^ off ^ 3;
            }
            sc_munmap(a, need_len);
            sc_exit(0);
        }

        i64 ca = sc_fork();
        if (ca < 0) { out_str("FAIL fork a\n"); return 4; }
        if (ca == 0) {
            sc_close(p[0]);
            sc_close(ready[0]);
            i64 m = sc_mmap(0, big_len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (m < 0) sc_exit(30);
            u64 a = (u64)m;
            for (u64 off = 0; off < big_len; off += PAGE) {
                *(volatile u64 *)(a + off) = r ^ off ^ 4;
            }
            u8 ok = 1;
            sc_write(ready[1], &ok, 1);
            sc_close(ready[1]);
            char *av[2] = { "/small", 0 };
            char *ev[1] = { 0 };
            sc_execve("/small", av, ev);
            sc_exit(31);
        }

        sc_close(p[0]);
        sc_close(p[1]);
        sc_close(ready[1]);
        u8 ok = 0;
        sc_read(ready[0], &ok, 1);
        sc_close(ready[0]);

        int sta = 0, stb = 0;
        sc_wait4(ca, &sta, 0);
        sc_wait4(cb, &stb, 0);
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
    out_kv("oks", (i64)oks);
    out_kv("kills", (i64)kills);
    return kills ? 1 : 0;
}
