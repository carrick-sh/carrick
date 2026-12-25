#include "sys.h"
// argv: victims rounds. Each victim has children that live on, a dead one that nobody waited for, and full pipes with a reader and a writer asleep. Then it wants all memory.
int cmain(int argc, char **argv) {
    (void)argc;
    u64 n = parse_u64(argv[1]), rounds = parse_u64(argv[2]), len = 200ull << 20, killed = 0, other = 0;
    for (u64 r = 0; r < rounds; r++) {
        i64 pid[8];
        for (u64 v = 0; v < n; v++) {
            pid[v] = sc_fork();
            if (pid[v]) continue;
            int a[2], b[2]; u8 c = 1;
            if (sc_pipe2(a, 0) || sc_pipe2(b, 0)) sc_exit(9);
            if (sc_fork() == 0) sc_exit(3);
            if (sc_fork() == 0) { sc_close(a[1]); sc_read(a[0], &c, 1); sc_exit(0); }
            if (sc_fork() == 0) { sc_close(b[0]); static u8 page[4096]; while (sc_write(b[1], page, 4096) > 0) {} sc_exit(0); }
            for (;;) {
                i64 m = sc_mmap(0, 8 << 20, 3, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
                if (m < 0) sc_exit(8);
                for (u64 o = 0; o < 8 << 20; o += PAGE) *(volatile u64 *)(m + o) = 1;
            }
        }
        for (u64 v = 0; v < n; v++) { if (pid[v] < 0) { other++; continue; } int st = 0; sc_wait4(pid[v], &st, 0); if ((st & 127) == 9) killed++; else other++; }
    }
    (void)len; out_kv("killed", (i64)killed); out_kv("other", (i64)other);
    return 0;
}
