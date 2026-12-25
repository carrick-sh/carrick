#include "sys.h"
// argv: workers pipes_per_worker rounds hold_mb
// Exhausts most RAM with pages, then all workers rapidly open/close pipes (64/128/256B heap pieces)
// and small mappings concurrently. Tests Heap::take retry after wait_prompt and Ref::drop on_its_way.
int cmain(int argc, char **argv) {
    u64 workers = (argc > 1) ? parse_u64(argv[1]) : 4;
    u64 pipes_n = (argc > 2) ? parse_u64(argv[2]) : 200;
    u64 rounds = (argc > 3) ? parse_u64(argv[3]) : 20;
    u64 hold_mb = (argc > 4) ? parse_u64(argv[4]) : 50;
    if (workers > 32) workers = 32;
    if (pipes_n > 400) pipes_n = 400;

    i64 m = sc_mmap(0, hold_mb << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (m < 0) return 2;
    u64 base = (u64)m;
    for (u64 off = 0; off < (hold_mb << 20); off += PAGE) *(volatile u64 *)(base + off) = off;

    i64 pids[32];
    for (u64 w = 0; w < workers; w++) {
        i64 c = sc_fork();
        if (c < 0) return 3;
        if (c == 0) {
            int fds[800];
            for (u64 r = 0; r < rounds; r++) {
                u64 got = 0;
                for (u64 i = 0; i < pipes_n; i++) {
                    int p[2];
                    if (sc_pipe2(p, 0) != 0) break;
                    fds[got++] = p[0];
                    fds[got++] = p[1];
                }
                i64 tm = sc_mmap(0, 8 * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
                if (tm >= 0) {
                    for (u64 k = 0; k < 8; k++) *(volatile u64 *)((u64)tm + k * PAGE) = w ^ r ^ k;
                    sc_munmap((u64)tm, 8 * PAGE);
                }
                for (u64 i = 0; i < got; i++) sc_close(fds[i]);
            }
            sc_exit(0);
        }
        pids[w] = c;
    }
    u64 ok = 0, fail = 0;
    for (u64 w = 0; w < workers; w++) {
        int st = 0;
        sc_wait4(pids[w], &st, 0);
        if (st == 0) ok++; else fail++;
    }
    sc_munmap(base, hold_mb << 20);
    out_kv("ok", (i64)ok);
    out_kv("fail", (i64)fail);
    return fail ? 1 : 0;
}
