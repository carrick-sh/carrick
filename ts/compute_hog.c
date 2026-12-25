#include "sys.h"
// argv: workers rounds
// Half the workers allocate/touch/unmap 60MB in 256MB machine then spin purely in user mode;
// other half continuously run pipe_exec_oom-like alloc/exec/free!
int cmain(int argc, char **argv) {
    u64 workers = (argc > 1) ? parse_u64(argv[1]) : 4;
    u64 rounds = (argc > 2) ? parse_u64(argv[2]) : 10;
    if (workers > 16) workers = 16;
    i64 pids[16];
    for (u64 w = 0; w < workers; w++) {
        i64 c = sc_fork();
        if (c < 0) return 2;
        if (c == 0) {
            if (w & 1) {
                // Spin purely in user mode after freeing 60MB
                i64 m = sc_mmap(0, 60 << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
                if (m >= 0) {
                    u64 p = (u64)m;
                    for (u64 off = 0; off < (60 << 20); off += PAGE) *(volatile u64 *)(p + off) = off;
                    sc_munmap(p, 60 << 20);
                }
                volatile u64 a = 1;
                for (u64 i = 0; i < 80000000UL; i++) a = a * 6364136223846793005UL + 1442695040888963407UL;
                sc_exit(a == 0 ? 9 : 0);
            } else {
                for (u64 r = 0; r < rounds; r++) {
                    i64 m = sc_mmap(0, 48 << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
                    if (m < 0) sc_exit(11);
                    u64 p = (u64)m;
                    for (u64 off = 0; off < (48 << 20); off += PAGE) *(volatile u64 *)(p + off) = w ^ r ^ off;
                    sc_munmap(p, 48 << 20);
                }
                sc_exit(0);
            }
        }
        pids[w] = c;
    }
    u64 ok = 0, fail = 0;
    for (u64 w = 0; w < workers; w++) {
        int st = 0; sc_wait4(pids[w], &st, 0);
        if (st == 0) ok++; else fail++;
    }
    out_kv("ok", (i64)ok);
    out_kv("fail", (i64)fail);
    return fail ? 1 : 0;
}
