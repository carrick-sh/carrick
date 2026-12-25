#include "sys.h"

int cmain(int argc, char **argv) {
    u64 rounds = (argc > 1) ? parse_u64(argv[1]) : 100;
    u64 acc = 1;
    for (u64 r = 0; r < rounds; r++) {
        i64 m = sc_mmap(0, 64 * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (m < 0) {
            out_kv("fail_r", (i64)r);
            return 1;
        }
        u64 p = (u64)m;
        for (u64 i = 0; i < 64; i++) *(volatile u64 *)(p + i * PAGE) = r + i;
        for (u64 i = 0; i < 64; i++) acc += *(volatile u64 *)(p + i * PAGE);
        sc_munmap(p, 64 * PAGE);
        for (volatile u64 k = 0; k < 200000; k++) acc = acc * 1103515245UL + 12345UL;
    }
    out_kv("done", (i64)rounds);
    out_kv("acc", (i64)(acc & 0xffff));
    return 0;
}
