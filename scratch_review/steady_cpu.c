#include "sys.h"
// Pure compute + getpid syscalls (allocates NO memory after startup) for container isolation test.
int cmain(int argc, char **argv) {
    u64 rounds = (argc > 1) ? parse_u64(argv[1]) : 500;
    u64 acc = 1;
    for (u64 r = 0; r < rounds; r++) {
        acc ^= (u64)sc_getpid();
        for (volatile u64 k = 0; k < 200000; k++) acc = acc * 1103515245UL + 12345UL;
    }
    out_kv("done", (i64)rounds);
    out_kv("acc", (i64)(acc & 0xffff));
    return 0;
}
