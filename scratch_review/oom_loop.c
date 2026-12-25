#include "sys.h"

int cmain(int argc, char **argv) {
    u64 rounds = (argc > 1) ? parse_u64(argv[1]) : 50;
    u64 mb = (argc > 2) ? parse_u64(argv[2]) : 200;
    u64 len = mb << 20;
    u64 killed = 0, enomem = 0, ok = 0;
    for (u64 r = 0; r < rounds; r++) {
        i64 c = sc_fork();
        if (c < 0) { enomem++; continue; }
        if (c == 0) {
            i64 m = sc_mmap(0, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (m < 0) sc_exit(42);
            u64 p = (u64)m;
            for (u64 off = 0; off < len; off += PAGE) *(volatile u64 *)(p + off) = r ^ off;
            sc_munmap(p, len);
            sc_exit(0);
        }
        int st = 0;
        sc_wait4(c, &st, 0);
        if (st == 0) ok++;
        else if ((st & 0x7f) == 0 && ((st >> 8) & 0xff) == 42) enomem++;
        else killed++;
    }
    out_kv("ok", (i64)ok);
    out_kv("enomem", (i64)enomem);
    out_kv("killed", (i64)killed);
    return 0;
}
