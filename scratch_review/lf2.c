#include "sys.h"

// Fill free RAM in 256 KiB chunks inside a child (so OOM kills child cleanly)
// and also dirty sparse page tables and a pipe.
int cmain(int argc, char **argv) {
    u64 max_mb = (argc > 1) ? parse_u64(argv[1]) : 16;
    u64 seed = (argc > 2) ? parse_u64(argv[2]) : 1;
    u64 tag = 0xdeadbeefcafebabeUL ^ (seed * 0x9e3779b97f4a7c15UL);
    u64 chunk = 64 * PAGE;
    u64 nchunks = (max_mb << 20) / chunk;

    i64 pid = sc_fork();
    if (pid == 0) {
        for (u64 c = 0; c < nchunks; c++) {
            i64 r = sc_mmap(0, chunk, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (r < 0) sc_exit(0);
            u64 b = (u64)r;
            for (u64 i = 0; i < 64; i++) {
                fill_page(b + i * PAGE, tag ^ (c * 64 + i));
            }
        }
        sc_exit(0);
    }
    out_str("a");
    int st = 0;
    sc_wait4(pid, &st, 0);
    out_str(st == 9 ? "b9" : "b0");

    i64 pid2 = sc_fork();
    if (pid2 == 0) {
        for (u64 g = 1; g <= 128; g++) {
            u64 va = (g << 30);
            if (va >= USER_END) break;
            i64 r = sc_mmap(va, PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
            if (r != (i64)va) break;
            fill_page(va, tag ^ (g << 20));
        }
        sc_exit(0);
    }
    out_str(pid2 < 0 ? "cx" : "c");
    sc_wait4(pid2, &st, 0);
    out_str(st == 9 ? "d9" : "d0");

    int p[2];
    if (sc_pipe2(p, O_NONBLOCK) == 0) {
        u8 buf[PAGE];
        for (u64 i = 0; i < PAGE / 8; i++) ((u64 *)buf)[i] = tag ^ 0x55aa55aa55aa55aaUL ^ i;
        for (int k = 0; k < 16; k++) {
            if (sc_write(p[1], buf, PAGE) <= 0) break;
        }
        sc_close(p[0]);
        sc_close(p[1]);
    }
    return 0;
}
