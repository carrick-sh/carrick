#include "sys.h"

// Container A for two-container OOM isolation test:
// fills `fill_mb` MiB, writes "R" to stdout (Wait: stdout is captured or piped,
// so we just loop checking pages while host fires OOM containers, or wait on stdin!).
// Wait: Linux container stdin is null (EOF immediately) in carrick slice 2!
// So wait using a short compute loop `spin_iters`, verifying pages after!

int cmain(int argc, char **argv) {
    u64 fill_mb = (argc > 1) ? parse_u64(argv[1]) : 16;
    u64 spin_iters = (argc > 2) ? parse_u64(argv[2]) : 200000000UL;
    u64 mode = (argc > 3) ? parse_u64(argv[3]) : 0; // 0 = hold & verify, 1 = munmap after print, 2 = exit after print
    u64 len = fill_mb << 20;

    i64 r = sc_mmap(0, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (r < 0) { out_str("HOLDER_MMAP_FAIL\n"); return 2; }
    u64 b = (u64)r;
    for (u64 off = 0; off < len; off += PAGE) {
        fill_page(b + off, 0xfeedface00000000UL ^ off);
    }
    out_str("READY\n");
    if (mode == 1) {
        sc_munmap(b, len);
        return 0;
    }
    if (mode == 2) {
        return 0;
    }
    for (volatile u64 i = 0; i < spin_iters; i++) {}
    for (u64 off = 0; off < len; off += PAGE) {
        if (!check_page(b + off, 0xfeedface00000000UL ^ off)) {
            out_str("HOLDER_CORRUPT\n");
            return 3;
        }
    }
    sc_munmap(b, len);
    out_str("HOLDER_OK\n");
    return 0;
}
