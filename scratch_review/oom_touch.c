#include "sys.h"

int cmain(int argc, char **argv) {
    u64 mb = (argc > 1) ? parse_u64(argv[1]) : 8;
    u64 len = mb << 20;
    i64 r = sc_mmap(0, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (r < 0) { out_kv("TOUCH_MMAP", r); return 12; }
    u64 b = (u64)r;
    for (u64 off = 0; off < len; off += PAGE) {
        *(volatile u64 *)(b + off) = 0x12345678UL ^ off;
    }
    sc_munmap(b, len);
    out_str("TOUCH_OK\n");
    return 0;
}
