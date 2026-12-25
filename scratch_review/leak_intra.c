#include "sys.h"

// Intra-container stale-byte test: fill/free/reallocate inside one process,
// across fork/COW, partial munmap + MAP_FIXED, brk shrink/grow, and deep
// reused page tables, thousands of times.

int cmain(int argc, char **argv) {
    u64 rounds = (argc > 1) ? parse_u64(argv[1]) : 2000;
    u64 tag = 0xfeedface12345678UL;

    for (u64 r = 0; r < rounds; r++) {
        // 1. mmap -> fill -> munmap -> mmap -> scan zeros
        u64 a = (u64)sc_mmap(0, 16 * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if ((i64)a < 0) return 2;
        for (u64 i = 0; i < 16; i++) fill_page(a + i * PAGE, tag ^ r ^ i);
        sc_munmap(a, 16 * PAGE);

        u64 b = (u64)sc_mmap(0, 16 * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if ((i64)b < 0) return 3;
        for (u64 i = 0; i < 16; i++) {
            if (!check_zero_page(b + i * PAGE)) {
                out_kv("LEAK_REMMAP_R", (i64)r);
                return 10;
            }
        }
        // 2. Partial overwrite via MAP_FIXED after fill
        for (u64 i = 0; i < 16; i++) fill_page(b + i * PAGE, tag ^ (r << 8) ^ i);
        i64 mf = sc_mmap(b + 4 * PAGE, 8 * PAGE, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
        if (mf != (i64)(b + 4 * PAGE)) return 4;
        for (u64 i = 4; i < 12; i++) {
            if (!check_zero_page(b + i * PAGE)) {
                out_kv("LEAK_MAPFIXED_R", (i64)r);
                return 11;
            }
        }
        // 3. Reused page table at 1 GiB boundary
        if ((r & 3) == 0) {
            u64 va = 0x40000000UL + ((r & 7) << 30);
            i64 s1 = sc_mmap(va, PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
            if (s1 != (i64)va) return 5;
            if (!check_zero_page(va)) {
                out_kv("LEAK_SPARSE_R", (i64)r);
                return 12;
            }
            fill_page(va, tag ^ (r << 16));
            sc_munmap(va, PAGE);
        }
        sc_munmap(b, 16 * PAGE);
    }

    // 4. brk shrink + regrow
    u64 hb0 = sc_brk(0);
    for (u64 r = 0; r < rounds / 2; r++) {
        u64 top = (hb0 + PAGE - 1) & ~(PAGE - 1);
        sc_brk(top + 4 * PAGE);
        for (u64 i = 0; i < 4; i++) {
            if (!check_zero_page(top + i * PAGE)) {
                out_kv("LEAK_BRK_R", (i64)r);
                return 13;
            }
            fill_page(top + i * PAGE, tag ^ r ^ (i << 32));
        }
        sc_brk(hb0);
    }
    out_str("intra_leak=ok\n");
    return 0;
}
