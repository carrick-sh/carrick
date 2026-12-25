#include "sys.h"

// Scan fresh pages in 256 KiB chunks, sparse 1 GiB page tables, brk growth,
// and untouched stack pages for ANY non-zero byte.
int cmain(int argc, char **argv) {
    u64 max_mb = (argc > 1) ? parse_u64(argv[1]) : 16;
    u64 chunk = 64 * PAGE;
    u64 nchunks = (max_mb << 20) / chunk;
    u64 leaked = 0;

    i64 pid = sc_fork();
    if (pid == 0) {
        for (u64 c = 0; c < nchunks; c++) {
            i64 r = sc_mmap(0, chunk, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (r < 0) sc_exit(0);
            u64 b = (u64)r;
            for (u64 i = 0; i < 64; i++) {
                volatile u64 *p = (volatile u64 *)(b + i * PAGE);
                for (u64 j = 0; j < PAGE / 8; j++) {
                    u64 v = p[j];
                    if (v != 0) {
                        out_str("LEAK_MMAP c="); out_u64(c);
                        out_str(" i="); out_u64(i);
                        out_str(" off="); out_u64(j * 8);
                        out_str(" val="); out_hex(v); out_c('\n');
                        sc_exit(10);
                    }
                }
            }
        }
        sc_exit(0);
    }
    int st = 0;
    sc_wait4(pid, &st, 0);
    if ((st & 0x7f) == 0 && ((st >> 8) & 0xff) != 0) return 10;

    // 2. Scan sparse mappings at 1 GiB spacing (reused page tables)
    for (u64 g = 1; g <= 128; g++) {
        u64 va = (g << 30);
        if (va >= USER_END) break;
        i64 r = sc_mmap(va, PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
        if (r != (i64)va) break;
        volatile u64 *p = (volatile u64 *)va;
        for (u64 j = 0; j < PAGE / 8; j++) {
            u64 v = p[j];
            if (v != 0) {
                out_str("LEAK_SPARSE g="); out_u64(g);
                out_str(" off="); out_u64(j * 8);
                out_str(" val="); out_hex(v); out_c('\n');
                leaked++;
                if (leaked >= 4) return 11;
            }
        }
    }
    for (u64 g = 1; g <= 128; g++) {
        u64 va = (g << 30);
        if (va >= USER_END) break;
        sc_munmap(va, PAGE);
    }

    // 3. Scan brk growth
    u64 hb = sc_brk(0);
    u64 start = (hb + PAGE - 1) & ~(PAGE - 1);
    u64 hb2 = sc_brk(start + 64 * PAGE);
    if (hb2 == start + 64 * PAGE) {
        for (u64 va = start; va < hb2; va += PAGE) {
            volatile u64 *p = (volatile u64 *)va;
            for (u64 j = 0; j < PAGE / 8; j++) {
                u64 v = p[j];
                if (v != 0) {
                    out_str("LEAK_BRK off="); out_u64(j * 8);
                    out_str(" val="); out_hex(v); out_c('\n');
                    return 12;
                }
            }
        }
        sc_brk(hb);
    }

    // 4. Scan untouched stack pages
    u64 sp_now;
    __asm__ volatile("mov %%rsp, %0" : "=r"(sp_now));
    u64 sp_page = (sp_now & ~(PAGE - 1)) - 2 * PAGE;
    for (u64 k = 0; k < 128; k++) {
        u64 va = sp_page - k * PAGE;
        volatile u64 *p = (volatile u64 *)va;
        for (u64 j = 0; j < PAGE / 8; j++) {
            u64 v = p[j];
            if (v != 0) {
                out_str("LEAK_STACK k="); out_u64(k);
                out_str(" off="); out_u64(j * 8);
                out_str(" val="); out_hex(v); out_c('\n');
                return 13;
            }
        }
    }

    return leaked ? 1 : 0;
}
