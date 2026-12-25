#include "sys.h"

// Push free frames right down to 0..leave (using exact probe that stops at OOM kill),
// then unmap middle of shared block (Rooms::lists = None), exit holder, and test:
// 1. MAP_FIXED (RW) over unmapped hole -> must be all zeros!
// 2. MAP_FIXED (PROT_NONE) then mprotect(RW) -> must be all zeros!
// 3. fork -> child maps hole -> must be all zeros!

int cmain(int argc, char **argv) {
    u64 max_pages = (argc > 1) ? parse_u64(argv[1]) : 8192;
    u64 leave = (argc > 2) ? parse_u64(argv[2]) : 2;
    u64 mode = (argc > 3) ? parse_u64(argv[3]) : 0;

    u64 sh = (u64)sc_mmap(0, BLOCK, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if ((i64)sh < 0) return 2;
    for (u64 i = 0; i < 32; i++) fill_page(sh + i * PAGE, 0xdead0000UL + i);

    int cgo[2]; sc_pipe2(cgo, 0);
    i64 holder = sc_fork();
    if (holder == 0) {
        sc_close(cgo[1]);
        u8 tok = 0; sc_read(cgo[0], &tok, 1);
        for (u64 i = 0; i < 32; i++) {
            if (!check_page(sh + i * PAGE, 0xdead0000UL + i)) sc_exit(40);
        }
        sc_exit(0);
    }
    sc_close(cgo[0]);

    // Measure exact free pages in ONE contiguous mapping (matching fill_base below!)
    u64 fill_base = 0x0000000200000000UL;
    int p[2]; sc_pipe2(p, 0);
    i64 probe = sc_fork();
    if (probe == 0) {
        sc_close(p[0]);
        i64 r = sc_mmap(fill_base, max_pages * PAGE, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
        if (r != (i64)fill_base) sc_exit(50);
        for (u64 i = 0; i < max_pages; i++) {
            u64 c = i;
            if ((i & 3) == 0 || i + 16 >= max_pages) sc_write(p[1], &c, 8);
            *(volatile u64 *)(fill_base + i * PAGE) = i + 1;
            c = i + 1;
            sc_write(p[1], &c, 8);
        }
        sc_exit(0);
    }
    sc_close(p[1]);
    u64 got = 0, tmp = 0;
    while (sc_read(p[0], &tmp, 8) == 8) got = tmp;
    sc_close(p[0]);
    int ps = 0; sc_wait4(probe, &ps, 0);
    out_kv("probe_got", (i64)got);
    out_kv("probe_st", ps);
    if (got < 64) return 3;

    // Fill `got - leave` pages in parent!
    u64 want = (got > leave) ? (got - leave) : 0;
    i64 fr = sc_mmap(fill_base, want * PAGE, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    if (fr != (i64)fill_base) { out_str("FILL_MMAP_FAIL\n"); return 4; }
    for (u64 i = 0; i < want; i++) {
        *(volatile u64 *)(fill_base + i * PAGE) = 0xfeed0000UL + i;
    }

    // Now test munmap of pages 4..8 of shared block while literally ~`leave` frames remain free!
    i64 um = sc_munmap(sh + 4 * PAGE, 4 * PAGE);
    out_kv("orphan_um", um);

    // Also try MAP_FIXED (new mapping needs a list frame!) while ~`leave` frames remain!
    i64 mf_tight = sc_mmap(sh + 4 * PAGE, 4 * PAGE, PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    out_kv("orphan_mf_tight", mf_tight < 0 ? mf_tight : 0);

    // Try fork while ~`leave` frames remain!
    i64 fk = sc_fork();
    if (fk == 0) {
        *(volatile u64 *)sh = 0x99;
        sc_exit(0);
    }
    if (fk > 0) { int fs = 0; sc_wait4(fk, &fs, 0); out_kv("orphan_fork_st", fs); }
    else out_kv("orphan_fork_ret", fk);

    // Try execve while ~`leave` frames remain!
    i64 fe = sc_fork();
    if (fe == 0) {
        char *av[2] = { "/small", 0 }; char *ev[1] = { 0 };
        i64 er = sc_execve("/small", av, ev);
        out_kv("orphan_exec_ret", er);
        sc_exit(0);
    }
    if (fe > 0) { int es = 0; sc_wait4(fe, &es, 0); out_kv("orphan_exec_st", es); }

    // Tell holder to check 0..32 and exit (making parent sole owner of the List with orphan pages!)
    u8 tok = 1; sc_write(cgo[1], &tok, 1); sc_close(cgo[1]);
    int hs = 0; sc_wait4(holder, &hs, 0);
    out_kv("holder_st", hs);

    // Release filler so we can check zeros cleanly!
    sc_munmap(fill_base, want * PAGE);

    if (mf_tight < 0) {
        if (mode == 0) {
            i64 m = sc_mmap(sh + 4 * PAGE, 4 * PAGE, PROT_READ | PROT_WRITE,
                            MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
            if (m != (i64)(sh + 4 * PAGE)) return 5;
        } else {
            i64 m = sc_mmap(sh + 4 * PAGE, 4 * PAGE, PROT_NONE,
                            MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
            if (m != (i64)(sh + 4 * PAGE)) return 5;
            if (sc_mprotect(sh + 4 * PAGE, 4 * PAGE, PROT_READ | PROT_WRITE) != 0) return 6;
        }
    }
    for (u64 i = 4; i < 8; i++) {
        if (!check_zero_page(sh + i * PAGE)) {
            out_str("ORPHAN_LEAK_NONZERO\n");
            return 7;
        }
    }
    for (u64 i = 0; i < 32; i++) {
        if (i >= 4 && i < 8) continue;
        if (!check_page(sh + i * PAGE, 0xdead0000UL + i)) {
            out_str("ORPHAN_CORRUPT\n");
            return 8;
        }
    }
    sc_munmap(sh, BLOCK);
    return hs == 0 ? 0 : 9;
}
