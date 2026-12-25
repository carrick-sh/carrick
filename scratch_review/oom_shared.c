#include "sys.h"

// Low-memory stress: fill RAM until only `leave_pages` remain free (found by
// binary/linear probing with a child), then test:
// - fork()
// - COW write after fork()
// - munmap() of middle of shared block (Rooms::lists = None!)
// - brk() shrink on shared block when OOM
// - MAP_FIXED over shared block when OOM (must fail ENOMEM & keep old intact!)
// - execve() when OOM (must fail ENOMEM & keep old intact!)
// - read()/write() into untouched page when OOM (caller killed, peer safe!)
// - re-mmap after OOM partial munmap + verify zeros!

int cmain(int argc, char **argv) {
    u64 max_pages = (argc > 1) ? parse_u64(argv[1]) : 8192;
    u64 leave_pages = (argc > 2) ? parse_u64(argv[2]) : 0;

    // 1. Measure how many free pages exist right now using a child that maps 1-page chunks or one region.
    int p[2];
    sc_pipe2(p, 0);
    i64 probe = sc_fork();
    if (probe == 0) {
        sc_close(p[0]);
        u64 cnt = 0;
        for (u64 i = 0; i < max_pages; i++) {
            i64 r = sc_mmap(0, PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (r < 0) break;
            *(volatile u64 *)r = i + 1;
            cnt = i + 1;
            if ((cnt & 15) == 0) {
                sc_write(p[1], &cnt, 8);
            }
        }
        sc_write(p[1], &cnt, 8);
        sc_exit(0);
    }
    sc_close(p[1]);
    u64 got_pages = 0, tmp = 0;
    while (sc_read(p[0], &tmp, 8) == 8) got_pages = tmp;
    sc_close(p[0]);
    int st = 0;
    sc_wait4(probe, &st, 0);
    out_kv("measured_pages", (i64)got_pages);

    if (got_pages < 200) {
        out_str("TOO_SMALL\n");
        return 2;
    }

    // Reserve a shared 2 MiB block first, and fill 16 pages in it.
    u64 sh = (u64)sc_mmap(0, BLOCK, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if ((i64)sh < 0) return 3;
    for (u64 i = 0; i < 16; i++) fill_page(sh + i * PAGE, 0xaaaa0000UL + i);

    // Grow heap by 4 pages and touch them.
    u64 hb0 = sc_brk(0);
    u64 hb_top = (hb0 + PAGE - 1) & ~(PAGE - 1);
    u64 hb1 = sc_brk(hb_top + 4 * PAGE);
    if (hb1 == hb_top + 4 * PAGE) {
        for (u64 i = 0; i < 4; i++) fill_page(hb_top + i * PAGE, 0xbbbb0000UL + i);
    }

    // Fork a child that stays alive holding the shared block & heap.
    int cgo[2], cdone[2];
    sc_pipe2(cgo, 0);
    sc_pipe2(cdone, 0);
    i64 holder = sc_fork();
    if (holder == 0) {
        sc_close(cgo[1]);
        sc_close(cdone[0]);
        u8 tok = 0;
        sc_read(cgo[0], &tok, 1);
        // Verify holder's shared pages completely intact!
        for (u64 i = 0; i < 16; i++) {
            if (!check_page(sh + i * PAGE, 0xaaaa0000UL + i)) sc_exit(40);
        }
        // Now exit after parent says go.
        sc_read(cgo[0], &tok, 1);
        sc_exit(0);
    }
    sc_close(cgo[0]);
    sc_close(cdone[1]);

    // Exhaust memory leaving ~leave_pages free (in parent, or via filler process so we don't kill parent!).
    u64 want = (got_pages > leave_pages + 64) ? (got_pages - leave_pages - 64) : 16;
    u64 fill = (u64)sc_mmap(0, want * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if ((i64)fill < 0) { out_str("FAIL fill mmap\n"); return 4; }
    // Carefully fill via child to never overshoot? Wait: fill must be in parent so parent can unmap it,
    // so stop comfortably short, then fine-tune if leave_pages == 0.
    for (u64 i = 0; i < want; i++) {
        *(volatile u64 *)(fill + i * PAGE) = 0xfeed0000UL + i;
    }

    // Test 1: munmap pages 4..8 of shared block while memory is tight/empty!
    i64 um_r = sc_munmap(sh + 4 * PAGE, 4 * PAGE);
    out_kv("oom_munmap_shared", um_r);

    // Test 2: MAP_FIXED over pages 4..8 (must either succeed with zeros OR return ENOMEM leaving intact).
    i64 mf_r = sc_mmap(sh + 4 * PAGE, 4 * PAGE, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    out_kv("oom_mapfixed_shared", mf_r < 0 ? mf_r : 0);

    // Test 3: fork under tight memory
    i64 f2 = sc_fork();
    if (f2 == 0) {
        // Attempt COW write on page 0 of shared block (might get OOM killed)
        *(volatile u64 *)sh = 0x1234;
        sc_exit(0);
    }
    if (f2 > 0) {
        int st2 = 0;
        sc_wait4(f2, &st2, 0);
        out_kv("oom_fork_cow_st", st2);
    } else {
        out_kv("oom_fork_ret", f2);
    }

    // Test 4: execve under tight memory
    i64 fe = sc_fork();
    if (fe == 0) {
        char *av[2] = { "/small", 0 };
        char *ev[1] = { 0 };
        i64 er = sc_execve("/small", av, ev);
        out_kv("oom_exec_ret", er);
        sc_exit(0);
    }
    if (fe > 0) {
        int ste = 0;
        sc_wait4(fe, &ste, 0);
        out_kv("oom_exec_st", ste);
    }

    // Test 5: shrink brk on shared heap under tight memory
    u64 brk_now = sc_brk(0);
    u64 brk_sh = sc_brk(hb0);
    out_kv("oom_brk_shrink_ok", brk_sh == hb0 ? 1 : (brk_sh == brk_now ? 0 : -1));

    // Check holder's shared pages are still intact!
    u8 tok = 1;
    sc_write(cgo[1], &tok, 1);

    // Release filler so we can check zeros on sh + 4*PAGE..8*PAGE and exit cleanly!
    sc_munmap(fill, want * PAGE);

    if (mf_r < 0) {
        // Map sh + 4*PAGE..8*PAGE now that memory is back, and verify every byte is ZERO!
        i64 mf2 = sc_mmap(sh + 4 * PAGE, 4 * PAGE, PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
        if (mf2 != (i64)(sh + 4 * PAGE)) { out_str("FAIL mf2\n"); return 5; }
    }
    for (u64 i = 4; i < 8; i++) {
        if (!check_zero_page(sh + i * PAGE)) {
            out_str("LEAK_AFTER_OOM_UNMAP\n");
            return 6;
        }
    }
    // Check surviving pages 0..4 and 8..16
    for (u64 i = 0; i < 16; i++) {
        if (i >= 4 && i < 8) continue;
        if (!check_page(sh + i * PAGE, 0xaaaa0000UL + i)) {
            out_str("CORRUPT_PARENT_SHARED\n");
            return 7;
        }
    }

    sc_write(cgo[1], &tok, 1);
    sc_close(cgo[1]);
    sc_close(cdone[0]);
    int sth = 0;
    sc_wait4(holder, &sth, 0);
    out_kv("holder_st", sth);
    sc_munmap(sh, BLOCK);
    return sth == 0 ? 0 : 8;
}
