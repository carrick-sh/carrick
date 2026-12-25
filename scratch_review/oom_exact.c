#include "sys.h"

// True tight-RAM test: pushes free memory down to ~0..leave_pages using 1-page
// allocations so Rooms::new, fork, COW write, execve, MAP_FIXED, brk shrink,
// and read/write into untouched/COW pages actually hit NoMemory!

int cmain(int argc, char **argv) {
    u64 max_pages = (argc > 1) ? parse_u64(argv[1]) : 8192;
    u64 leave_pages = (argc > 2) ? parse_u64(argv[2]) : 0;

    // Set up a shared 2 MiB block with 32 touched pages and a 4-page heap first.
    u64 sh = (u64)sc_mmap(0, BLOCK, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if ((i64)sh < 0) return 3;
    for (u64 i = 0; i < 32; i++) fill_page(sh + i * PAGE, 0xaaaa0000UL + i);

    u64 hb0 = sc_brk(0);
    u64 hb_top = (hb0 + PAGE - 1) & ~(PAGE - 1);
    u64 hb1 = sc_brk(hb_top + 4 * PAGE);
    if (hb1 != hb_top + 4 * PAGE) return 4;
    for (u64 i = 0; i < 4; i++) fill_page(hb_top + i * PAGE, 0xbbbb0000UL + i);

    // Fork holder that will ALSO unmap pages 4..8 on command so orphan pages can happen on both sides!
    int cgo[2], cdone[2];
    sc_pipe2(cgo, 0);
    sc_pipe2(cdone, 0);
    i64 holder = sc_fork();
    if (holder == 0) {
        sc_close(cgo[1]);
        sc_close(cdone[0]);
        u8 tok = 0;
        sc_read(cgo[0], &tok, 1);
        // Verify holder's pages 0..32 intact
        for (u64 i = 0; i < 32; i++) {
            if (!check_page(sh + i * PAGE, 0xaaaa0000UL + i)) sc_exit(40);
        }
        // Holder ALSO unmaps sh + 4*PAGE..8*PAGE while RAM is tight!
        i64 hu = sc_munmap(sh + 4 * PAGE, 4 * PAGE);
        sc_write(cdone[1], &hu, 8);
        sc_read(cgo[0], &tok, 1);
        // Verify surviving pages 0..4 and 8..32 still intact!
        for (u64 i = 0; i < 32; i++) {
            if (i >= 4 && i < 8) continue;
            if (!check_page(sh + i * PAGE, 0xaaaa0000UL + i)) sc_exit(41);
        }
        sc_exit(0);
    }
    sc_close(cgo[0]);
    sc_close(cdone[1]);

    // Measure how many pages remain free right now using a probe child that maps 1 page at a time.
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
            if ((cnt & 7) == 0) sc_write(p[1], &cnt, 8);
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
    out_kv("measured_after_holder", (i64)got_pages);
    if (got_pages < 200) { out_str("TOO_SMALL\n"); return 2; }

    // Map a contiguous region of `want` pages in parent, touching page-by-page carefully.
    // We use a fixed address well away from sh and heap so we only need 1-2 PT pages.
    u64 target = (got_pages > leave_pages) ? (got_pages - leave_pages) : 0;
    u64 fill_base = 0x0000000200000000UL;
    // Map one page at a time? Wait: 1-page mappings consume List nodes too; mapping one big region
    // leaves more RAM pressure on user frames! Let's map target pages in one region (if refused, back off).
    u64 filled = 0;
    while (target > 16) {
        i64 r = sc_mmap(fill_base, target * PAGE, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
        if (r == (i64)fill_base) break;
        target -= 16;
    }
    // Wait: if we touch all `target` pages when leave_pages==0, parent itself could get OOM killed.
    // So touch `target` in chunks leaving a small safety check? No, leave_pages=0 is tested via
    // leave=0..32 and we check whether parent survives or gets OutOfMemory cleanly (no leak!).
    for (u64 i = 0; i < target; i++) {
        *(volatile u64 *)(fill_base + i * PAGE) = 0xfeed0000UL + i;
        filled = i + 1;
    }
    out_kv("filled", (i64)filled);

    // 1. Parent unmaps sh + 4..8 (middle of shared block) under tight memory!
    i64 um_r = sc_munmap(sh + 4 * PAGE, 4 * PAGE);
    out_kv("um_parent", um_r);

    // 2. Ask holder to verify 0..32 and also unmap sh + 4..8 under tight memory!
    u8 tok = 1;
    sc_write(cgo[1], &tok, 1);
    i64 hu = -999;
    sc_read(cdone[0], &hu, 8);
    out_kv("um_holder", hu);

    // 3. Parent tries MAP_FIXED over sh + 4..8
    i64 mf_r = sc_mmap(sh + 4 * PAGE, 4 * PAGE, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    out_kv("mapfixed_r", mf_r < 0 ? mf_r : 0);

    // 4. Parent tries fork()
    i64 f2 = sc_fork();
    if (f2 == 0) {
        *(volatile u64 *)sh = 0x1234;
        sc_exit(0);
    }
    if (f2 > 0) {
        int st2 = 0; sc_wait4(f2, &st2, 0);
        out_kv("fork_cow_st", st2);
    } else {
        out_kv("fork_ret", f2);
    }

    // 5. Parent tries execve in a child (if fork works); also test read/write into untouched/COW page!
    i64 f3 = sc_fork();
    if (f3 == 0) {
        char *av[2] = { "/small", 0 };
        char *ev[1] = { 0 };
        i64 er = sc_execve("/small", av, ev);
        out_kv("exec_ret", er);
        sc_exit(0);
    }
    if (f3 > 0) {
        int st3 = 0; sc_wait4(f3, &st3, 0);
        out_kv("exec_st", st3);
    } else {
        out_kv("exec_fork_ret", f3);
    }

    // 6. Test read()/write() into untouched page (sh + 100*PAGE) and COW page (sh + 0) in a child!
    i64 f4 = sc_fork();
    if (f4 == 0) {
        int wp[2];
        if (sc_pipe2(wp, 0) == 0) {
            u8 one[64]; for (int k = 0; k < 64; k++) one[k] = 0x55;
            sc_write(wp[1], one, 64);
            // Read into COW page sh+0
            i64 rr = sc_read(wp[0], (void *)sh, 64);
            out_kv("rw_cow_r", rr);
            // Write from untouched page sh + 100*PAGE
            i64 ww = sc_write(wp[1], (void *)(sh + 100 * PAGE), 64);
            out_kv("rw_untouched_w", ww);
            sc_close(wp[0]); sc_close(wp[1]);
        }
        sc_exit(0);
    }
    if (f4 > 0) {
        int st4 = 0; sc_wait4(f4, &st4, 0);
        out_kv("rw_child_st", st4);
    }

    // 7. Shrink brk on shared heap under tight memory
    u64 brk_now = sc_brk(0);
    u64 brk_sh = sc_brk(hb0);
    out_kv("brk_shrink_ok", brk_sh == hb0 ? 1 : (brk_sh == brk_now ? 0 : -1));

    // Free filler!
    sc_munmap(fill_base, filled * PAGE);

    // Re-map sh + 4..8 if needed and verify ALL zeros!
    if (mf_r < 0) {
        i64 mf2 = sc_mmap(sh + 4 * PAGE, 4 * PAGE, PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
        if (mf2 != (i64)(sh + 4 * PAGE)) { out_str("FAIL mf2\n"); return 5; }
    }
    for (u64 i = 4; i < 8; i++) {
        if (!check_zero_page(sh + i * PAGE)) {
            out_str("LEAK_AFTER_EXACT_OOM\n");
            return 6;
        }
    }
    // Check surviving pages 0..4 and 8..32 (also verifying rw_cow child didn't corrupt parent!)
    for (u64 i = 0; i < 32; i++) {
        if (i >= 4 && i < 8) continue;
        if (!check_page(sh + i * PAGE, 0xaaaa0000UL + i)) {
            out_str("CORRUPT_PARENT\n");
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
