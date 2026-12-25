#include "sys.h"

// Guarantees hitting Rooms::new -> lists = [None, None] on Becomes::Free:
// holds 16 shared 2 MiB blocks with `holder`, exhausts RAM down to `leave` frames
// (measured with exact probe hitting SIGKILL), then unmaps middle of ALL 16 shared
// blocks (consuming any residual free frames until `lists = None` MUST happen).
// Then exits `holder`, frees filler, re-maps all 16 holes (RW or NONE->RW), and
// verifies every single byte is ZERO and surviving pages are intact!

int cmain(int argc, char **argv) {
    u64 max_pages = (argc > 1) ? parse_u64(argv[1]) : 1800;
    u64 leave = (argc > 2) ? parse_u64(argv[2]) : 0;
    u64 mode = (argc > 3) ? parse_u64(argv[3]) : 0;
    const u64 N = 16;

    u64 sh = (u64)sc_mmap(0, N * BLOCK, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if ((i64)sh < 0) return 2;
    for (u64 b = 0; b < N; b++) {
        fill_page(sh + b * BLOCK + 0 * PAGE, 0xaa000000UL ^ b);
        fill_page(sh + b * BLOCK + 4 * PAGE, 0xbb000000UL ^ b);
        fill_page(sh + b * BLOCK + 8 * PAGE, 0xcc000000UL ^ b);
    }

    int cgo[2]; sc_pipe2(cgo, 0);
    i64 holder = sc_fork();
    if (holder == 0) {
        sc_close(cgo[1]);
        u8 tok = 0; sc_read(cgo[0], &tok, 1);
        for (u64 b = 0; b < N; b++) {
            if (!check_page(sh + b * BLOCK + 0 * PAGE, 0xaa000000UL ^ b)) sc_exit(40);
            if (!check_page(sh + b * BLOCK + 4 * PAGE, 0xbb000000UL ^ b)) sc_exit(41);
            if (!check_page(sh + b * BLOCK + 8 * PAGE, 0xcc000000UL ^ b)) sc_exit(42);
        }
        sc_exit(0);
    }
    sc_close(cgo[0]);

    u64 fill_base = 0x0000000200000000UL;
    int p[2]; sc_pipe2(p, 0);
    i64 probe = sc_fork();
    if (probe == 0) {
        sc_close(p[0]);
        i64 r = sc_mmap(fill_base, max_pages * PAGE, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
        if (r != (i64)fill_base) sc_exit(50);
        for (u64 i = 0; i < max_pages; i++) {
            *(volatile u64 *)(fill_base + i * PAGE) = i + 1;
            u64 c = i + 1;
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

    u64 want = (got > leave) ? (got - leave) : 0;
    i64 fr = sc_mmap(fill_base, want * PAGE, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    if (fr != (i64)fill_base) return 4;
    for (u64 i = 0; i < want; i++) *(volatile u64 *)(fill_base + i * PAGE) = 0xfeed0000UL + i;

    // Unmap page 4 of ALL 16 shared blocks!
    // Since holder keeps all 16 blocks alive, NO page can be freed back; each own_list
    // consumes 1 frame until Frames::free hits 0 and Rooms::lists MUST become None!
    i64 um_bad = 0;
    for (u64 b = 0; b < N; b++) {
        i64 r = sc_munmap(sh + b * BLOCK + 4 * PAGE, PAGE);
        if (r != 0) um_bad++;
    }
    out_kv("um_bad", um_bad);

    // Also verify MAP_FIXED fails with ENOMEM once frames are truly 0!
    i64 mf_fail = 0;
    for (u64 b = 0; b < N; b++) {
        i64 r = sc_mmap(sh + b * BLOCK + 4 * PAGE, PAGE, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
        if (r < 0) mf_fail++;
    }
    out_kv("mf_tight_fails", mf_fail);

    // Also try fork() while frames are truly 0 (must return -12 or child dies cleanly)
    i64 fk = sc_fork();
    if (fk == 0) { *(volatile u64 *)sh = 0x99; sc_exit(0); }
    if (fk > 0) { int fs = 0; sc_wait4(fk, &fs, 0); out_kv("fk_st", fs); }
    else out_kv("fk_ret", fk);

    // Exit holder -> parent becomes SOLE owner of all 16 blocks (including orphan page 4!).
    u8 tok = 1; sc_write(cgo[1], &tok, 1); sc_close(cgo[1]);
    int hs = 0; sc_wait4(holder, &hs, 0);
    out_kv("holder_st", hs);

    // Release filler!
    sc_munmap(fill_base, want * PAGE);

    // Now re-map ALL 16 page-4 holes (using mode 0: RW, mode 1: NONE->RW) and check zeros!
    for (u64 b = 0; b < N; b++) {
        u64 va = sh + b * BLOCK + 4 * PAGE;
        // First unmap if mf_tight succeeded on this block, so we test clean remap? No,
        // if mf_tight succeeded it already mapped zeros; if it failed, it's a hole with orphan page 4!
        if (mode == 0) {
            i64 m = sc_mmap(va, PAGE, PROT_READ | PROT_WRITE,
                            MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
            if (m != (i64)va) return 5;
        } else {
            i64 m = sc_mmap(va, PAGE, PROT_NONE,
                            MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
            if (m != (i64)va) return 5;
            if (sc_mprotect(va, PAGE, PROT_READ | PROT_WRITE) != 0) return 6;
        }
        if (!check_zero_page(va)) {
            out_str("ORPHAN2_LEAK\n");
            return 7;
        }
        if (!check_page(sh + b * BLOCK + 0 * PAGE, 0xaa000000UL ^ b)) return 8;
        if (!check_page(sh + b * BLOCK + 8 * PAGE, 0xcc000000UL ^ b)) return 9;
    }
    sc_munmap(sh, N * BLOCK);
    return hs == 0 ? 0 : 10;
}
