#include "sys.h"

static void log_r(const char *name, i64 r) {
    out_str(name); out_c('=');
    if (r >= 0x10000L) out_hex((u64)r); else out_i64(r);
    out_c('\n');
}

static i64 probe_child(int (*fn)(u64), u64 arg) {
    i64 pid = sc_fork();
    if (pid < 0) return -999;
    if (pid == 0) sc_exit(fn(arg));
    int st = 0;
    sc_wait4(pid, &st, 0);
    if ((st & 0x7f) != 0) return -(i64)(st & 0x7f);
    return (st >> 8) & 0xff;
}

static int probe_w(u64 a) { *(volatile u8 *)a = 0x42; return 0; }
static int probe_r(u64 a) { volatile u8 x = *(volatile u8 *)a; (void)x; return 0; }

// Checkerboard of 150 mappings across >2 pieces (AT_ONCE=64).
static int test_checkerboard(void) {
    u64 base = 0x0000000080000000UL; // 2 GiB
    const u64 N = 150;
    u64 len = N * PAGE;
    i64 r = sc_mmap(base, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    if (r != (i64)base) { log_r("chk_mmap_fail", r); return 1; }
    // Alternate RW and RO so there are 150 distinct mappings!
    for (u64 i = 0; i < N; i++) {
        fill_page(base + i * PAGE, 0x7700 + i);
        if (i & 1) {
            if (sc_mprotect(base + i * PAGE, PAGE, PROT_READ) != 0) return 2;
        }
    }
    // Fork so it spans multiple pieces AND shared block!
    i64 c = sc_fork();
    if (c == 0) {
        // Punch hole at mapping #100, then mprotect [0..N) to PROT_READ|PROT_EXEC!
        sc_munmap(base + 100 * PAGE, PAGE);
        i64 mp = sc_mprotect(base, len, PROT_READ);
        log_r("chk_mprot_hole100", mp);
        // Check mapping #0, #98 (before hole) are RO, and #102 (after hole) is still RW!
        log_r("chk_p0_w", probe_child(probe_w, base));
        log_r("chk_p98_w", probe_child(probe_w, base + 98 * PAGE));
        log_r("chk_p102_w", probe_child(probe_w, base + 102 * PAGE));
        // Now verify bytes intact at #0, #99, #101, #149
        int bad = 0;
        for (u64 i = 0; i < N; i++) {
            if (i == 100) continue;
            if (!check_page(base + i * PAGE, 0x7700 + i)) bad++;
        }
        log_r("chk_bytes_bad", bad);
        // Now overwrite all 150 mappings with a single MAP_FIXED!
        i64 ov = sc_mmap(base, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
        log_r("chk_mapfixed_all", ov == (i64)base ? 0 : ov);
        int zbad = 0;
        for (u64 i = 0; i < N; i++) {
            if (!check_zero_page(base + i * PAGE)) zbad++;
        }
        log_r("chk_zero_bad", zbad);
        sc_munmap(base, len);
        sc_exit(0);
    }
    int st = 0; sc_wait4(c, &st, 0);
    log_r("chk_child_st", st);
    // Parent's 150 mappings must be untouched!
    int pbad = 0;
    for (u64 i = 0; i < N; i++) {
        if (!check_page(base + i * PAGE, 0x7700 + i)) pbad++;
    }
    log_r("chk_parent_bad", pbad);
    // Also test munmap of all 150 mappings in one call!
    log_r("chk_parent_munmap", sc_munmap(base, len));
    return (st || pbad) ? 1 : 0;
}

// PML4 and PDPT boundary crossings (shared & private)
static int test_boundaries(void) {
    u64 b_pdpt = 0x000000003ffff000UL; // crosses 1 GiB
    u64 b_pml4 = 0x0000007ffffff000UL; // crosses 512 GiB
    i64 r1 = sc_mmap(b_pdpt, 4 * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    i64 r2 = sc_mmap(b_pml4, 4 * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    if (r1 != (i64)b_pdpt || r2 != (i64)b_pml4) { log_r("bnd_mmap_fail", 1); return 1; }
    for (u64 i = 0; i < 4; i++) {
        fill_page(b_pdpt + i * PAGE, 0xaa00 + i);
        fill_page(b_pml4 + i * PAGE, 0xbb00 + i);
    }
    i64 c = sc_fork();
    if (c == 0) {
        for (u64 i = 0; i < 4; i++) {
            if (!check_page(b_pdpt + i * PAGE, 0xaa00 + i)) sc_exit(10);
            if (!check_page(b_pml4 + i * PAGE, 0xbb00 + i)) sc_exit(11);
        }
        // Mutate across boundary
        fill_page(b_pdpt + PAGE, 0xcc01);
        fill_page(b_pml4 + PAGE, 0xdd01);
        // Unmap lower half, keep upper half
        sc_munmap(b_pdpt, 2 * PAGE);
        sc_munmap(b_pml4, 2 * PAGE);
        if (!check_page(b_pdpt + 2 * PAGE, 0xaa02)) sc_exit(12);
        if (!check_page(b_pml4 + 2 * PAGE, 0xbb02)) sc_exit(13);
        sc_munmap(b_pdpt + 2 * PAGE, 2 * PAGE);
        sc_munmap(b_pml4 + 2 * PAGE, 2 * PAGE);
        // Verify unmapped fault
        if (probe_child(probe_r, b_pml4) != -11) sc_exit(14);
        sc_exit(0);
    }
    int st = 0; sc_wait4(c, &st, 0);
    log_r("bnd_child_st", st);
    int bad = 0;
    for (u64 i = 0; i < 4; i++) {
        if (!check_page(b_pdpt + i * PAGE, 0xaa00 + i)) bad++;
        if (!check_page(b_pml4 + i * PAGE, 0xbb00 + i)) bad++;
    }
    log_r("bnd_parent_bad", bad);
    sc_munmap(b_pdpt, 4 * PAGE);
    sc_munmap(b_pml4, 4 * PAGE);
    return (st || bad) ? 1 : 0;
}

// brk COW across fork: parent shrinks & regrows, child keeps data!
static int test_brk_fork(void) {
    u64 hb0 = sc_brk(0);
    u64 top = (hb0 + PAGE - 1) & ~(PAGE - 1);
    u64 hb1 = sc_brk(top + 8 * PAGE);
    if (hb1 != top + 8 * PAGE) { log_r("brk_fork_grow_fail", 1); return 1; }
    for (u64 i = 0; i < 8; i++) fill_page(top + i * PAGE, 0x3300 + i);
    int go[2]; sc_pipe2(go, 0);
    i64 c = sc_fork();
    if (c == 0) {
        sc_close(go[1]);
        u8 b = 0; sc_read(go[0], &b, 1); sc_close(go[0]);
        for (u64 i = 0; i < 8; i++) {
            if (!check_page(top + i * PAGE, 0x3300 + i)) sc_exit(20 + (int)i);
        }
        sc_exit(0);
    }
    sc_close(go[0]);
    // Parent shrinks half of heap, regrows it, verifies zeros!
    u64 s1 = sc_brk(top + 4 * PAGE);
    log_r("brk_fork_shrink", s1 == top + 4 * PAGE ? 0 : 1);
    u64 s2 = sc_brk(top + 8 * PAGE);
    log_r("brk_fork_regrow", s2 == top + 8 * PAGE ? 0 : 1);
    int zbad = 0;
    for (u64 i = 4; i < 8; i++) if (!check_zero_page(top + i * PAGE)) zbad++;
    log_r("brk_fork_zero_bad", zbad);
    u8 tok = 1; sc_write(go[1], &tok, 1); sc_close(go[1]);
    int st = 0; sc_wait4(c, &st, 0);
    log_r("brk_fork_child_st", st);
    sc_brk(hb0);
    return (st || zbad) ? 1 : 0;
}

// Partial mprotect failure under RLIMIT_DATA: mapping 1 upgrades, mapping 2 fails ENOMEM!
static int probe_mprot_data_partial(u64 unused) {
    (void)unused;
    u64 base = 0x0000000090000000UL;
    sc_mmap(base, 2 * PAGE, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    sc_mmap(base + 2 * PAGE, 2 * PAGE, PROT_READ | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    // RLIMIT_DATA = 2 pages -> first mapping (2p) fits, second (2p) fails!
    struct rlimit64 lim = { 2 * PAGE, 2 * PAGE };
    sc_prlimit64(0, RLIMIT_DATA, &lim, 0);
    i64 r = sc_mprotect(base, 4 * PAGE, PROT_READ | PROT_WRITE);
    log_r("mprot_data_part_ret", r);
    log_r("mprot_data_part_p0_w", probe_child(probe_w, base));
    log_r("mprot_data_part_p2_w", probe_child(probe_w, base + 2 * PAGE));
    sc_munmap(base, 4 * PAGE);
    return 0;
}

// brk shrink when RLIMIT_DATA is lower than current heap (documented diff on carrick)
static int probe_brk_below_data(u64 unused) {
    (void)unused;
    u64 hb0 = sc_brk(0);
    u64 top = (hb0 + PAGE - 1) & ~(PAGE - 1);
    sc_brk(top + 4 * PAGE);
    struct rlimit64 lim = { PAGE, PAGE };
    sc_prlimit64(0, RLIMIT_DATA, &lim, 0);
    u64 sh = sc_brk(top + 2 * PAGE);
    log_r("brk_lim_shrink_ok", sh == top + 2 * PAGE ? 1 : 0);
    return 0;
}

// read() with non-empty pipe crossing valid -> PROT_READ, and read/write on child COW/untouched pages
static int test_transfer_edges(void) {
    int p[2]; sc_pipe2(p, 0);
    u64 b = (u64)sc_mmap(0, 4 * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    // Write 32 bytes into pipe
    u8 src[32]; for (int i = 0; i < 32; i++) src[i] = (u8)('a' + i);
    sc_write(p[1], src, 32);
    // Make page 1 PROT_READ, try reading 32 bytes at page 0 end (16 good + 16 RO)
    sc_mprotect(b + PAGE, PAGE, PROT_READ);
    i64 rr = sc_read(p[0], (void *)(b + PAGE - 16), 32);
    log_r("read_nonempty_cross_ro", rr);
    // Drain pipe
    u8 sink[64]; sc_read(p[0], sink, 64);

    // Fork and let child write() from an untouched page and read() into a COW page!
    sc_mprotect(b + PAGE, PAGE, PROT_READ | PROT_WRITE);
    fill_page(b + 2 * PAGE, 0x5555);
    i64 c = sc_fork();
    if (c == 0) {
        // Untouched page b+3*PAGE -> write to pipe -> must be all zeros!
        i64 w1 = sc_write(p[1], (void *)(b + 3 * PAGE), PAGE);
        if (w1 != (i64)PAGE) sc_exit(30);
        // Read pipe into COW page b+2*PAGE (never read/written in child!)
        i64 r1 = sc_read(p[0], (void *)(b + 2 * PAGE), PAGE);
        if (r1 != (i64)PAGE) sc_exit(31);
        if (!check_zero_page(b + 2 * PAGE)) sc_exit(32);
        sc_exit(0);
    }
    int st = 0; sc_wait4(c, &st, 0);
    log_r("xfer_child_st", st);
    log_r("xfer_parent_p2_ok", check_page(b + 2 * PAGE, 0x5555));
    sc_close(p[0]); sc_close(p[1]);
    sc_munmap(b, 4 * PAGE);
    return st ? 1 : 0;
}

// Adjacent RW mappings merged > RAM -> fork ENOMEM
static int test_merged_promise_fork(u64 half_mb) {
    u64 len = half_mb << 20;
    u64 base = 0x0000000100000000UL;
    i64 r1 = sc_mmap(base, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    i64 r2 = sc_mmap(base + len, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    log_r("merge_m1", r1 > 0 ? 1 : r1);
    log_r("merge_m2", r2 > 0 ? 1 : r2);
    if (r1 > 0 && r2 > 0) {
        i64 f = sc_fork();
        if (f == 0) sc_exit(0);
        if (f > 0) { int st = 0; sc_wait4(f, &st, 0); }
        log_r("merge_fork_ret", f > 0 ? 1 : f);
    }
    if (r1 > 0) sc_munmap(base, len);
    if (r2 > 0) sc_munmap(base + len, len);
    return 0;
}

// RLIMIT_AS with fork (does fork fail or succeed when AS is already full?)
static int probe_as_fork(u64 unused) {
    (void)unused;
    struct rlimit64 lim = { 1 << 20, 1 << 20 };
    sc_prlimit64(0, RLIMIT_AS, &lim, 0);
    i64 f = sc_fork();
    if (f == 0) {
        // Child inherits RLIMIT_AS; try mapping 2 MiB -> ENOMEM
        i64 m = sc_mmap(0, 2 << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        sc_exit(m == -12 ? 0 : 1);
    }
    if (f < 0) { log_r("as_fork_ret", f); return 1; }
    int st = 0; sc_wait4(f, &st, 0);
    log_r("as_fork_child_st", st);
    return 0;
}

int cmain(int argc, char **argv) {
    u64 half_mb = (argc > 1) ? parse_u64(argv[1]) : 40;
    test_checkerboard();
    test_boundaries();
    test_brk_fork();
    probe_child(probe_mprot_data_partial, 0);
    probe_child(probe_brk_below_data, 0);
    test_transfer_edges();
    test_merged_promise_fork(half_mb);
    probe_child(probe_as_fork, 0);
    return 0;
}
