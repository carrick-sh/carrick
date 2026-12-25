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
    int st = 0; sc_wait4(pid, &st, 0);
    if ((st & 0x7f) != 0) return -(i64)(st & 0x7f);
    return (st >> 8) & 0xff;
}
static int probe_r(u64 a) { volatile u8 x = *(volatile u8 *)a; (void)x; return 0; }
static int probe_w(u64 a) { *(volatile u8 *)a = 0x5a; return 0; }

// Exec with argv exceeding max(RLIMIT_STACK/4, 128 KiB) -> E2BIG (7)
static int probe_exec_e2big(u64 path_ptr) {
    struct rlimit64 lim = { 128 << 10, 128 << 10 };
    sc_prlimit64(0, RLIMIT_STACK, &lim, 0);
    static char big[200 << 10];
    for (u64 i = 0; i < sizeof(big) - 1; i++) big[i] = 'a';
    big[sizeof(big) - 1] = 0;
    char *av[3] = { (char *)path_ptr, big, 0 };
    char *ev[1] = { 0 };
    i64 r = sc_execve((const char *)path_ptr, av, ev);
    return (int)(-r);
}

int cmain(int argc, char **argv) {
    u64 big_mb = (argc > 1) ? parse_u64(argv[1]) : 80;
    (void)big_mb;

    log_r("munmap_0", sc_munmap(0, PAGE));
    log_r("mprot_0", sc_mprotect(0, PAGE, PROT_READ));
    log_r("munmap_end", sc_munmap(USER_END, PAGE));
    log_r("mprot_end", sc_mprotect(USER_END, PAGE, PROT_READ));
    log_r("mmap_noreplace_0", sc_mmap(0, PAGE, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0));
    log_r("mmap_noreplace_end", sc_mmap(USER_END, PAGE, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0));

    // PROT_WRITE alone (no PROT_READ) read-back on x86-64
    i64 wo = sc_mmap(0, 2 * PAGE, PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (wo > 0) {
        *(volatile u8 *)wo = 0x77;
        log_r("prot_wo_read", probe_child(probe_r, (u64)wo) == 0 && *(volatile u8 *)wo == 0x77 ? 0 : -1);
        sc_mprotect((u64)wo + PAGE, PAGE, PROT_READ | PROT_WRITE);
        sc_mprotect((u64)wo + PAGE, PAGE, PROT_WRITE);
        *(volatile u8 *)((u64)wo + PAGE) = 0x88;
        log_r("mprot_wo_read", *(volatile u8 *)((u64)wo + PAGE) == 0x88 ? 0 : -1);
        sc_munmap((u64)wo, 2 * PAGE);
    }

    // Cut & join at every key offset inside 2 blocks (0, 1, 511, 512, 513, 1023) on shared block!
    u64 base = 0x00000000b0000000UL;
    sc_mmap(base, 2 * BLOCK, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    u64 edges[] = { 0, 1, 511, 512, 513, 1023 };
    for (u64 e = 0; e < 6; e++) fill_page(base + edges[e] * PAGE, 0x5500 + e);
    i64 c = sc_fork();
    if (c == 0) {
        // Make 3 mappings: RW, RO, RW, then merge back to RW, then split with PROT_NONE!
        sc_mprotect(base + 511 * PAGE, 2 * PAGE, PROT_READ);
        if (probe_child(probe_w, base + 511 * PAGE) != -11) sc_exit(10);
        if (probe_child(probe_w, base + 512 * PAGE) != -11) sc_exit(11);
        if (probe_child(probe_w, base + 510 * PAGE) != 0) sc_exit(12);
        if (probe_child(probe_w, base + 513 * PAGE) != 0) sc_exit(13);
        sc_mprotect(base + 511 * PAGE, 2 * PAGE, PROT_READ | PROT_WRITE);
        fill_page(base + 511 * PAGE, 0x9911);
        fill_page(base + 512 * PAGE, 0x9922);
        // Cut at every edge offset
        for (u64 e = 0; e < 6; e++) {
            sc_munmap(base + edges[e] * PAGE, PAGE);
        }
        for (u64 e = 0; e < 6; e++) {
            if (probe_child(probe_r, base + edges[e] * PAGE) != -11) sc_exit(20 + (int)e);
        }
        // Remap all 6 edges and verify zeros!
        for (u64 e = 0; e < 6; e++) {
            sc_mmap(base + edges[e] * PAGE, PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
            if (!check_zero_page(base + edges[e] * PAGE)) sc_exit(30 + (int)e);
        }
        sc_munmap(base, 2 * BLOCK);
        sc_exit(0);
    }
    int st = 0; sc_wait4(c, &st, 0);
    log_r("edge_cutjoin_child_st", st);
    int pbad = 0;
    for (u64 e = 0; e < 6; e++) if (!check_page(base + edges[e] * PAGE, 0x5500 + e)) pbad++;
    log_r("edge_cutjoin_parent_bad", pbad);
    sc_munmap(base, 2 * BLOCK);

    // Partial read() into fresh page: verify tail bytes [17..4096) are zero!
    {
        int p[2]; sc_pipe2(p, 0);
        u8 src[17]; for (int i = 0; i < 17; i++) src[i] = (u8)('A' + i);
        sc_write(p[1], src, 17);
        u64 fp = (u64)sc_mmap(0, PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        i64 nr = sc_read(p[0], (void *)fp, 17);
        int tail_bad = 0;
        for (u64 i = 17; i < PAGE; i++) if (((volatile u8 *)fp)[i] != 0) tail_bad++;
        log_r("partial_read_nr", nr);
        log_r("partial_read_tail_bad", tail_bad);
        sc_munmap(fp, PAGE);
        sc_close(p[0]); sc_close(p[1]);
    }

    // MAP_NORESERVE huge (1 TiB) -> mprotect(PROT_READ|PROT_WRITE) must stay Waived and succeed!
    i64 nr_m = sc_mmap(0, 1UL << 40, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    log_r("noreserve_1t_map", nr_m > 0 ? 1 : nr_m);
    if (nr_m > 0) {
        log_r("noreserve_1t_mprot_rw", sc_mprotect((u64)nr_m, 1UL << 40, PROT_READ | PROT_WRITE));
        *(volatile u8 *)nr_m = 0x42;
        log_r("noreserve_1t_touch", *(volatile u8 *)nr_m == 0x42 ? 0 : 1);
        sc_munmap((u64)nr_m, 1UL << 40);
    }

    // execve with argv > RLIMIT_STACK/4 -> E2BIG (7)
    log_r("exec_e2big", probe_child(probe_exec_e2big, (u64)argv[0]));

    return 0;
}
