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

static int probe_read(u64 a) { volatile u8 x = *(volatile u8 *)a; (void)x; return 0; }
static int probe_write(u64 a) { *(volatile u8 *)a = 0x42; return 0; }

// Test 1: PROT_GROWSUP starting INSIDE a mapping (not at mapping.start)
static int test_growsup_inside(void) {
    u64 p = (u64)sc_mmap(0, 2 * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    i64 r = sc_mprotect(p + PAGE, PAGE, PROT_READ | PROT_GROWSUP);
    log_r("growsup_inside", r);
    sc_munmap(p, 2 * PAGE);
    return 0;
}

// Test 2: unmap 1 MiB guard below stack, then PROT_GROWSDOWN starting in that hole!
static int probe_gd_no_guard(u64 sp_page) {
    // Only safe in child where we know 8 MiB below stack top; find stack bottom via sp_page - 7.5 MiB?
    // On carrick stack is USER_END - 8 MiB .. USER_END, guard is USER_END - 9 MiB .. USER_END - 8 MiB.
    (void)sp_page;
    u64 stack_bot = USER_END - (8UL << 20);
    u64 guard_bot = stack_bot - (1UL << 20);
    i64 u = sc_munmap(guard_bot, 1UL << 20);
    log_r("gd_noguard_unmap", u);
    // Try PROT_GROWSDOWN spanning from guard_bot into stack_bot + PAGE
    i64 m = sc_mprotect(guard_bot, (1UL << 20) + PAGE, PROT_READ | PROT_WRITE | PROT_GROWSDOWN);
    log_r("gd_noguard_mprot", m);
    // And try reading stack_bot - PAGE (hole!) -> should fault -11
    log_r("gd_noguard_hole_r", probe_child(probe_read, stack_bot - PAGE));
    return 0;
}

// Test 3: RLIMIT_STACK lowered + execve("/small")
static int probe_exec_rlim_stack(u64 limit_bytes) {
    struct rlimit64 lim = { limit_bytes, limit_bytes };
    i64 sr = sc_prlimit64(0, RLIMIT_STACK, &lim, 0);
    if (sr != 0) return 99;
    char *av[2] = { "/small", 0 };
    char *ev[1] = { 0 };
    i64 er = sc_execve("/small", av, ev);
    return (int)(-er);
}

// Test 4: RLIMIT_DATA shrink boundary (4p heap, limit=2p, shrink to 3p vs 2p vs 1p)
static int probe_brk_data_edges(u64 unused) {
    (void)unused;
    u64 hb0 = sc_brk(0);
    u64 top = (hb0 + PAGE - 1) & ~(PAGE - 1);
    sc_brk(top + 4 * PAGE);
    struct rlimit64 lim = { 2 * PAGE, 2 * PAGE };
    sc_prlimit64(0, RLIMIT_DATA, &lim, 0);
    u64 s3 = sc_brk(top + 3 * PAGE);
    log_r("brk_lim2_to3", s3 == top + 3 * PAGE ? 1 : 0);
    u64 s2 = sc_brk(top + 2 * PAGE);
    log_r("brk_lim2_to2", s2 == top + 2 * PAGE ? 1 : 0);
    u64 s1 = sc_brk(top + 1 * PAGE);
    log_r("brk_lim2_to1", s1 == top + 1 * PAGE ? 1 : 0);
    return 0;
}

// Test 5: mprotect NONE -> R -> RW -> RX on forked child with NO page table yet
static int test_mprot_no_pt_child(void) {
    u64 b = (u64)sc_mmap(0, 4 * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    fill_page(b, 0x12345678UL);
    i64 c = sc_fork();
    if (c == 0) {
        // Child immediately mprotects before touching b!
        if (sc_mprotect(b, 4 * PAGE, PROT_NONE) != 0) sc_exit(10);
        if (probe_child(probe_read, b) != -11) sc_exit(11);
        if (sc_mprotect(b, 4 * PAGE, PROT_READ) != 0) sc_exit(12);
        if (!check_page(b, 0x12345678UL)) sc_exit(13);
        if (probe_child(probe_write, b) != -11) sc_exit(14);
        if (sc_mprotect(b, 4 * PAGE, PROT_READ | PROT_WRITE) != 0) sc_exit(15);
        fill_page(b, 0x87654321UL);
        if (!check_page(b, 0x87654321UL)) sc_exit(16);
        sc_mprotect(b, 4 * PAGE, PROT_READ | PROT_EXEC);
        if (probe_child(probe_write, b) != -11) sc_exit(17);
        sc_exit(0);
    }
    int st = 0; sc_wait4(c, &st, 0);
    log_r("mprot_nopt_child_st", st);
    log_r("mprot_nopt_parent_ok", check_page(b, 0x12345678UL));
    sc_munmap(b, 4 * PAGE);
    return 0;
}

// Test 6: execve with RLIMIT_DATA=0 keeps old program intact
static int probe_exec_data0(u64 unused) {
    (void)unused;
    u64 m = (u64)sc_mmap(0, PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    fill_page(m, 0xcafebabeUL);
    struct rlimit64 lim = { 0, 0 };
    sc_prlimit64(0, RLIMIT_DATA, &lim, 0);
    char *av[2] = { "/small", 0 };
    char *ev[1] = { 0 };
    i64 er = sc_execve("/small", av, ev);
    log_r("exec_data0_ret", er);
    log_r("exec_data0_old_ok", check_page(m, 0xcafebabeUL));
    sc_munmap(m, PAGE);
    return 0;
}

// Test 7: write() from RW page and read() into page after fork + mprotect NONE
static int test_transfer_prot_none(void) {
    int p[2]; sc_pipe2(p, 0);
    u64 b = (u64)sc_mmap(0, 2 * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    fill_page(b, 0x4444);
    u8 tmp[16] = "hello world1234";
    sc_write(p[1], tmp, 16);
    sc_mprotect(b + PAGE, PAGE, PROT_NONE);
    log_r("xfer_read_none", sc_read(p[0], (void *)(b + PAGE), 16));
    log_r("xfer_write_none", sc_write(p[1], (void *)(b + PAGE), 16));
    // Child reading into COW page then parent verifies untouched
    sc_mprotect(b + PAGE, PAGE, PROT_READ | PROT_WRITE);
    i64 r = sc_write(p[1], (void *)b, 64);
    (void)r;
    sc_close(p[0]); sc_close(p[1]);
    sc_munmap(b, 2 * PAGE);
    return 0;
}

// Test 8: PROT_READ|PROT_EXEC vs PROT_EXEC-only (just verify exec works)
static int test_begin_stack_hole(u64 unused) {
    (void)unused;
    // Punch a 1-page hole in stack well below sp (e.g. sp - 4 MiB), MAP_FIXED a RW page there,
    // touch it, then check if RLIMIT_AS still lets us map expected amount.
    u64 sp_now;
    __asm__ volatile("mov %%rsp, %0" : "=r"(sp_now));
    u64 hole = (sp_now & ~(PAGE - 1)) - (4UL << 20);
    i64 u = sc_munmap(hole, PAGE);
    i64 m = sc_mmap(hole, PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    if (u == 0 && m == (i64)hole) {
        *(volatile u8 *)hole = 0x55;
        log_r("stack_hole_ok", 1);
    } else {
        log_r("stack_hole_ok", 0);
    }
    return 0;
}

int cmain(int argc, char **argv) {
    (void)argc; (void)argv;
    u64 sp_now;
    __asm__ volatile("mov %%rsp, %0" : "=r"(sp_now));
    u64 sp_page = sp_now & ~(PAGE - 1);

    test_growsup_inside();
    probe_child(probe_gd_no_guard, sp_page);
    log_r("exec_st_4k", probe_child(probe_exec_rlim_stack, 4096));
    log_r("exec_st_128k", probe_child(probe_exec_rlim_stack, 128 << 10));
    log_r("exec_st_1m", probe_child(probe_exec_rlim_stack, 1 << 20));
    probe_child(probe_brk_data_edges, 0);
    test_mprot_no_pt_child();
    probe_child(probe_exec_data0, 0);
    test_transfer_prot_none();
    probe_child(test_begin_stack_hole, 0);
    return 0;
}
