#include "sys.h"

static void log_r(const char *name, i64 r) {
    out_str(name);
    out_c('=');
    if (r >= 0x10000L) out_hex((u64)r);
    else out_i64(r);
    out_c('\n');
}

static i64 probe_child(int (*fn)(u64), u64 arg) {
    i64 pid = sc_fork();
    if (pid < 0) return -999;
    if (pid == 0) {
        sc_exit(fn(arg));
    }
    int st = 0;
    sc_wait4(pid, &st, 0);
    if ((st & 0x7f) != 0) return -(i64)(st & 0x7f);
    return (st >> 8) & 0xff;
}

static int probe_read_byte(u64 addr) {
    volatile u8 x = *(volatile u8 *)addr;
    (void)x;
    return 0;
}
static int probe_write_byte(u64 addr) {
    *(volatile u8 *)addr = 0x5a;
    return 0;
}
static int probe_deep_stack(u64 bytes) {
    volatile u8 buf[PAGE];
    buf[0] = (u8)bytes;
    if (bytes > PAGE) {
        return probe_deep_stack(bytes - PAGE) + (int)buf[0] - (int)buf[0];
    }
    return 0;
}
static int probe_limits(u64 unused) {
    (void)unused;
    struct rlimit64 lim;
    lim.cur = 0; lim.max = RLIM_INFINITY;
    log_r("lim_set_data0", sc_prlimit64(0, RLIMIT_DATA, &lim, 0));
    i64 rm = sc_mmap(0, 4 * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    log_r("data0_mmap_rw", rm > 0 ? 1 : rm);
    if (rm > 0) sc_munmap((u64)rm, 4 * PAGE);
    u64 hb = sc_brk(0);
    log_r("data0_brk_grow", sc_brk(hb + 10) == hb ? 1 : 0);

    lim.cur = 1 << 20; lim.max = 1 << 20;
    sc_prlimit64(0, RLIMIT_DATA, &lim, 0);
    i64 m_ro = sc_mmap(0, 2 << 20, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    log_r("data1m_mmap_ro2m", m_ro > 0 ? 1 : m_ro);
    i64 m_rw = sc_mmap(0, 2 << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    log_r("data1m_mmap_rw2m", m_rw);
    i64 m_ov = sc_mmap((u64)m_ro, 2 << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    log_r("data1m_fix_ro_to_rw", m_ov > 0 ? 1 : m_ov);
    i64 m_ro2 = sc_mmap(0, 2 << 20, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (m_ov > 0) sc_munmap((u64)m_ov, 2 << 20);
    i64 m_ov2 = sc_mmap((u64)m_ro2, 4 << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    log_r("data1m_fix_ro2_to_rw4", m_ov2 > 0 ? 1 : m_ov2);
    if (m_ov2 > 0) sc_munmap((u64)m_ov2, 4 << 20);
    // Partial overwrite: replace 1 MiB of RO with 2 MiB RW (1 MiB net increase, data goes 0 -> 2 MiB > 1 MiB limit!)
    i64 m_ro_part = sc_mmap(0x50000000UL, 1 << 20, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    i64 m_ov_part = sc_mmap(0x50000000UL, 2 << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    log_r("data1m_fix_ro1_to_rw2", m_ov_part > 0 ? 1 : m_ov_part);
    if (m_ov_part > 0) sc_munmap(0x50000000UL, 2 << 20);
    else if (m_ro_part > 0) sc_munmap(0x50000000UL, 1 << 20);

    i64 m_ro3 = sc_mmap(0, 2 << 20, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    log_r("data1m_mprot_ro_to_rw", sc_mprotect((u64)m_ro3, 2 << 20, PROT_READ | PROT_WRITE));
    struct rlimit64 aslim = { 4 << 20, 4 << 20 };
    sc_prlimit64(0, RLIMIT_AS, &aslim, 0);
    log_r("as4m_mprot_ro_to_rw", sc_mprotect((u64)m_ro3, 2 << 20, PROT_READ | PROT_WRITE));
    sc_munmap((u64)m_ro3, 2 << 20);
    lim.cur = 2 << 20; lim.max = 2 << 20;
    log_r("data_raise_hard", sc_prlimit64(0, RLIMIT_DATA, &lim, 0));
    return 0;
}
static int probe_mlock(u64 unused) {
    (void)unused;
    struct rlimit64 ml = { 0, 0 };
    sc_prlimit64(0, RLIMIT_MEMLOCK, &ml, 0);
    log_r("mlock0_map", sc_mmap(0, PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_LOCKED, -1, 0));
    return 0;
}
static int probe_growsdown(u64 sp_page) {
    return (int)sc_mprotect(sp_page - 16 * PAGE, 16 * PAGE, PROT_READ | PROT_WRITE | PROT_GROWSDOWN);
}
static int probe_growsdown_split(u64 sp_page) {
    // Make a middle page PROT_READ, then PROT_GROWSDOWN on page above it.
    sc_mprotect(sp_page - 10 * PAGE, PAGE, PROT_READ);
    i64 r = sc_mprotect(sp_page - 4 * PAGE, 4 * PAGE, PROT_READ | PROT_WRITE | PROT_GROWSDOWN);
    log_r("split_gd_ret", r);
    // Check if sp_page - 9*PAGE became RW while sp_page - 10*PAGE stayed RO
    log_r("split_gd_p9_w", probe_child(probe_write_byte, sp_page - 9 * PAGE));
    log_r("split_gd_p10_w", probe_child(probe_write_byte, sp_page - 10 * PAGE));
    return 0;
}
static i64 clone_run(int (*fn)(void), u64 stack_top) {
    u64 sp = (stack_top & ~15UL) - 8;
    *(u64 *)sp = (u64)fn;
    i64 ret;
    __asm__ volatile(
        "mov $56, %%rax\n\t"
        "mov $17, %%rdi\n\t"
        "mov %1, %%rsi\n\t"
        "xor %%rdx, %%rdx\n\t"
        "xor %%r10, %%r10\n\t"
        "xor %%r8, %%r8\n\t"
        "syscall\n\t"
        "test %%rax, %%rax\n\t"
        "jnz 1f\n\t"
        "pop %%rax\n\t"
        "call *%%rax\n\t"
        "mov %%eax, %%edi\n\t"
        "mov $231, %%eax\n\t"
        "syscall\n\t"
        "1:\n\t"
        : "=a"(ret)
        : "r"(sp)
        : "rcx", "r11", "rdi", "rsi", "rdx", "r8", "r10", "memory"
    );
    return ret;
}

static int last_page_child(void) {
    i64 r = sc_mmap(USER_END - PAGE, PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    log_r("mmap_fixed_last", r);
    if (r == (i64)(USER_END - PAGE)) {
        *(volatile u8 *)(USER_END - PAGE) = 0x5a;
        log_r("last_page_rw", *(volatile u8 *)(USER_END - PAGE) == 0x5a ? 0 : 1);
        log_r("mprot_cross_end", sc_mprotect(USER_END - PAGE, 2 * PAGE, PROT_READ));
        log_r("mprot_cross_p_w", probe_child(probe_write_byte, USER_END - PAGE));
        int p2[2]; sc_pipe2(p2, 0);
        log_r("write_cross_user_end", sc_write(p2[1], (void *)(USER_END - 16), 32));
        log_r("write_at_user_end_0", sc_write(p2[1], (void *)USER_END, 0));
        log_r("write_at_user_end_1", sc_write(p2[1], (void *)USER_END, 1));
        sc_close(p2[0]); sc_close(p2[1]);
        log_r("munmap_last", sc_munmap(USER_END - PAGE, PAGE));
    }
    return 0;
}

static int probe_exec_as(u64 path_ptr) {
    struct rlimit64 aslim = { PAGE, PAGE };
    sc_prlimit64(0, RLIMIT_AS, &aslim, 0);
    char *av[2] = { (char *)path_ptr, 0 };
    char *ev[1] = { 0 };
    i64 r = sc_execve((const char *)path_ptr, av, ev);
    log_r("exec_as_ret", r);
    return 0;
}

int cmain(int argc, char **argv) {
    (void)argc;
    u64 sp_now;
    __asm__ volatile("mov %%rsp, %0" : "=r"(sp_now));
    u64 sp_page = sp_now & ~(PAGE - 1);

    log_r("mmap_len0", sc_mmap(0, 0, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    log_r("mmap_umax", sc_mmap(0, ~0UL, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    log_r("mmap_umax_m4k", sc_mmap(0, ~0UL - 4095UL, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    log_r("mmap_1_47", sc_mmap(0, 1UL << 47, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    i64 m1_46 = sc_mmap(0, 1UL << 46, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    log_r("mmap_1_46_ok", m1_46 > 0 ? 1 : m1_46);
    if (m1_46 > 0) sc_munmap((u64)m1_46, 1UL << 46);
    log_r("mmap_1_63", sc_mmap(0, 1UL << 63, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    log_r("mmap_fixed_0", sc_mmap(0, PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0));
    log_r("mmap_fixed_f000", sc_mmap(0xf000, PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0));
    log_r("mmap_fixed_10000", sc_mmap(0x10000, PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0));
    sc_munmap(0x10000, PAGE);
    log_r("mmap_fixed_unaligned", sc_mmap(0x10100, PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0));
    u64 stack_top = (sp_page + PAGE);
    (void)stack_top;
    // Note: on carrick, stack lives right below USER_END (no ASLR), so test USER_END-PAGE
    // with a clone child running on a separate stack!
    i64 cl_st = sc_mmap(0, 16 * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (cl_st > 0) {
        u64 cst = (u64)cl_st + 16 * PAGE;
        // First verify mmap_fixed_last won't clobber sp_page using noreplace.
        log_r("mmap_noreplace_last", sc_mmap(USER_END - PAGE, PAGE, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0) < 0 ? -1 : 1);
        i64 cpid = clone_run(last_page_child, cst);
        int cst_out = 0; sc_wait4(cpid, &cst_out, 0);
        log_r("last_page_child_st", cst_out);
        sc_munmap((u64)cl_st, 16 * PAGE);
    }
    log_r("mmap_fixed_guard", sc_mmap(USER_END, PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0));
    log_r("mmap_fixed_end", sc_mmap(1UL << 47, PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0));
    log_r("mmap_fixed_cross_end", sc_mmap(USER_END - PAGE, 2 * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0));
    log_r("mmap_bad_off", sc_mmap(0, PAGE, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 1));
    log_r("mmap_bad_fd_anon", sc_mmap(0, PAGE, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, 99, 0) > 0 ? 1 : -1);
    log_r("mmap_bad_fd_noanon", sc_mmap(0, PAGE, PROT_READ, MAP_PRIVATE, 99, 0));
    log_r("mmap_nokind", sc_mmap(0, PAGE, PROT_READ, MAP_ANONYMOUS, -1, 0));
    log_r("mmap_hugetlb", sc_mmap(0, 2 << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_HUGETLB, -1, 0));

    i64 m1 = sc_mmap(0, 1, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (m1 > 0) {
        *(volatile u8 *)((u64)m1 + 4095) = 0x42;
        log_r("mmap_len1_end", *(volatile u8 *)((u64)m1 + 4095));
        log_r("mmap_noreplace_exist", sc_mmap((u64)m1, PAGE, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0));
        log_r("mmap_noreplace_and_fixed", sc_mmap((u64)m1, PAGE, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED | MAP_FIXED_NOREPLACE, -1, 0));
        log_r("munmap_len1", sc_munmap((u64)m1, 1));
        log_r("probe_after_munmap1", probe_child(probe_read_byte, (u64)m1));
    }

    log_r("munmap_len0", sc_munmap(0x200000, 0));
    log_r("munmap_unaligned", sc_munmap(0x200100, PAGE));
    log_r("munmap_wrap", sc_munmap(0x200000, ~0UL));
    log_r("munmap_wrap2", sc_munmap(0x200000, ~0UL - 0x200000 + 1));
    log_r("munmap_past_end", sc_munmap(USER_END - PAGE, 4 * PAGE));
    log_r("munmap_at_1_47", sc_munmap(1UL << 47, PAGE));
    log_r("munmap_hole", sc_munmap(0x300000, 4 * PAGE));

    log_r("mprot_len0_unmapped", sc_mprotect(0x300000, 0, PROT_READ));
    log_r("mprot_len0_0", sc_mprotect(0, 0, PROT_READ));
    log_r("mprot_len0_unaligned", sc_mprotect(0x300100, 0, PROT_READ));
    log_r("mprot_len0_badprot", sc_mprotect(0x300000, 0, 0x1000));
    log_r("mprot_len0_bothgrows", sc_mprotect(0x300000, 0, PROT_GROWSDOWN | PROT_GROWSUP));
    log_r("mprot_wrap_badprot", sc_mprotect(0x300000, ~0UL, 0x1000));
    log_r("mprot_wrap", sc_mprotect(0x300000, ~0UL, PROT_READ));
    log_r("mprot_sem", sc_mprotect(0x300000, PAGE, PROT_READ | PROT_SEM));
    log_r("mprot_unknown", sc_mprotect(0x300000, PAGE, PROT_READ | 0x100));
    log_r("mprot_growsup_hole", sc_mprotect(0x300000, PAGE, PROT_READ | PROT_GROWSUP));
    log_r("mprot_growsdown_hole", sc_mprotect(0x300000, PAGE, PROT_READ | PROT_GROWSDOWN));

    u64 mh = (u64)sc_mmap(0x40000000UL, 3 * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    *(volatile u8 *)mh = 0x77;
    *(volatile u8 *)(mh + 2 * PAGE) = 0x88;
    sc_munmap(mh + PAGE, PAGE);
    log_r("mprot_over_hole", sc_mprotect(mh, 3 * PAGE, PROT_READ));
    log_r("mprot_hole_p0_w", probe_child(probe_write_byte, mh));
    log_r("mprot_hole_p0_r", probe_child(probe_read_byte, mh));
    log_r("mprot_hole_p2_w", probe_child(probe_write_byte, mh + 2 * PAGE));
    sc_munmap(mh, 3 * PAGE);

    u64 mp = (u64)sc_mmap(0x41000000UL, 2 * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    log_r("mprot_growsup_mapped", sc_mprotect(mp, PAGE, PROT_READ | PROT_GROWSUP));
    log_r("mprot_growsdown_nonstack", sc_mprotect(mp, PAGE, PROT_READ | PROT_GROWSDOWN));
    sc_munmap(mp, 2 * PAGE);

    log_r("mprot_growsdown_below_stack", sc_mprotect(sp_page - (9UL << 20), (9UL << 20) + PAGE, PROT_READ | PROT_WRITE | PROT_GROWSDOWN));
    log_r("child_growsdown_in_stack", probe_child(probe_growsdown, sp_page));
    log_r("child_growsdown_split", probe_child(probe_growsdown_split, sp_page));

    u64 brk0 = sc_brk(0);
    log_r("brk_below", sc_brk(brk0 - PAGE) == brk0 ? 0 : 1);
    u64 b1 = sc_brk(brk0 + 100);
    log_r("brk_plus100_ok", b1 == brk0 + 100 ? 1 : 0);
    *(volatile u8 *)(brk0 + 50) = 0x33;
    u64 b2 = sc_brk(brk0 + 40);
    log_r("brk_down_samepage_ok", b2 == brk0 + 40 ? 1 : 0);
    sc_brk(brk0 + 100);
    log_r("brk_samepage_byte", *(volatile u8 *)(brk0 + 50));
    u64 b4 = sc_brk(brk0 + 4 * PAGE);
    log_r("brk_4p_ok", b4 == brk0 + 4 * PAGE ? 1 : 0);
    *(volatile u8 *)(brk0 + 3 * PAGE) = 0x99;
    sc_brk(brk0 + 2 * PAGE);
    sc_brk(brk0 + 4 * PAGE);
    log_r("brk_regrow_zero", *(volatile u8 *)(brk0 + 3 * PAGE));
    u64 brk_top = (brk0 + 4 * PAGE + PAGE - 1) & ~(PAGE - 1);
    u64 adj = brk_top + PAGE;
    i64 am = sc_mmap(adj, PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    log_r("brk_adj_mmap", am == (i64)adj ? 1 : 0);
    log_r("brk_hit_guard", sc_brk(adj) == brk0 + 4 * PAGE ? 1 : 0);
    log_r("brk_hit_mmap", sc_brk(adj + PAGE) == brk0 + 4 * PAGE ? 1 : 0);
    sc_munmap(adj, PAGE);
    sc_munmap(brk_top - PAGE, PAGE);
    log_r("brk_shrink_hole", sc_brk(brk_top - PAGE) == brk0 + 4 * PAGE ? 1 : 0);
    sc_brk(brk0);
    log_r("brk_user_end_m1", sc_brk(USER_END - 1) == sc_brk(0) ? 1 : 0);

    u64 m3 = (u64)sc_mmap(0, 3 * BLOCK, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    fill_page(m3 + 10 * PAGE, 0x1111);
    fill_page(m3 + 500 * PAGE, 0x2222);
    fill_page(m3 + 700 * PAGE, 0x3333);
    fill_page(m3 + 1200 * PAGE, 0x4444);
    i64 fc = sc_fork();
    if (fc == 0) {
        u64 ov = (u64)sc_mmap(m3 + 480 * PAGE, 620 * PAGE, PROT_READ | PROT_WRITE,
                              MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
        if (ov != m3 + 480 * PAGE) sc_exit(10);
        if (!check_page(m3 + 10 * PAGE, 0x1111)) sc_exit(11);
        if (!check_zero_page(m3 + 500 * PAGE)) sc_exit(12);
        if (!check_zero_page(m3 + 700 * PAGE)) sc_exit(13);
        if (!check_page(m3 + 1200 * PAGE, 0x4444)) sc_exit(14);
        sc_exit(0);
    }
    int st = 0; sc_wait4(fc, &st, 0);
    log_r("mapfixed_3blk_child", st);
    log_r("mapfixed_3blk_p500", check_page(m3 + 500 * PAGE, 0x2222));
    log_r("mapfixed_3blk_p700", check_page(m3 + 700 * PAGE, 0x3333));
    sc_munmap(m3, 3 * BLOCK);

    log_r("lim_child_rc", probe_child(probe_limits, 0));
    log_r("mlock_child_rc", probe_child(probe_mlock, 0));

    // Check read with bytes actually in the pipe crossing valid -> RO
    {
        u64 bw = (u64)sc_mmap(0, 2 * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        sc_mprotect(bw + PAGE, PAGE, PROT_NONE);
        *(volatile u8 *)bw = 'A';
        int p[2];
        sc_pipe2(p, 0);
        log_r("write_to_none", sc_write(p[1], (void *)bw, 2 * PAGE));
        sc_mprotect(bw + PAGE, PAGE, PROT_READ);
        log_r("read_to_ro", sc_read(p[0], (void *)(bw + PAGE), PAGE));
        log_r("read_valid_to_ro", sc_read(p[0], (void *)(bw + PAGE - 16), 32));
        sc_close(p[0]); sc_close(p[1]);
        sc_munmap(bw, 2 * PAGE);
    }

    log_r("stack_7m", probe_child(probe_deep_stack, 7UL << 20));
    log_r("stack_9m", probe_child(probe_deep_stack, 9UL << 20));
    log_r("exec_as_child", probe_child(probe_exec_as, (u64)argv[0]));
    return 0;
}
