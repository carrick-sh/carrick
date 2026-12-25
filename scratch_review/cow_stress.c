#include "sys.h"

static u64 make_tag(u64 owner, u64 page_idx) {
    return 0xc0ffee0000000000UL ^ (owner << 32) ^ (page_idx * 0x517cc1b727220a95UL);
}

static int run_code_stub(u64 addr) {
    int (*fn)(void) = (int (*)(void))addr;
    return fn();
}

static void write_ret_imm(u64 addr, u32 val) {
    volatile u8 *p = (volatile u8 *)addr;
    p[0] = 0xb8;
    p[1] = (u8)(val & 0xff);
    p[2] = (u8)((val >> 8) & 0xff);
    p[3] = (u8)((val >> 16) & 0xff);
    p[4] = (u8)((val >> 24) & 0xff);
    p[5] = 0xc3;
}

static int wait_ok(i64 pid) {
    int st = 0;
    i64 w = sc_wait4(pid, &st, 0);
    if (w != pid) return -1;
    if ((st & 0x7f) != 0) return 1000 + (st & 0x7f);
    return (st >> 8) & 0xff;
}

int cmain(int argc, char **argv) {
    u64 rounds = (argc > 1) ? parse_u64(argv[1]) : 5;
    const u64 NPAGES = 3 * 512;
    const u64 LEN = NPAGES * PAGE;
    const u64 NCHILD = 16;

    u64 sparse1 = 0x0000000200000000UL;
    u64 sparse2 = 0x0000010000000000UL;
    u64 r1 = (u64)sc_mmap(sparse1, PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    u64 r2 = (u64)sc_mmap(sparse2, PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    if (r1 != sparse1 || r2 != sparse2) { out_str("FAIL sparse mmap\n"); return 2; }

    int errs = 0;
    for (u64 round = 0; round < rounds; round++) {
        i64 base = sc_mmap(0, LEN, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (base < 0) { out_str("FAIL mmap base\n"); return 3; }
        u64 b = (u64)base;

        for (u64 i = 0; i < NPAGES; i++) {
            if (i >= 520 && i < 600) continue;
            fill_page(b + i * PAGE, make_tag(100 + round, i));
        }
        fill_page(sparse1, make_tag(900 + round, 1));
        fill_page(sparse2, make_tag(900 + round, 2));

        i64 cpage = sc_mmap(0, 2 * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (cpage < 0) { out_str("FAIL cpage\n"); return 4; }
        u64 c = (u64)cpage;
        write_ret_imm(c, 42 + (u32)round);
        write_ret_imm(c + PAGE, 99 + (u32)round);
        if (sc_mprotect(c, 2 * PAGE, PROT_READ | PROT_EXEC) != 0) { out_str("FAIL mprotect RX\n"); return 5; }
        if (run_code_stub(c) != (int)(42 + round)) { out_str("FAIL parent stub\n"); return 6; }

        int go[2];
        if (sc_pipe2(go, 0) != 0) { out_str("FAIL pipe\n"); return 7; }

        i64 pids[NCHILD];
        for (u64 k = 0; k < NCHILD; k++) {
            i64 pid = sc_fork();
            if (pid < 0) { out_str("FAIL fork\n"); return 8; }
            if (pid == 0) {
                sc_close(go[1]);
                u8 tok = 0;
                if (sc_read(go[0], &tok, 1) != 1) sc_exit(20);
                sc_close(go[0]);

                u64 me = 1000 + round * 100 + k;

                if ((k % 4) == 0) {
                    for (u64 i = 0; i < NPAGES; i++) {
                        if (i >= 520 && i < 600) {
                            if (!check_zero_page(b + i * PAGE)) sc_exit(21);
                            continue;
                        }
                        if (!check_page(b + i * PAGE, make_tag(100 + round, i))) sc_exit(22);
                    }
                    if (!check_page(sparse1, make_tag(900 + round, 1))) sc_exit(23);
                    if (!check_page(sparse2, make_tag(900 + round, 2))) sc_exit(24);
                    for (u64 i = 0; i < NPAGES; i += 3) {
                        fill_page(b + i * PAGE, make_tag(me, i));
                    }
                    fill_page(sparse1, make_tag(me, 1));
                    fill_page(sparse2, make_tag(me, 2));
                } else if ((k % 4) == 1) {
                    for (u64 i = 0; i < NPAGES; i += 2) {
                        fill_page(b + i * PAGE, make_tag(me, i));
                    }
                    i64 gc = sc_fork();
                    if (gc < 0) sc_exit(25);
                    if (gc == 0) {
                        u64 gme = me + 50;
                        for (u64 i = 0; i < NPAGES; i++) {
                            if ((i % 2) == 0) {
                                if (!check_page(b + i * PAGE, make_tag(me, i))) sc_exit(26);
                            } else if (i >= 520 && i < 600) {
                                if (!check_zero_page(b + i * PAGE)) sc_exit(27);
                            } else {
                                if (!check_page(b + i * PAGE, make_tag(100 + round, i))) sc_exit(28);
                            }
                        }
                        for (u64 i = 1; i < NPAGES; i += 17) {
                            fill_page(b + i * PAGE, make_tag(gme, i));
                        }
                        if (sc_munmap(b + 500 * PAGE, 40 * PAGE) != 0) sc_exit(29);
                        i64 rm = sc_mmap(b + 510 * PAGE, 20 * PAGE, PROT_READ | PROT_WRITE,
                                         MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
                        if (rm != (i64)(b + 510 * PAGE)) sc_exit(30);
                        for (u64 i = 510; i < 530; i++) {
                            if (!check_zero_page(b + i * PAGE)) sc_exit(31);
                        }
                        if (sc_mprotect(c, PAGE, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) sc_exit(32);
                        write_ret_imm(c, 777 + (u32)k);
                        if (sc_mprotect(c, PAGE, PROT_READ | PROT_EXEC) != 0) sc_exit(33);
                        if (run_code_stub(c) != (int)(777 + k)) sc_exit(34);
                        if (run_code_stub(c + PAGE) != (int)(99 + round)) sc_exit(35);
                        sc_exit(0);
                    }
                    if (wait_ok(gc) != 0) sc_exit(36);
                    if (run_code_stub(c) != (int)(42 + round)) sc_exit(37);
                    for (u64 i = 0; i < NPAGES; i++) {
                        if ((i % 2) == 0) {
                            if (!check_page(b + i * PAGE, make_tag(me, i))) sc_exit(38);
                        } else if (i >= 520 && i < 600) {
                            if (!check_zero_page(b + i * PAGE)) sc_exit(39);
                        } else {
                            if (!check_page(b + i * PAGE, make_tag(100 + round, i))) sc_exit(40);
                        }
                    }
                } else if ((k % 4) == 2) {
                    if (sc_mprotect(b + 512 * PAGE, 512 * PAGE, PROT_READ) != 0) sc_exit(41);
                    if (sc_mprotect(b + 512 * PAGE, 512 * PAGE, PROT_NONE) != 0) sc_exit(42);
                    if (sc_mprotect(b + 512 * PAGE, 512 * PAGE, PROT_READ | PROT_WRITE) != 0) sc_exit(43);
                    if (sc_munmap(b + 400 * PAGE, 700 * PAGE) != 0) sc_exit(44);
                    for (u64 i = 0; i < 400; i++) {
                        if (!check_page(b + i * PAGE, make_tag(100 + round, i))) sc_exit(45);
                    }
                    for (u64 i = 1100; i < NPAGES; i++) {
                        if (!check_page(b + i * PAGE, make_tag(100 + round, i))) sc_exit(46);
                    }
                    fill_page(b + 399 * PAGE, make_tag(me, 399));
                    fill_page(b + 1100 * PAGE, make_tag(me, 1100));
                    if (!check_page(b + 399 * PAGE, make_tag(me, 399))) sc_exit(47);
                    if (!check_page(b + 1100 * PAGE, make_tag(me, 1100))) sc_exit(48);
                } else {
                    if (sc_mprotect(c, 2 * PAGE, PROT_READ | PROT_WRITE) != 0) sc_exit(49);
                    write_ret_imm(c, 123 + (u32)k);
                    write_ret_imm(c + PAGE, 456 + (u32)k);
                    if (sc_mprotect(c, 2 * PAGE, PROT_READ | PROT_EXEC) != 0) sc_exit(50);
                    if (run_code_stub(c) != (int)(123 + k)) sc_exit(51);
                    if (run_code_stub(c + PAGE) != (int)(456 + k)) sc_exit(52);
                    i64 ov = sc_mmap(b + 480 * PAGE, 600 * PAGE, PROT_READ | PROT_WRITE,
                                     MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
                    if (ov != (i64)(b + 480 * PAGE)) sc_exit(53);
                    for (u64 i = 480; i < 1080; i += 19) {
                        if (!check_zero_page(b + i * PAGE)) sc_exit(54);
                        fill_page(b + i * PAGE, make_tag(me, i));
                    }
                    for (u64 i = 0; i < 480; i += 13) {
                        if (!check_page(b + i * PAGE, make_tag(100 + round, i))) sc_exit(55);
                    }
                    for (u64 i = 1080; i < NPAGES; i += 13) {
                        if (!check_page(b + i * PAGE, make_tag(100 + round, i))) sc_exit(56);
                    }
                }
                sc_exit(0);
            }
            pids[k] = pid;
        }

        sc_close(go[0]);
        u8 burst[NCHILD];
        for (u64 k = 0; k < NCHILD; k++) burst[k] = 1;
        sc_write(go[1], burst, NCHILD);
        sc_close(go[1]);

        for (u64 i = 0; i < NPAGES; i += 5) {
            fill_page(b + i * PAGE, make_tag(500 + round, i));
        }
        if (sc_mprotect(b, 64 * PAGE, PROT_READ) != 0) errs++;
        if (sc_mprotect(b, 64 * PAGE, PROT_READ | PROT_WRITE) != 0) errs++;
        if (sc_mprotect(c, 2 * PAGE, PROT_READ | PROT_WRITE) != 0) errs++;
        write_ret_imm(c, 888 + (u32)round);
        if (sc_mprotect(c, 2 * PAGE, PROT_READ | PROT_EXEC) != 0) errs++;

        for (u64 k = 0; k < NCHILD; k++) {
            int rc = wait_ok(pids[k]);
            if (rc != 0) {
                out_str("CHILD_FAIL r="); out_u64(round);
                out_str(" k="); out_u64(k);
                out_str(" rc="); out_i64(rc); out_c('\n');
                errs++;
            }
        }

        for (u64 i = 0; i < NPAGES; i++) {
            if ((i % 5) == 0) {
                if (!check_page(b + i * PAGE, make_tag(500 + round, i))) {
                    out_str("PARENT_CORRUPT_OWN i="); out_u64(i); out_c('\n');
                    errs++; break;
                }
            } else if (i >= 520 && i < 600) {
                if (!check_zero_page(b + i * PAGE)) {
                    out_str("PARENT_CORRUPT_ZERO i="); out_u64(i); out_c('\n');
                    errs++; break;
                }
            } else {
                if (!check_page(b + i * PAGE, make_tag(100 + round, i))) {
                    out_str("PARENT_CORRUPT_BASE i="); out_u64(i); out_c('\n');
                    errs++; break;
                }
            }
        }
        if (!check_page(sparse1, make_tag(900 + round, 1))) { out_str("PARENT_SPARSE1\n"); errs++; }
        if (!check_page(sparse2, make_tag(900 + round, 2))) { out_str("PARENT_SPARSE2\n"); errs++; }
        if (run_code_stub(c) != (int)(888 + round)) { out_str("PARENT_CODE0\n"); errs++; }
        if (run_code_stub(c + PAGE) != (int)(99 + round)) { out_str("PARENT_CODE1\n"); errs++; }

        if (sc_munmap(b, LEN) != 0) errs++;
        if (sc_munmap(c, 2 * PAGE) != 0) errs++;
    }

    sc_munmap(sparse1, PAGE);
    sc_munmap(sparse2, PAGE);
    out_kv("cow_errs", errs);
    return errs ? 1 : 0;
}
