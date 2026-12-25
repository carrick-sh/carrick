#include "sys.h"

// 8-CPU tight collision on the exact same single pages + sibling storm:
// 1. Single-page COW thrash: parent fills 1 page, forks 8 children released simultaneously
//    via a pipe barrier; each child writes its own slice repeatedly, verifies neighbors
//    untouched, forks a grandchild, and verifies again.
// 2. Sibling storm: 4 children run concurrent fork/munmap/mprotect/MAP_FIXED/brk/write/read.

int cmain(int argc, char **argv) {
    u64 rounds = (argc > 1) ? parse_u64(argv[1]) : 100;
    u64 nkids = 8;
    u64 errs = 0;

    u64 pg = (u64)sc_mmap(0, 2 * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if ((i64)pg < 0) return 2;

    for (u64 r = 0; r < rounds; r++) {
        volatile u64 *words = (volatile u64 *)pg;
        for (u64 i = 0; i < PAGE / 8; i++) words[i] = 0x1000000000000000UL ^ (r << 16) ^ i;

        int go[2];
        sc_pipe2(go, 0);
        i64 pids[8];
        for (u64 k = 0; k < nkids; k++) {
            i64 c = sc_fork();
            if (c == 0) {
                sc_close(go[1]);
                u8 tok = 0;
                if (sc_read(go[0], &tok, 1) != 1) sc_exit(10);
                sc_close(go[0]);
                // Immediately write our own 64-byte stripe on the exact same page!
                u64 mine = k * 64;
                for (u64 iter = 0; iter < 50; iter++) {
                    for (u64 i = mine; i < mine + 8; i++) {
                        words[i] = 0x2000000000000000UL ^ (k << 32) ^ (iter << 8) ^ i;
                    }
                    // Verify all other slots on this page still hold parent's original value!
                    for (u64 i = 0; i < PAGE / 8; i++) {
                        if (i >= mine && i < mine + 8) {
                            u64 want = 0x2000000000000000UL ^ (k << 32) ^ (iter << 8) ^ i;
                            if (words[i] != want) sc_exit(20 + (int)k);
                        } else {
                            u64 want = 0x1000000000000000UL ^ (r << 16) ^ i;
                            if (words[i] != want) sc_exit(30 + (int)k);
                        }
                    }
                    // Toggle mprotect on page 1 (same block!)
                    if ((iter & 7) == 0) {
                        sc_mprotect(pg + PAGE, PAGE, PROT_NONE);
                        sc_mprotect(pg + PAGE, PAGE, PROT_READ | PROT_WRITE);
                    }
                }
                // Fork grandchild that checks child's modified page and mutates page 1
                i64 gc = sc_fork();
                if (gc == 0) {
                    for (u64 i = mine; i < mine + 8; i++) {
                        u64 want = 0x2000000000000000UL ^ (k << 32) ^ (49UL << 8) ^ i;
                        if (words[i] != want) sc_exit(40);
                    }
                    *(volatile u64 *)(pg + PAGE) = 0x9999 ^ k;
                    sc_exit(0);
                }
                int gs = 0; sc_wait4(gc, &gs, 0);
                if (gs != 0) sc_exit(50);
                if (*(volatile u64 *)(pg + PAGE) != 0) sc_exit(51);
                sc_exit(0);
            }
            pids[k] = c;
        }
        sc_close(go[0]);
        u8 burst[8] = {1,2,3,4,5,6,7,8};
        sc_write(go[1], burst, nkids);
        sc_close(go[1]);

        // Parent simultaneously writes slot 500..508 on the exact same page!
        for (u64 i = 500; i < 508; i++) words[i] = 0x3000000000000000UL ^ r ^ i;

        for (u64 k = 0; k < nkids; k++) {
            int st = 0;
            sc_wait4(pids[k], &st, 0);
            if (st != 0) { errs++; out_str("COW_KID_ERR\n"); }
        }
        for (u64 i = 0; i < 500; i++) {
            u64 want = 0x1000000000000000UL ^ (r << 16) ^ i;
            if (words[i] != want) { errs++; out_str("COW_PARENT_ERR\n"); break; }
        }
    }
    sc_munmap(pg, 2 * PAGE);

    // Part 2: Sibling storm (4 workers running mprotect/MAP_FIXED/munmap/brk/fork/write/read)
    int sgo[2]; sc_pipe2(sgo, 0);
    i64 workers[4];
    for (u64 w = 0; w < 4; w++) {
        i64 c = sc_fork();
        if (c == 0) {
            sc_close(sgo[1]);
            u8 b = 0; sc_read(sgo[0], &b, 1); sc_close(sgo[0]);
            u64 hb0 = sc_brk(0);
            u64 base = 0x0000000300000000UL + (w << 28);
            int p[2]; sc_pipe2(p, 0);
            for (u64 it = 0; it < rounds; it++) {
                sc_mmap(base, 16 * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
                fill_page(base, (w << 32) ^ it);
                sc_mprotect(base + 4 * PAGE, 4 * PAGE, PROT_NONE);
                sc_mprotect(base + 4 * PAGE, 4 * PAGE, PROT_READ);
                sc_mprotect(base, 8 * PAGE, PROT_READ | PROT_WRITE);
                sc_write(p[1], (void *)base, 128);
                u8 buf[128]; sc_read(p[0], buf, 128);
                if (!check_page(base, (w << 32) ^ it)) sc_exit(60);
                sc_brk(hb0 + 8 * PAGE);
                *(volatile u64 *)((hb0 + PAGE - 1) & ~(PAGE - 1)) = it;
                sc_brk(hb0);
                if ((it & 3) == 0) {
                    i64 f = sc_fork();
                    if (f == 0) {
                        if (!check_page(base, (w << 32) ^ it)) sc_exit(61);
                        sc_exit(0);
                    }
                    int fs = 0; sc_wait4(f, &fs, 0);
                    if (fs != 0) sc_exit(62);
                }
                sc_munmap(base, 16 * PAGE);
            }
            sc_close(p[0]); sc_close(p[1]);
            sc_exit(0);
        }
        workers[w] = c;
    }
    sc_close(sgo[0]);
    u8 wb[4] = {1,2,3,4};
    sc_write(sgo[1], wb, 4);
    sc_close(sgo[1]);
    for (u64 w = 0; w < 4; w++) {
        int st = 0; sc_wait4(workers[w], &st, 0);
        if (st != 0) { errs++; out_str("STORM_ERR\n"); }
    }

    out_kv("cow_hammer_errs", (i64)errs);
    return errs ? 1 : 0;
}
