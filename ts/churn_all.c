#include "sys.h"

// argv: workers chunk_mb rounds mode
// mode 0: munmap churn
// mode 1: brk grow/shrink churn
// mode 2: MAP_FIXED overwrite churn
// mode 3: mixed sizes (some 1-page, some chunk_mb)
int cmain(int argc, char **argv) {
    u64 workers = (argc > 1) ? parse_u64(argv[1]) : 4;
    u64 chunk_mb = (argc > 2) ? parse_u64(argv[2]) : 24;
    u64 rounds = (argc > 3) ? parse_u64(argv[3]) : 30;
    u64 mode = (argc > 4) ? parse_u64(argv[4]) : 0;

    int go[2];
    if (sc_pipe2(go, 0) != 0) return 2;

    i64 pids[64];
    if (workers > 64) workers = 64;
    for (u64 w = 0; w < workers; w++) {
        i64 pid = sc_fork();
        if (pid < 0) return 3;
        if (pid == 0) {
            sc_close(go[1]);
            u8 b = 0;
            if (sc_read(go[0], &b, 1) != 1) sc_exit(10);
            sc_close(go[0]);

            u64 len = chunk_mb << 20;
            if (mode == 3 && (w & 1)) len = 4 * PAGE;
            u64 hb0 = (mode == 1) ? sc_brk(0) : 0;
            u64 fixed_p = 0;
            if (mode == 2) {
                i64 m = sc_mmap(0, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
                if (m < 0) sc_exit(11);
                fixed_p = (u64)m;
            }
            for (u64 r = 0; r < rounds; r++) {
                u64 tag = (w << 40) ^ (r << 20) ^ 0x5a5a5a5aUL;
                if (mode == 1) {
                    u64 hb1 = sc_brk(hb0 + len);
                    if (hb1 != hb0 + len) sc_exit(12);
                    u64 start = (hb0 + PAGE - 1) & ~(PAGE - 1);
                    for (u64 va = start; va < hb1; va += PAGE) *(volatile u64 *)va = tag ^ va;
                    for (u64 va = start; va < hb1; va += PAGE) if (*(volatile u64 *)va != (tag ^ va)) sc_exit(40);
                    sc_brk(hb0);
                } else if (mode == 2) {
                    i64 ov = sc_mmap(fixed_p, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
                    if (ov != (i64)fixed_p) sc_exit(13);
                    for (u64 off = 0; off < len; off += PAGE) *(volatile u64 *)(fixed_p + off) = tag ^ off;
                    for (u64 off = 0; off < len; off += PAGE) if (*(volatile u64 *)(fixed_p + off) != (tag ^ off)) sc_exit(41);
                } else {
                    i64 m = sc_mmap(0, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
                    if (m < 0) sc_exit(14);
                    u64 p = (u64)m;
                    for (u64 off = 0; off < len; off += PAGE) *(volatile u64 *)(p + off) = tag ^ off;
                    for (u64 off = 0; off < len; off += PAGE) if (*(volatile u64 *)(p + off) != (tag ^ off)) sc_exit(42);
                    sc_munmap(p, len);
                }
            }
            if (mode == 2) sc_munmap(fixed_p, len);
            sc_exit(0);
        }
        pids[w] = pid;
    }
    sc_close(go[0]);
    for (u64 w = 0; w < workers; w++) {
        u8 b = 1;
        sc_write(go[1], &b, 1);
    }
    sc_close(go[1]);

    u64 oks = 0, kills = 0, corrupt = 0;
    for (u64 w = 0; w < workers; w++) {
        int st = 0;
        sc_wait4(pids[w], &st, 0);
        if (st == 0) oks++;
        else if ((st & 0x7f) == 0 && ((st >> 8) & 0xff) >= 40) corrupt++;
        else kills++;
    }
    out_kv("oks", (i64)oks);
    out_kv("kills", (i64)kills);
    out_kv("corrupt", (i64)corrupt);
    return (corrupt ? 2 : (kills ? 1 : 0));
}
