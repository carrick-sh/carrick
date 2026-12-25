#include "sys.h"

// Variants of #4964:
// mode 0: brk shrink of big_mb on CPU 0 while child touches need_mb on CPU 1
// mode 1: MAP_FIXED overwrite of big_mb on CPU 0 while child touches need_mb on CPU 1
// mode 2: munmap(big_mb) on CPU 0 while child calls fork() on CPU 1

int cmain(int argc, char **argv) {
    u64 mode = (argc > 1) ? parse_u64(argv[1]) : 0;
    u64 big_mb = (argc > 2) ? parse_u64(argv[2]) : 236;
    u64 need_mb = (argc > 3) ? parse_u64(argv[3]) : 48;
    u64 rounds = (argc > 4) ? parse_u64(argv[4]) : 30;
    u64 big_len = big_mb << 20;
    u64 need_len = need_mb << 20;

    u64 oks = 0, kills = 0, enomems = 0;

    for (u64 r = 0; r < rounds; r++) {
        int go[2], ack[2];
        if (sc_pipe2(go, 0) != 0 || sc_pipe2(ack, 0) != 0) return 2;
        i64 child = sc_fork();
        if (child < 0) return 3;
        if (child == 0) {
            sc_close(go[1]);
            sc_close(ack[0]);
            u8 b = 0;
            if (sc_read(go[0], &b, 1) != 1) sc_exit(20);
            if (mode == 2) {
                i64 gc = sc_fork();
                if (gc == 0) sc_exit(0);
                if (gc < 0) sc_exit(gc == -12 ? 42 : 43);
                int gs = 0; sc_wait4(gc, &gs, 0);
                sc_write(ack[1], &b, 1);
                sc_exit(gs == 0 ? 0 : 44);
            } else {
                i64 m = sc_mmap(0, need_len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
                if (m < 0) sc_exit(m == -12 ? 42 : 21);
                u64 p = (u64)m;
                for (u64 off = 0; off < need_len; off += PAGE) *(volatile u64 *)(p + off) = r ^ off;
                sc_munmap(p, need_len);
                sc_write(ack[1], &b, 1);
                sc_exit(0);
            }
        }
        sc_close(go[0]);
        sc_close(ack[1]);

        u64 hb0 = 0, p = 0;
        if (mode == 0) {
            hb0 = sc_brk(0);
            u64 hb1 = sc_brk(hb0 + big_len);
            if (hb1 != hb0 + big_len) { out_str("FAIL brk grow\n"); return 4; }
            u64 start = (hb0 + PAGE - 1) & ~(PAGE - 1);
            for (u64 va = start; va < hb1; va += PAGE) *(volatile u64 *)va = r ^ va;
        } else {
            i64 m = sc_mmap(0, big_len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (m < 0) { out_str("FAIL mmap\n"); return 5; }
            p = (u64)m;
            for (u64 off = 0; off < big_len; off += PAGE) *(volatile u64 *)(p + off) = r ^ off;
        }

        u8 tok = 1;
        sc_write(go[1], &tok, 1);
        if (mode == 0) {
            sc_brk(hb0);
        } else if (mode == 1) {
            i64 ov = sc_mmap(p, big_len, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
            if (ov != (i64)p) { out_str("FAIL mapfixed\n"); return 6; }
        } else {
            sc_munmap(p, big_len);
        }
        sc_close(go[1]);

        int st = 0;
        sc_wait4(child, &st, 0);
        sc_close(ack[0]);
        if (mode == 1) sc_munmap(p, big_len);

        if (st == 0) oks++;
        else if ((st & 0x7f) == 0 && ((st >> 8) & 0xff) == 42) enomems++;
        else kills++;
    }
    out_kv("mode", (i64)mode);
    out_kv("oks", (i64)oks);
    out_kv("enomems", (i64)enomems);
    out_kv("kills", (i64)kills);
    return (kills || enomems) ? 1 : 0;
}
