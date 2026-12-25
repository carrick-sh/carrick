#include "sys.h"
// argv: children mb rounds spinners shared kills. Children together want more than there is, so some are refused, one after the other.
int cmain(int argc, char **argv) {
    (void)argc;
    u64 n = parse_u64(argv[1]), len = parse_u64(argv[2]) << 20, rounds = parse_u64(argv[3]), spins = parse_u64(argv[4]), shared = parse_u64(argv[5]), kills = parse_u64(argv[6]);
    u64 base = (u64)sc_mmap(0, len, 3, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (shared) for (u64 o = 0; o < len; o += PAGE) *(volatile u64 *)(base + o) = 7;
    i64 sp[16], pid[64]; u64 ok = 0, oom = 0, nofork = 0, most = 0, allgone = 0;
    for (u64 i = 0; i < spins; i++) { sp[i] = sc_fork(); if (sp[i] == 0) for (;;) {} }
    for (u64 r = 0; r < rounds; r++) {
        u64 dead = 0;
        for (u64 i = 0; i < n; i++) {
            pid[i] = sc_fork();
            if (pid[i] == 0) { for (u64 o = 0; o < len; o += PAGE) *(volatile u64 *)(base + o) = o ^ i; sc_exit(0); }
            if (pid[i] < 0) nofork++;
        }
        for (u64 i = 0; i < kills; i++) if (pid[(i * 3 + r) % n] > 0) sc_kill(pid[(i * 3 + r) % n], SIGKILL);
        for (u64 i = 0; i < n; i++) { if (pid[i] < 0) continue; int st = 0; sc_wait4(pid[i], &st, 0); if (st) { oom++; dead++; } else ok++; }
        if (dead > most) most = dead;
        if (dead == n) allgone++;
    }
    for (u64 i = 0; i < spins; i++) { sc_kill(sp[i], SIGKILL); int st; sc_wait4(sp[i], &st, 0); }
    out_kv("ok", (i64)ok); out_kv("dead", (i64)oom); out_kv("nofork", (i64)nofork); out_kv("most", (i64)most); out_kv("allgone", (i64)allgone);
    return 0;
}
