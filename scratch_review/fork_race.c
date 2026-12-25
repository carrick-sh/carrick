#include "sys.h"

// Fork beside concurrent munmap, mprotect, and execve across multiple CPUs.
// Also tests orphan-page / partial-block unmap + fork + MAP_FIXED + zero scan.

int cmain(int argc, char **argv) {
    u64 rounds = (argc > 1) ? parse_u64(argv[1]) : 100;
    u64 errs = 0;

    for (u64 r = 0; r < rounds; r++) {
        // Fork child A that rapidly execs /small
        i64 ca = sc_fork();
        if (ca < 0) { errs++; continue; }
        if (ca == 0) {
            char *av[2] = { "/small", 0 };
            char *ev[1] = { 0 };
            sc_execve("/small", av, ev);
            sc_exit(99);
        }

        // Meanwhile parent does mmap + touch + fork B + mprotect + munmap + MAP_FIXED
        u64 b = (u64)sc_mmap(0, 2 * BLOCK, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if ((i64)b < 0) { errs++; break; }
        for (u64 i = 0; i < 64; i++) fill_page(b + i * 16 * PAGE, 0x100000UL + r * 100 + i);

        i64 cb = sc_fork();
        if (cb == 0) {
            // Child B toggles rights, cuts middle, remaps, checks zeros and originals
            sc_mprotect(b, BLOCK, PROT_READ);
            sc_mprotect(b, BLOCK, PROT_READ | PROT_WRITE);
            sc_munmap(b + 16 * PAGE, 32 * PAGE);
            i64 rm = sc_mmap(b + 16 * PAGE, 32 * PAGE, PROT_READ | PROT_WRITE,
                             MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
            if (rm != (i64)(b + 16 * PAGE)) sc_exit(10);
            if (!check_zero_page(b + 16 * PAGE)) sc_exit(11);
            if (!check_page(b, 0x100000UL + r * 100)) sc_exit(12);
            if (!check_page(b + 48 * PAGE, 0x100000UL + r * 100 + 3)) sc_exit(13);
            char *av[2] = { "/small", 0 };
            char *ev[1] = { 0 };
            sc_execve("/small", av, ev);
            sc_exit(98);
        }

        // Parent simultaneously forks C, mprotects, munmaps!
        i64 cc = sc_fork();
        if (cc == 0) {
            sc_mprotect(b, 2 * BLOCK, PROT_NONE);
            sc_mprotect(b, 2 * BLOCK, PROT_READ | PROT_WRITE);
            if (!check_page(b + 32 * PAGE, 0x100000UL + r * 100 + 2)) sc_exit(20);
            fill_page(b + 32 * PAGE, 0x999999UL + r);
            if (!check_page(b + 32 * PAGE, 0x999999UL + r)) sc_exit(21);
            sc_exit(0);
        }

        sc_mprotect(b, 64 * PAGE, PROT_READ);
        sc_munmap(b + 64 * PAGE, BLOCK);
        sc_mprotect(b, 64 * PAGE, PROT_READ | PROT_WRITE);
        if (!check_page(b + 32 * PAGE, 0x100000UL + r * 100 + 2)) errs++;
        sc_munmap(b, 64 * PAGE);
        sc_munmap(b + BLOCK + 64 * PAGE, BLOCK - 64 * PAGE);

        int sa = 0, sb = 0, sc = 0;
        sc_wait4(ca, &sa, 0);
        sc_wait4(cb, &sb, 0);
        sc_wait4(cc, &sc, 0);
        if (sa != 0 || sb != 0 || sc != 0) errs++;
    }
    out_kv("fork_race_errs", (i64)errs);
    return errs ? 1 : 0;
}
