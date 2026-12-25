#include "sys.h"

// Thousands of forks, execs, mmap/mprotect/munmap/brk cycles for CLEAN leak check.

int cmain(int argc, char **argv) {
    u64 n_fork = (argc > 1) ? parse_u64(argv[1]) : 1000;
    u64 n_exec = (argc > 2) ? parse_u64(argv[2]) : 1000;
    u64 n_map  = (argc > 3) ? parse_u64(argv[3]) : 2000;

    // 1. Fork + COW + wait
    u64 sh = (u64)sc_mmap(0, 8 * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    for (u64 i = 0; i < 8; i++) fill_page(sh + i * PAGE, 0xabc + i);
    for (u64 i = 0; i < n_fork; i++) {
        i64 pid = sc_fork();
        if (pid < 0) return 2;
        if (pid == 0) {
            fill_page(sh + (i % 8) * PAGE, 0xdef + i);
            sc_exit(0);
        }
        int st = 0;
        if (sc_wait4(pid, &st, 0) != pid || st != 0) return 3;
    }
    sc_munmap(sh, 8 * PAGE);

    // 2. Fork + exec /small
    for (u64 i = 0; i < n_exec; i++) {
        i64 pid = sc_fork();
        if (pid < 0) return 4;
        if (pid == 0) {
            char *av[2] = { "/small", 0 };
            char *ev[1] = { 0 };
            sc_execve("/small", av, ev);
            sc_exit(99);
        }
        int st = 0;
        if (sc_wait4(pid, &st, 0) != pid || st != 0) return 5;
    }

    // 3. mmap / touch / mprotect / split / merge / munmap / brk
    u64 hb0 = sc_brk(0);
    for (u64 i = 0; i < n_map; i++) {
        i64 m = sc_mmap(0, 8 * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (m < 0) return 6;
        u64 a = (u64)m;
        *(volatile u64 *)a = i;
        *(volatile u64 *)(a + 7 * PAGE) = i ^ 1;
        sc_mprotect(a + 2 * PAGE, 2 * PAGE, PROT_READ);
        sc_mprotect(a + 2 * PAGE, 2 * PAGE, PROT_NONE);
        sc_mprotect(a + 2 * PAGE, 2 * PAGE, PROT_READ | PROT_WRITE);
        sc_munmap(a + 3 * PAGE, 2 * PAGE);
        sc_munmap(a, 3 * PAGE);
        sc_munmap(a + 5 * PAGE, 3 * PAGE);
        if ((i & 3) == 0) {
            u64 h = sc_brk(hb0 + 4 * PAGE);
            *(volatile u64 *)((hb0 + PAGE - 1) & ~(PAGE - 1)) = i;
            sc_brk(hb0);
            (void)h;
        }
    }

    out_str("churn=ok\n");
    return 0;
}
