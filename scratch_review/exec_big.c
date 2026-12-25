#include "sys.h"

int cmain(int argc, char **argv) {
    u64 lim_mb = (argc > 1) ? parse_u64(argv[1]) : 1;
    u64 m = (u64)sc_mmap(0, PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    fill_page(m, 0xabcdef1234567890UL);
    struct rlimit64 lim = { lim_mb << 20, lim_mb << 20 };
    sc_prlimit64(0, RLIMIT_DATA, &lim, 0);
    char *av[2] = { "/big", 0 };
    char *ev[1] = { 0 };
    i64 er = sc_execve("/big", av, ev);
    out_kv("exec_big_ret", er);
    out_kv("exec_big_old_ok", check_page(m, 0xabcdef1234567890UL));
    sc_munmap(m, PAGE);
    return 0;
}
