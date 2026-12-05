// A pipeline child forks a command-substitution writer and reads its pipe.
// The outer parent acts as cat. Every inherited writer must close before EOF.
static long sc(long n, long a, long b, long c, long d) {
    register long r10 __asm__("r10") = d;
    long ret;
    __asm__ volatile("syscall" : "=a"(ret)
                     : "0"(n), "D"(a), "S"(b), "d"(c), "r"(r10)
                     : "rcx", "r11", "memory");
    return ret;
}

static void die(long code) {
    sc(231, code, 0, 0, 0);
    for (;;) {}
}

void main_c(void) {
    int outer[2];
    if (sc(293, (long)outer, 0, 0, 0) != 0) die(90);
    long left = sc(56, 17, 0, 0, 0);
    if (left < 0) die(91);
    if (left == 0) {
        sc(3, outer[0], 0, 0, 0);
        int inner[2];
        if (sc(293, (long)inner, 0, 0, 0) != 0) die(92);
        long writer = sc(56, 17, 0, 0, 0);
        if (writer < 0) die(93);
        if (writer == 0) {
            sc(3, inner[0], 0, 0, 0);
            if (sc(1, inner[1], (long)"r1\n", 3, 0) != 3) die(94);
            sc(3, inner[1], 0, 0, 0);
            die(0);
        }
        sc(3, inner[1], 0, 0, 0);
        char bytes[8];
        long n = sc(0, inner[0], (long)bytes, sizeof(bytes), 0);
        if (n != 3) die(95);
        if (sc(0, inner[0], (long)bytes + n, sizeof(bytes) - n, 0) != 0) die(96);
        sc(3, inner[0], 0, 0, 0);
        int status = -1;
        if (sc(61, writer, (long)&status, 0, 0) != writer || status != 0) die(97);
        if (sc(1, outer[1], (long)bytes, n, 0) != n) die(98);
        sc(3, outer[1], 0, 0, 0);
        die(0);
    }
    sc(3, outer[1], 0, 0, 0);
    char bytes[8];
    long n = sc(0, outer[0], (long)bytes, sizeof(bytes), 0);
    if (n != 3 || bytes[0] != 'r' || bytes[1] != '1' || bytes[2] != '\n') die(99);
    if (sc(0, outer[0], (long)bytes, sizeof(bytes), 0) != 0) die(100);
    sc(3, outer[0], 0, 0, 0);
    int status = -1;
    if (sc(61, left, (long)&status, 0, 0) != left || status != 0) die(101);
    sc(1, 1, (long)"r1\n", 3, 0);
    die(7);
}

__asm__(".globl _start\n_start:\n and $-16,%rsp\n call main_c\n hlt\n");
