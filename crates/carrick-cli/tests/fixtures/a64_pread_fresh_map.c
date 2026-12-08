// #3275, AArch64 twin of x86_pread_fresh_map.c (one thread): a host-file
// `pread64` into a fresh, never-touched anonymous map. Linux makes each
// destination page resident as the read's copy writes it; the witness
// counts, through the EL1 census, how many times the guest kernel
// dispatched the syscall: a small constant per call, never one per
// destination page.
//
// ITERATIONS rounds of mmap, pread64 of this image into the map, a byte
// check and munmap. Prints `preads=<calls>` (every pread64 of the rounds,
// short reads included) and exits 7; 92 an unreadable image, 93 a wrong
// answer, 90 wrong bytes, 99 a failed mmap or munmap. No libc.
#ifndef ITERATIONS
#define ITERATIONS 8
#endif
#define READ_SPAN (1024 * 1024)

static long sc(long n, long a, long b, long c, long d, long e, long f) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    register long x4 __asm__("x4") = e;
    register long x5 __asm__("x5") = f;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                     : "memory");
    return x0;
}

// The image is larger than a few pages so each read writes many fresh
// destination pages (about 130 here).
__attribute__((used)) static const char image_pad[512 * 1024] = {1};
static long image_fd = -1;
static long image_size;
static char probe[READ_SPAN];
static long calls;

static long read_all(long buf, long cap) {
    long got_all = 0;
    while (got_all < cap) {
        long got = sc(67, image_fd, buf + got_all, cap - got_all, got_all, 0, 0); // pread64
        calls++;
        if (got < 0) return got;
        if (got == 0) break;
        got_all += got;
    }
    return got_all;
}

static void put_decimal(long value, const char *prefix, long prefix_len) {
    char line[48];
    long n = 0;
    for (long i = 0; i < prefix_len; i++) line[n++] = prefix[i];
    char digits[24];
    long d = 0;
    do {
        digits[d++] = '0' + (char)(value % 10);
        value /= 10;
    } while (value);
    while (d) line[n++] = digits[--d];
    line[n++] = '\n';
    sc(64, 1, (long)line, n, 0, 0, 0); // write
}

__attribute__((used)) void start_c(long *sp) {
    char **argv = (char **)(sp + 1);
    image_fd = sc(56, -100, (long)argv[0], 0, 0, 0, 0); // openat(AT_FDCWD, image, O_RDONLY)
    for (long off = 0; off < READ_SPAN; off += 4096) probe[off] = 1;
    image_size = image_fd < 0 ? -1 : read_all((long)probe, READ_SPAN);
    if (image_size < (long)sizeof image_pad || image_size >= READ_SPAN) sc(94, 92, 0, 0, 0, 0, 0);
    calls = 0; // count only the fresh-map reads
    for (int i = 0; i < ITERATIONS; i++) {
        long map = sc(222, 0, READ_SPAN, 3, 0x22, -1, 0); // PROT_READ|WRITE, PRIVATE|ANONYMOUS
        if (map < 0 && map > -4096) sc(94, 99, 0, 0, 0, 0, 0);
        long got = read_all(map, READ_SPAN);
        if (got != image_size) sc(94, 93, 0, 0, 0, 0, 0);
        for (long b = 0; b < got; b++)
            if (((volatile char *)map)[b] != probe[b]) sc(94, 90, 0, 0, 0, 0, 0);
        if (sc(215, map, READ_SPAN, 0, 0, 0, 0) != 0) sc(94, 99, 0, 0, 0, 0, 0); // munmap
    }
    put_decimal(calls, "preads=", 7);
    sc(94, 7, 0, 0, 0, 0, 0); // exit_group
}
__asm__(".globl _start\n_start:\n mov x0, sp\n and sp, x0, #-16\n bl start_c\n1: b 1b\n");
