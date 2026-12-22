/*
 * madvise(2), MADV_DONTNEED: "subsequent accesses of pages in the range will
 * succeed, but will result in ... zero-fill-on-demand pages for anonymous
 * private mappings." One process: write a private anonymous page, discard
 * it, and read it back.
 *
 * Prints the first byte read after the discard and exits 0 when the whole
 * page reads zero, 1 when it does not, 2 or 3 when mmap or madvise fails.
 * Raw syscalls, no libc; written against the man pages only.
 */
typedef unsigned long u64;
typedef long i64;

#define PAGE 4096UL

#if defined(__aarch64__)
#define NR_WRITE 64
#define NR_EXIT_GROUP 94
#define NR_MMAP 222
#define NR_MADVISE 233
static i64 sc6(u64 nr, u64 a, u64 b, u64 c, u64 d, u64 e, u64 f) {
    register u64 x8 __asm__("x8") = nr;
    register u64 x0 __asm__("x0") = a;
    register u64 x1 __asm__("x1") = b;
    register u64 x2 __asm__("x2") = c;
    register u64 x3 __asm__("x3") = d;
    register u64 x4 __asm__("x4") = e;
    register u64 x5 __asm__("x5") = f;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                     : "memory", "cc");
    return (i64)x0;
}
#elif defined(__x86_64__)
#define NR_WRITE 1
#define NR_EXIT_GROUP 231
#define NR_MMAP 9
#define NR_MADVISE 28
static i64 sc6(u64 nr, u64 a, u64 b, u64 c, u64 d, u64 e, u64 f) {
    register u64 r10 __asm__("r10") = d;
    register u64 r8 __asm__("r8") = e;
    register u64 r9 __asm__("r9") = f;
    i64 ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(nr), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9)
                     : "rcx", "r11", "memory");
    return ret;
}
#endif

static __attribute__((noreturn)) void leave(int code) {
    for (;;) {
        (void)sc6(NR_EXIT_GROUP, (u64)code, 0, 0, 0, 0, 0);
    }
}

__attribute__((noreturn)) void _start(void) {
    i64 raw = sc6(NR_MMAP, 0, PAGE, 3 /* RW */, 0x22 /* PRIVATE|ANONYMOUS */, ~0UL, 0);
    if (raw < 0 && raw > -4096) {
        leave(2);
    }
    volatile unsigned char *page = (volatile unsigned char *)raw;
    for (u64 i = 0; i < PAGE; i++) {
        page[i] = 'D';
    }
    if (sc6(NR_MADVISE, (u64)raw, PAGE, 4 /* MADV_DONTNEED */, 0, 0, 0) != 0) {
        leave(3);
    }
    unsigned char first = page[0];
    int wrong = 0;
    for (u64 i = 0; i < PAGE; i++) {
        wrong |= page[i] != 0;
    }
    static char line[] = "FIRST_BYTE 0x??\n";
    static const char hex[] = "0123456789abcdef";
    line[13] = hex[first >> 4];
    line[14] = hex[first & 15];
    (void)sc6(NR_WRITE, 1, (u64)line, sizeof line - 1, 0, 0, 0);
    leave(wrong ? 1 : 0);
}
