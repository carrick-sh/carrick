// #3275: a host-file `pread64` into a fresh, never-touched anonymous map.
// Linux makes each destination page resident as the read's copy writes it,
// so one call moves the whole image. The witness counts, through the EL1
// census, how many times the guest kernel crossed to the host for this
// syscall: it must be a small constant per call, never one per destination
// page.
//
// Each of THREADS threads (the root included) runs ITERATIONS rounds of
// mmap, pread64 of this image into the map, a byte check and munmap.
// Prints `preads=<calls>` (every pread64 made, short reads included) and
// exits 7; 92 an unreadable image, 93 a wrong answer, 90 wrong bytes, 99 a
// failed mmap or munmap.
//
// No libc: the threads are raw `clone` calls on mapped stacks.
#ifndef ITERATIONS
#define ITERATIONS 8
#endif
#ifndef THREADS
#define THREADS 1
#endif
#define READ_SPAN (1024 * 1024)

static long sc(long n, long a, long b, long c, long d, long e, long f) {
    register long r10 __asm__("r10") = d;
    register long r8 __asm__("r8") = e;
    register long r9 __asm__("r9") = f;
    long ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9) : "rcx", "r11", "memory");
    return ret;
}
// rdi: clone flags; rsi: the new stack, holding the argument then the entry.
long thread_spawn(long flags, void *stack);
__asm__(".globl thread_spawn\n"
        "thread_spawn:\n"
        " mov $56,%eax\n"
        " xor %edx,%edx\n"
        " xor %r10d,%r10d\n"
        " xor %r8d,%r8d\n"
        " syscall\n"
        " test %rax,%rax\n"
        " jnz 1f\n"
        " pop %rdi\n"
        " pop %rax\n"
        " call *%rax\n"
        " mov $60,%eax\n"
        " xor %edi,%edi\n"
        " syscall\n"
        "1: ret\n");

// The image is larger than a few pages so each read writes many fresh
// destination pages (about 130 here).
__attribute__((used)) static const char image_pad[512 * 1024] = {1};
#define CLONE_THREAD_FLAGS 0x50f00 /* VM | FS | FILES | SIGHAND | THREAD | SYSVSEM */
static long image_fd = -1;
static long image_size;
static char probe[READ_SPAN];
static volatile long calls;
static volatile int done;
static volatile int wrong;
static volatile int differs;
static volatile int bad;

static long read_all(long buf, long cap) {
    long got_all = 0;
    while (got_all < cap) {
        long got = sc(17, image_fd, buf + got_all, cap - got_all, got_all, 0, 0);
        __sync_fetch_and_add(&calls, 1);
        if (got < 0) return got;
        if (got == 0) break;
        got_all += got;
    }
    return got_all;
}

static void reader(void *unused) {
    (void)unused;
    for (int i = 0; i < ITERATIONS; i++) {
        long map = sc(9, 0, READ_SPAN, 3, 0x22, -1, 0); // PROT_READ|WRITE, PRIVATE|ANONYMOUS
        if (map < 0 && map > -4096) {
            bad = 1;
            break;
        }
        long got = read_all(map, READ_SPAN);
        if (got != image_size) {
            wrong = 1;
        } else {
            for (long b = 0; b < got; b++)
                if (((volatile char *)map)[b] != probe[b]) {
                    differs = 1;
                    break;
                }
        }
        if (sc(11, map, READ_SPAN, 0, 0, 0, 0) != 0) bad = 1;
    }
    __sync_fetch_and_add(&done, 1);
}

static void spawn(void (*entry)(void *)) {
    long stack = sc(9, 0, 65536, 3, 0x22, -1, 0);
    if (stack < 0 && stack > -4096) sc(231, 99, 0, 0, 0, 0, 0);
    long *top = (long *)(stack + 65536);
    *--top = (long)entry;
    *--top = 0;
    if (thread_spawn(CLONE_THREAD_FLAGS, top) < 0) sc(231, 99, 0, 0, 0, 0, 0);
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
    sc(1, 1, (long)line, n, 0, 0, 0);
}

__attribute__((used)) void start_c(long *sp) {
    char **argv = (char **)(sp + 1);
    image_fd = sc(257, -100, (long)argv[0], 0, 0, 0, 0); // openat(AT_FDCWD, image, O_RDONLY)
    for (long off = 0; off < READ_SPAN; off += 4096) probe[off] = 1;
    image_size = image_fd < 0 ? -1 : read_all((long)probe, READ_SPAN);
    if (image_size < (long)sizeof image_pad || image_size >= READ_SPAN) sc(231, 92, 0, 0, 0, 0, 0);
    calls = 0; // count only the fresh-map reads
    for (int i = 1; i < THREADS; i++) spawn(reader);
    reader(0);
    while (done < THREADS) sc(24, 0, 0, 0, 0, 0, 0); // sched_yield
    if (bad) sc(231, 99, 0, 0, 0, 0, 0);
    if (wrong) sc(231, 93, 0, 0, 0, 0, 0);
    if (differs) sc(231, 90, 0, 0, 0, 0, 0);
    put_decimal(calls, "preads=", 7);
    sc(231, 7, 0, 0, 0, 0, 0);
}
__asm__(".globl _start\n_start:\n mov %rsp,%rdi\n and $-16,%rsp\n call start_c\n hlt\n");
