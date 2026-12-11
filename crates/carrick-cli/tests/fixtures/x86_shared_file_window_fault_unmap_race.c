// #3153: two live threads in one MM race a first touch of a shared-file
// window page against a sibling edit of that page. The touch is a hardware
// load (`movb`), or with -DNATIVE_TOUCH a pread(2) copy-out into the page
// (the native-service path). The sibling edit is munmap, or with
// -DSIBLING_MPROTECT an mprotect(PROT_READ) followed by the munmap that
// resets the round. With -DSIBLING_MPROTECT_UPGRADE the page is mapped
// PROT_READ (the file is open O_RDWR, so Linux allows the upgrade) and the
// sibling's mprotect raises it to PROT_READ|PROT_WRITE; the native touch is
// then a pwrite(2) copy-in from the page to a sink file. With
// -DIN_FORK_CHILD the race runs in a fork child; with -DRING_COPY_IN the
// touch is nanosleep(2)'s copy-in of its (zero) timespec from the page. The touch may complete, take SIGSEGV (hardware) or
// EFAULT (pread) after the unmap or protect, but descriptor publication must
// stay ordered with the sibling edit. Linux prints `R` and exits 7.
//
// No libc.
#ifndef ROUNDS
#define ROUNDS 3000
#endif
#define PAGE 4096L
#define PROT_READ 1L
#define PROT_RW 3L
#define MAP_SHARED_FIXED_NOREPLACE 0x100001L
#define CLONE_THREAD_FLAGS 0x50f00L
#define OLD_ADDR 0x20000000L
#define ANCHOR_ADDR 0x22000000L
#define AT_FDCWD (-100L)
#define O_RDWR 2L
#define O_CREAT 0100L
#define O_TRUNC 01000L

static long sc(long n, long a, long b, long c, long d, long e, long f) {
    register long r10 __asm__("r10") = d;
    register long r8 __asm__("r8") = e;
    register long r9 __asm__("r9") = f;
    long ret;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9)
                     : "rcx", "r11", "memory");
    return ret;
}

static void quit(long code) {
    sc(231, code, 0, 0, 0, 0, 0);
    for (;;) {
    }
}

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
void restorer(void);
__asm__(".globl restorer\nrestorer:\n mov $15,%eax\n syscall\n hlt\n");
unsigned char probe_byte(volatile unsigned char *address);
extern char probe_after;
__asm__(".globl probe_byte\n"
        "probe_byte:\n"
        " movb (%rdi),%al\n"
        ".globl probe_after\n"
        "probe_after:\n"
        " ret\n");

static volatile long posted = -1;
static volatile long touching = -1;
static volatile long finished = -1;
static volatile long stop;
static volatile long touches;
static volatile long segvs;
static long window_fd = -1;
static long sink_fd = -1;

#ifdef SIBLING_MPROTECT_UPGRADE
#define SIBLING_MPROTECT
#define ROUND_PROT PROT_READ
#define SIBLING_PROT PROT_RW
#else
#define ROUND_PROT PROT_RW
#define SIBLING_PROT PROT_READ
#endif

static void on_segv(int sig, void *info, void *context) {
    (void)info;
    if (sig != 11)
        quit(94);
    // Linux x86_64 ucontext_t: uc_mcontext.gregs[REG_RIP]. Resume after the
    // single faulting load so the next schedule remains observable.
    *(unsigned long *)((char *)context + 168) = (unsigned long)&probe_after;
    segvs++;
}

static void toucher(void *unused) {
    (void)unused;
    for (long round = 0; round < ROUNDS; round++) {
        while (posted < round)
            sc(24, 0, 0, 0, 0, 0, 0);
        touching = round;
#if defined(RING_COPY_IN)
        // nanosleep(2) copies its zero timespec in from the page in ring.
        long slept = sc(35, OLD_ADDR + 64, 0, 0, 0, 0, 0);
        if (slept == 0)
            touches++;
        else if (slept == -14)
            segvs++;
        else
            quit(95);
#elif defined(NATIVE_TOUCH) && defined(SIBLING_MPROTECT_UPGRADE)
        long read = sc(18, sink_fd, OLD_ADDR, 1, 0, 0, 0);
        if (read == 1)
            touches++;
        else if (read == -14)
            segvs++;
        else
            quit(95);
#elif defined(NATIVE_TOUCH)
        long read = sc(17, window_fd, OLD_ADDR, 1, 0, 0, 0);
        if (read == 1)
            touches++;
        else if (read == -14)
            segvs++;
        else
            quit(95);
#else
        long before = segvs;
        (void)probe_byte((volatile unsigned char *)OLD_ADDR);
        if (segvs == before)
            touches++;
#endif
        finished = round;
    }
    stop = 1;
    for (;;)
        sc(24, 0, 0, 0, 0, 0, 0);
}

static void *shared_map(long fd, long address, long prot) {
    long map = sc(9, address, PAGE, prot, MAP_SHARED_FIXED_NOREPLACE, fd, 0);
    if (map != address)
        quit(99);
    return (void *)map;
}

static void race(void);

void start_c(void) {
#ifdef IN_FORK_CHILD
    // Run the race in a fork child, whose faults and user copies the
    // native service serves (`apply_fault_reply`), and answer its status.
    long child = sc(57, 0, 0, 0, 0, 0, 0);
    if (child < 0)
        quit(99);
    if (child > 0) {
        int status = 0;
        if (sc(61, child, (long)&status, 0, 0, 0, 0) != child)
            quit(99);
        quit((status >> 8) & 0xff);
    }
#endif
    race();
}

static void race(void) {
    long fd = sc(257, AT_FDCWD, (long)"window-race", O_RDWR | O_CREAT | O_TRUNC,
                 0600, 0, 0);
    if (fd < 0 || sc(77, fd, PAGE, 0, 0, 0, 0) != 0)
        quit(99);
    window_fd = fd;
    sink_fd = sc(257, AT_FDCWD, (long)"window-sink", O_RDWR | O_CREAT | O_TRUNC, 0600, 0,
                 0);
    if (sink_fd < 0)
        quit(99);
    // Keep the file source live independently of the raced reservation. This
    // isolates descriptor publication ordering from #3838's separate source-
    // retention fix while still driving the same Map/unmap interleaving.
    volatile unsigned char *anchor = shared_map(fd, ANCHOR_ADDR, PROT_RW);
    anchor[0] = 1;
    unsigned long action[4] = {(unsigned long)on_segv,
                               0x04000004UL /* SA_RESTORER | SA_SIGINFO */,
                               (unsigned long)restorer, 0};
    if (sc(13, 11, (long)action, 0, 8, 0, 0) != 0)
        quit(99);
    long stack = sc(9, 0, 65536, 3, 0x22, -1, 0);
    if (stack < 0 && stack > -4096)
        quit(99);
    long *top = (long *)(stack + 65536) - 2;
    top[0] = 0;
    top[1] = (long)toucher;
    if (thread_spawn(CLONE_THREAD_FLAGS, top) < 0)
        quit(99);

    for (long round = 0; round < ROUNDS; round++) {
        shared_map(fd, OLD_ADDR, ROUND_PROT);
        posted = round;
        while (touching < round)
            sc(24, 0, 0, 0, 0, 0, 0);
        for (long spin = 0; spin < (round & 31); spin++)
            __asm__ volatile("pause" ::: "memory");
#ifdef SIBLING_MPROTECT
        if (sc(10, OLD_ADDR, PAGE, SIBLING_PROT, 0, 0, 0) != 0)
            quit(98);
        while (finished < round)
            sc(24, 0, 0, 0, 0, 0, 0);
        if (sc(11, OLD_ADDR, PAGE, 0, 0, 0, 0) != 0)
            quit(99);
#else
        if (sc(11, OLD_ADDR, PAGE, 0, 0, 0, 0) != 0)
            quit(99);
        while (finished < round)
            sc(24, 0, 0, 0, 0, 0, 0);
#endif
    }
    while (!stop)
        sc(24, 0, 0, 0, 0, 0, 0);
    if (touches + segvs != ROUNDS)
        quit(96);
    sc(1, 1, (long)"R\n", 2, 0, 0, 0);
    quit(7);
}

__asm__(".globl _start\n_start:\n and $-16,%rsp\n call start_c\n hlt\n");
