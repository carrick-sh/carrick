// Minimal two-thread witness for soft x86 sibling vCPU execution (#3386).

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

static unsigned int current_apic_id(void) {
    unsigned int eax = 1, ebx = 0, ecx = 0, edx = 0;
    __asm__ volatile("cpuid" : "+a"(eax), "=b"(ebx), "+c"(ecx), "=d"(edx));
    return (ebx >> 24) & 0xffu;
}

static int done_flag = 0;
static unsigned int apic_mask = 0;

static void child_entry(void) {
    __atomic_fetch_or(&apic_mask, 1u << current_apic_id(), __ATOMIC_RELAXED);
    __atomic_store_n(&done_flag, 1, __ATOMIC_RELEASE);
    sc(202, (long)&done_flag, 129, 1, 0, 0, 0);
    sc(60, 0, 0, 0, 0, 0, 0);
}

void _start(void) {
    __atomic_fetch_or(&apic_mask, 1u << current_apic_id(), __ATOMIC_RELAXED);
    long stack = sc(9 /* mmap */, 0, 4096, 3 /* RW */, 0x22 /* PRIV|ANON */, -1, 0);
    if (stack < 0) sc(231, 91, 0, 0, 0, 0, 0);
    long sp = stack + 4096;
    long flags = 0x50f00; /* VM | FS | FILES | SIGHAND | THREAD | SYSVSEM */
    register long fn __asm__("r9") = (long)child_entry;
    long tid;
    __asm__ volatile(
        "mov $56, %%eax\n"
        "xor %%edx, %%edx\n"
        "xor %%r10d, %%r10d\n"
        "xor %%r8d, %%r8d\n"
        "syscall\n"
        "test %%rax, %%rax\n"
        "jnz 1f\n"
        "call *%%r9\n"
        "mov $60, %%eax\n"
        "xor %%edi, %%edi\n"
        "syscall\n"
        "1:\n"
        : "=a"(tid)
        : "D"(flags), "S"(sp), "r"(fn)
        : "rcx", "rdx", "r8", "r10", "r11", "memory");
    if (tid < 0) sc(231, 92, 0, 0, 0, 0, 0);
    while (__atomic_load_n(&done_flag, __ATOMIC_ACQUIRE) == 0) {
        long rc = sc(202, (long)&done_flag, 128, 0, 0, 0, 0);
        if (rc != 0 && rc != -11) sc(231, 94, 0, 0, 0, 0, 0);
    }
    if (__atomic_load_n(&apic_mask, __ATOMIC_ACQUIRE) != 3u) sc(231, 93, 0, 0, 0, 0, 0);
    sc(1, 1, (long)"ok", 2, 0, 0, 0);
    sc(231, 7, 0, 0, 0, 0, 0);
}
