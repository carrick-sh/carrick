// In-JIT chain invalidation under a concurrent munmap/mmap on soft x86 (#3863).
//
// The child spins on vCPU B inside generated code on a stable page `S`: a
// loop that reads a flag word, which soft x86 runs chained inside translated
// code. When the flag says so it jumps to generated code on a second page
// `P`, which stores an immediate and jumps back: after the first visit both
// edges (`S -> P`, `P -> S`) are link words. The parent, on vCPU A, replaces
// `P` every round while the child is spinning in `S`: `munmap`, a fresh
// `mmap` at the same address, and new code with a new immediate. The child
// must store the new immediate on every visit. A link that survived the
// replacement would enter the old translation of `P` and store the previous
// round's value (exit 93).
//
// The spin is bounded (SPIN_ITERATIONS a call) so the run's block budget
// does not depend on how long the parent's system calls take: a child that
// spent its spin parks in a futex wait on the flag, and each round starts by
// sending it back into a fresh spin (FLAG_RESPIN) before the `munmap`.
//
// Exit 7 and "ok" on success.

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

#define ROUNDS 16
#define SPIN_ITERATIONS 50000
#define FLAG_SPIN 0
#define FLAG_VISIT 1
#define FLAG_RETURN 2
#define FLAG_RESPIN 3

// shared[0]: the flag the generated loop reads; shared[1]: what `P` stored.
static volatile long shared[2];
static int child_entered = 0;
static int done_flag = 0;
static unsigned int child_apic_plus1 = 0;
static unsigned char *stable_page = 0;
static unsigned char *visit_page = 0;

static void put32(unsigned char *at, long value) {
    for (int i = 0; i < 4; i++) at[i] = (unsigned char)(value >> (8 * i));
}

// long S(long *shared): 0 when the spin is spent, else the flag it left on.
static void write_stable(void) {
    static const unsigned char head[] = {
        0xb9, 0, 0, 0, 0,       // S0:   mov ecx, SPIN_ITERATIONS
        0x48, 0x8b, 0x17,       // S1:   mov rdx, [rdi]
        0x48, 0x85, 0xd2,       //       test rdx, rdx
        0x75, 0x07,             //       jnz Sgo
        0xff, 0xc9,             //       dec ecx
        0x75, 0xf4,             //       jnz S1
        0x31, 0xc0,             //       xor eax, eax
        0xc3,                   //       ret
        0x48, 0x83, 0xfa, 0x01, // Sgo:  cmp rdx, FLAG_VISIT
        0x75, 0x05,             //       jne Sret
        0xe9, 0, 0, 0, 0,       //       jmp P
        0x48, 0x89, 0xd0,       // Sret: mov rax, rdx
        0xc3,                   //       ret
    };
    for (unsigned i = 0; i < sizeof head; i++) stable_page[i] = head[i];
    put32(stable_page + 1, SPIN_ITERATIONS);
    put32(stable_page + 27, visit_page - (stable_page + 31));
}

// P: mov qword [rdi+8], imm32; mov qword [rdi], FLAG_SPIN; jmp S0
static void write_visit(long imm) {
    static const unsigned char body[] = {
        0x48, 0xc7, 0x47, 0x08, 0, 0, 0, 0, // mov qword [rdi + 8], imm32
        0x48, 0xc7, 0x07, 0, 0, 0, 0,       // mov qword [rdi], 0
        0xe9, 0, 0, 0, 0,                   // jmp S0
    };
    for (unsigned i = 0; i < sizeof body; i++) visit_page[i] = body[i];
    put32(visit_page + 4, imm);
    put32(visit_page + 16, stable_page - (visit_page + 20));
}

// Distinct per round, with the high bit set: the store sign-extends it.
static long round_value(long round) { return (long)(int)(0x80000000u | (0x5a0000u + (unsigned)round)); }

static void child_entry(void) {
    __atomic_store_n(&child_apic_plus1, current_apic_id() + 1u, __ATOMIC_RELEASE);
    __atomic_store_n(&child_entered, 1, __ATOMIC_RELEASE);
    for (;;) {
        long left = ((long (*)(volatile long *))stable_page)(shared);
        if (left == FLAG_RETURN) break;
        if (left == FLAG_RESPIN) {
            __atomic_store_n(&shared[0], FLAG_SPIN, __ATOMIC_RELEASE);
            continue;
        }
        // The spin is spent: park until the parent posts a flag.
        sc(202 /* futex */, (long)&shared[0], 128 /* WAIT|PRIVATE */, FLAG_SPIN, 0, 0, 0);
    }
    __atomic_store_n(&done_flag, 1, __ATOMIC_RELEASE);
    sc(202, (long)&done_flag, 129, 1, 0, 0, 0);
    sc(60, 0, 0, 0, 0, 0, 0);
}

// Post `flag` to the child and wait until it took it.
static void post(long flag) {
    __atomic_store_n(&shared[0], flag, __ATOMIC_RELEASE);
    sc(202 /* futex */, (long)&shared[0], 129 /* WAKE|PRIVATE */, 1, 0, 0, 0);
    while (__atomic_load_n(&shared[0], __ATOMIC_ACQUIRE) != FLAG_SPIN) {
        (void)current_apic_id();
    }
}

void _start(void) {
    unsigned int parent_apic = current_apic_id();
    long region = sc(9, 0, 2 * 4096, 7, 0x22, -1, 0);
    if (region < 0) sc(231, 90, 0, 0, 0, 0, 0);
    stable_page = (unsigned char *)region;
    visit_page = stable_page + 4096;
    write_stable();
    write_visit(round_value(0));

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
    while (__atomic_load_n(&child_entered, __ATOMIC_ACQUIRE) == 0) {
        (void)current_apic_id();
    }
    unsigned int cap = __atomic_load_n(&child_apic_plus1, __ATOMIC_ACQUIRE);
    if (cap == 0 || (cap - 1u) == parent_apic) sc(231, 95, 0, 0, 0, 0, 0);

    for (long round = 0; round < ROUNDS; round++) {
        if (round != 0) {
            // The child starts a fresh spin in `S`, on its own vCPU, and the
            // page it last visited goes away under it.
            post(FLAG_RESPIN);
            if (sc(11 /* munmap */, (long)visit_page, 4096, 0, 0, 0, 0) != 0) sc(231, 96, 0, 0, 0, 0, 0);
            long again = sc(9, (long)visit_page, 4096, 7, 0x32 /* PRIV|ANON|FIXED */, -1, 0);
            if (again != (long)visit_page) sc(231, 97, 0, 0, 0, 0, 0);
            write_visit(round_value(round));
        }
        // Two visits a round: the second runs through the links the first made.
        for (int visit = 0; visit < 2; visit++) {
            shared[1] = 0;
            post(FLAG_VISIT);
            if (shared[1] != round_value(round)) sc(231, 93, 0, 0, 0, 0, 0);
        }
    }
    __atomic_store_n(&shared[0], FLAG_RETURN, __ATOMIC_RELEASE);
    sc(202 /* futex */, (long)&shared[0], 129 /* WAKE|PRIVATE */, 1, 0, 0, 0);
    while (__atomic_load_n(&done_flag, __ATOMIC_ACQUIRE) == 0) {
        long rc = sc(202, (long)&done_flag, 128, 0, 0, 0, 0);
        if (rc != 0 && rc != -11) sc(231, 94, 0, 0, 0, 0, 0);
    }
    sc(1, 1, (long)"ok", 2, 0, 0, 0);
    sc(231, 7, 0, 0, 0, 0, 0);
}
