// Shared anonymous mappings (#3176): mmap(MAP_SHARED|MAP_ANONYMOUS).
//
// mmap(2): "Updates to the mapping are visible to other processes mapping
// the same region", and a forked child inherits the mapping (fork(2)), so a
// parent and its child store into the same zero-filled pages.
//
// Rows (each prints its result and ok or BAD; the test compares with a
// native run):
//   anon_mmap          two shared anonymous pages, zero-filled;
//   anon_child_store   a child writes both pages, its reaped parent reads them;
//   anon_live_*        two live processes, each reading the other's store
//                      while both run (pipes order the steps, no sleeps);
//   anon_protect       mprotect of one page read-only;
//   anon_child_munmap  a child unmaps one page; the parent's page stays
//                      mapped and shared with a second child;
//   anon_large_*       a 3 MiB mapping, written by a child at both ends;
//   anon_mremap_*      MREMAP_MAYMOVE growth keeps the shared bytes; a
//                      touch past the object's size is SIGBUS.
// The root runs every row, then a forked child runs them all again (a
// native child's mmap, and its grandchildren). Exit 7 when every row ran.
//
// No libc and no startup code.
static long sc(long n, long a, long b, long c, long d, long e, long f) {
    register long r10 __asm__("r10") = d;
    register long r8 __asm__("r8") = e;
    register long r9 __asm__("r9") = f;
    long ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9) : "rcx", "r11", "memory");
    return ret;
}
enum { READ = 0, WRITE = 1, CLOSE = 3, MMAP = 9, MPROTECT = 10, MUNMAP = 11, PIPE = 22, MREMAP = 25, FORK = 57,
       EXIT = 60, WAIT4 = 61 };
#define MAP_SHARED 1
#define MAP_ANONYMOUS 0x20
#define MREMAP_MAYMOVE 1
#define PROT_READ 1
#define PROT_RW 3
#define PG 4096L
static int put(char *out, const char *s) {
    int n = 0;
    while (*s) out[n++] = *s++;
    return n;
}
static void row(const char *who, const char *name, long ret, int ok) {
    char out[160];
    int n = put(out, who);
    out[n++] = ' ';
    n += put(out + n, name);
    n += put(out + n, " ret=");
    unsigned long u = (unsigned long)ret;
    for (int i = 60; i >= 0; i -= 4) out[n++] = "0123456789abcdef"[(u >> i) & 15];
    n += put(out + n, ok ? " ok\n" : " BAD\n");
    sc(WRITE, 1, (long)out, n, 0, 0, 0);
}
static int failed(long r) { return r < 0 && r > -4096; }
static long shared_anonymous(long len) { return sc(MMAP, 0, len, PROT_RW, MAP_SHARED | MAP_ANONYMOUS, -1, 0); }
static long reap(long pid) {
    int status = -1;
    long w = sc(WAIT4, pid, (long)&status, 0, 0, 0, 0);
    return w == pid ? status : (w < 0 ? w : -1);
}
static char one(int fd) {
    char c = 0;
    return sc(READ, fd, (long)&c, 1, 0, 0, 0) == 1 ? c : 0;
}
static void say(int fd, char c) { sc(WRITE, fd, (long)&c, 1, 0, 0, 0); }

static void rows(const char *who) {
    long p = shared_anonymous(2 * PG);
    volatile unsigned char *m = (volatile unsigned char *)p;
    int mapped = !failed(p);
    row(who, "anon_mmap", mapped ? 0 : p, mapped && m[0] == 0 && m[PG + PG - 1] == 0);
    if (!mapped) return;

    // A child stores into both pages and exits; its parent reads them.
    m[7] = 'P'; // the parent touches the first page before the fork
    long pid = sc(FORK, 0, 0, 0, 0, 0, 0);
    if (pid == 0) {
        int saw = m[7] == 'P';
        m[0] = 0x5a;
        m[PG] = 0xa5;
        sc(EXIT, saw ? 0 : 3, 0, 0, 0, 0, 0);
    }
    long status = reap(pid);
    row(who, "anon_child_store", status, status == 0 && m[0] == 0x5a && m[PG] == 0xa5);

    // Two live processes: each reads the other's store while both run.
    int down[2] = {-1, -1}, up[2] = {-1, -1};
    sc(PIPE, (long)down, 0, 0, 0, 0, 0);
    sc(PIPE, (long)up, 0, 0, 0, 0, 0);
    pid = sc(FORK, 0, 0, 0, 0, 0, 0);
    if (pid == 0) {
        int ok = one(down[0]) == 'g' && m[2] == 'Q'; // the parent's store
        m[PG + 3] = 'C';                              // the child's store
        say(up[1], 'c');
        int still = one(down[0]) == 'x';               // live until the parent read it
        sc(EXIT, ok && still ? 0 : 4, 0, 0, 0, 0, 0);
    }
    m[2] = 'Q';
    say(down[1], 'g');
    int saw_child = one(up[0]) == 'c' && m[PG + 3] == 'C';
    row(who, "anon_live_parent_reads_child", 0, saw_child);
    say(down[1], 'x');
    status = reap(pid);
    row(who, "anon_live_child_reads_parent", status, status == 0);
    sc(CLOSE, down[0], 0, 0, 0, 0, 0);
    sc(CLOSE, down[1], 0, 0, 0, 0, 0);
    sc(CLOSE, up[0], 0, 0, 0, 0, 0);
    sc(CLOSE, up[1], 0, 0, 0, 0, 0);

    long r = sc(MPROTECT, p, PG, PROT_READ, 0, 0, 0);
    row(who, "anon_protect", r, r == 0 && m[0] == 0x5a);

    // A child's munmap of the second page leaves its parent's mapping, and
    // the parent's later store reaches a second child.
    pid = sc(FORK, 0, 0, 0, 0, 0, 0);
    if (pid == 0) sc(EXIT, sc(MUNMAP, p + PG, PG, 0, 0, 0, 0) == 0 ? 0 : 5, 0, 0, 0, 0, 0);
    status = reap(pid);
    m[PG + 5] = 'M';
    pid = sc(FORK, 0, 0, 0, 0, 0, 0);
    if (pid == 0) {
        int saw = m[PG + 5] == 'M' && m[PG + 3] == 'C';
        m[PG + 6] = 'N';
        sc(EXIT, saw ? 0 : 6, 0, 0, 0, 0, 0);
    }
    long second = reap(pid);
    row(who, "anon_child_munmap", status | second, status == 0 && second == 0 && m[PG + 6] == 'N');

    // A large mapping, written by a child at both ends.
    const long big = 3L << 20;
    long q = shared_anonymous(big);
    volatile unsigned char *b = (volatile unsigned char *)q;
    int big_mapped = !failed(q);
    row(who, "anon_large_mmap", big_mapped ? 0 : q, big_mapped);
    if (big_mapped) {
        pid = sc(FORK, 0, 0, 0, 0, 0, 0);
        if (pid == 0) {
            b[0] = 'F';
            b[big - 1] = 'L';
            sc(EXIT, 0, 0, 0, 0, 0, 0);
        }
        status = reap(pid);
        row(who, "anon_large_child_store", status, status == 0 && b[0] == 'F' && b[big - 1] == 'L');
        sc(MUNMAP, q, big, 0, 0, 0, 0);
    }

    // mremap growth keeps the shared bytes and stays shared with a child.
    sc(MPROTECT, p, PG, PROT_RW, 0, 0, 0);
    long g = sc(MREMAP, p, 2 * PG, 4 * PG, MREMAP_MAYMOVE, 0, 0);
    int grown = !failed(g);
    if (grown) {
        volatile unsigned char *n = (volatile unsigned char *)g;
        pid = sc(FORK, 0, 0, 0, 0, 0, 0);
        if (pid == 0) {
            int saw = n[0] == 0x5a && n[PG + 6] == 'N';
            n[PG + 8] = 'G';
            sc(EXIT, saw ? 0 : 8, 0, 0, 0, 0, 0);
        }
        status = reap(pid);
        row(who, "anon_mremap_grow", status, status == 0 && n[PG + 8] == 'G');
        // The grown range past the object's two pages has no page behind
        // it: a touch there is SIGBUS (status 7), as past a file's end.
        pid = sc(FORK, 0, 0, 0, 0, 0, 0);
        if (pid == 0) {
            n[3 * PG] = 'G';
            sc(EXIT, 0, 0, 0, 0, 0, 0);
        }
        status = reap(pid);
        row(who, "anon_mremap_past_object", status, status == 7);
        sc(MUNMAP, g, 4 * PG, 0, 0, 0, 0);
    } else {
        row(who, "anon_mremap_grow", g, 0);
        sc(MUNMAP, p, 2 * PG, 0, 0, 0, 0);
    }
}

void _start(void) {
    rows("root");
    long pid = sc(FORK, 0, 0, 0, 0, 0, 0);
    if (pid == 0) {
        rows("child");
        sc(EXIT, 0, 0, 0, 0, 0, 0);
    }
    long status = reap(pid);
    sc(EXIT, status == 0 ? 7 : 95, 0, 0, 0, 0, 0);
}
