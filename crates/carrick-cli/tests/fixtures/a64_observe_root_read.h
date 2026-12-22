/*
 * A root thread that gives up its seat for a host wait, and how a worker
 * proves it is in one.
 *
 * The root reads a duplicate of stdin. The host owns every descriptor of the
 * root's but 0, 1 and 2, so this read leaves the ring and blocks there; a
 * read of descriptor 0 itself would wait in the ring, on the root's seat.
 *
 * `/proc/self/task/<root>/syscall` names a blocked thread's call and its
 * arguments, and says "running" otherwise (proc(5)). The includer supplies
 * the raw `sys1`, `sys3` and `sys4` wrappers. No sleeps.
 */

#define HOST_INPUT 3

/* dup3(0, HOST_INPUT, 0): the number is fixed even where the process inherited
 * more descriptors than 0, 1 and 2. Nonzero: failed. */
static int open_host_input(void) {
    return sys3(24, 0, HOST_INPUT, 0) != HOST_INPUT;
}

/* Return 0 once the kernel reports the root blocked in read(HOST_INPUT, ...),
 * whose line starts "63 0x3 "; until then the root is still running. Nonzero
 * names a failed step: 1 getpid, 2 open, 3 read. */
static int observe_root_in_host_read(void) {
    /* Static buffers: the caller's stack is small, and it is the only one. */
    static const char want[] = "63 0x3 ";
    static char path[64] = "/proc/self/task/";
    static char digits[20];
    static char line[256];
    i64 root = sys1(172, 0); /* getpid: the root thread's tid */
    if (root <= 0) {
        return 1;
    }
    u64 at = sizeof("/proc/self/task/") - 1;
    u64 count = 0;
    for (; root > 0; root /= 10) {
        digits[count++] = (char)('0' + root % 10);
    }
    while (count > 0) {
        path[at++] = digits[--count];
    }
    for (const char *tail = "/syscall"; *tail; tail++) {
        path[at++] = *tail;
    }
    path[at] = 0;
    for (;;) {
        i64 fd = sys4(56, (u64)-100, (u64)path, 0, 0); /* openat(AT_FDCWD) */
        if (fd < 0) {
            return 2;
        }
        i64 got = sys3(63, (u64)fd, (u64)line, sizeof(line));
        if (got <= 0) {
            return 3;
        }
        sys1(57, (u64)fd); /* close */
        u64 same = 0;
        while (same < sizeof(want) - 1 && same < (u64)got && line[same] == want[same]) {
            same++;
        }
        if (same == sizeof(want) - 1) {
            return 0;
        }
    }
}
