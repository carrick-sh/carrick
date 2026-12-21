/*
 * How a worker proves the process's root thread is blocked in a host read:
 * `/proc/self/task/<root>/syscall` names a blocked thread's call and its
 * arguments, and says "running" otherwise (proc(5)). The includer supplies
 * the raw `sys1`, `sys3` and `sys4` wrappers. No sleeps.
 */

/* Return 0 once the kernel reports the root blocked in read(0, ...), whose
 * line starts "63 0x0 "; until then the root is still running. Nonzero names
 * a failed step: 1 getpid, 2 open, 3 read. */
static int observe_root_in_stdin_read(void) {
    /* Static buffers: the caller's stack is small, and it is the only one. */
    static const char want[] = "63 0x0 ";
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
