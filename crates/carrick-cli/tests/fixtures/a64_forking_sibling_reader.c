/*
 * A thread that forks without pause beside a main thread that blocks in
 * read(2), or in epoll_pwait(2) and then read(2), into a private page (#4374).
 *
 * Every fork write-protects the process's private pages for copy-on-write, so
 * the buffer can be protected again between the moment the kernel made it
 * writable and the copy into it. Linux delivers every byte.
 *
 * Protocol: the sibling writes one byte (the low bits of its round number),
 * forks a child that exits at once, reaps it, and starts over. The main thread
 * takes ROUNDS bytes and requires each one, in order. With -DEPOLL it first
 * waits for the pipe with epoll_pwait and requires the one event.
 *
 * With -DIN_CHILD all of that happens in a forked child, whose copy-on-write
 * frames come from the kernel's fault service and not from the running copy.
 * The first process waits for it and exits with its code.
 *
 * -DREADERS=n is the same contention from the other side: the main thread forks
 * ROUNDS times beside n threads that never stop reading, each its own bytes
 * into its own page, and every fork must return.
 *
 * Exit codes: 42 every byte arrived; 91 pipe2 or epoll setup; 92 clone;
 * 93 epoll_pwait's answer; 94 read's answer; 95 a wrong byte; 96 the sibling's
 * write; 97 a fork; 98 its wait4; 99 a signal ended the -DIN_CHILD child.
 */
typedef unsigned long u64;
typedef long i64;
typedef unsigned int u32;

#ifndef ROUNDS
#define ROUNDS 300
#endif

/* AArch64 Linux `struct epoll_event`: 16 bytes. */
struct epoll_event {
    u32 events;
    u32 pad;
    u64 data;
};

static inline i64 sys(u64 nr, u64 a0, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5) {
    register u64 x8 __asm__("x8") = nr;
    register i64 x0 __asm__("x0") = (i64)a0;
    register u64 x1 __asm__("x1") = a1;
    register u64 x2 __asm__("x2") = a2;
    register u64 x3 __asm__("x3") = a3;
    register u64 x4 __asm__("x4") = a4;
    register u64 x5 __asm__("x5") = a5;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x8)
                     : "memory");
    return x0;
}

static __attribute__((noreturn)) void exit_group(int code) {
    for (;;) {
        sys(94, (u64)code, 0, 0, 0, 0, 0);
    }
}

static void fork_and_reap(void) {
    i64 child = sys(220, 17 /* SIGCHLD */, 0, 0, 0, 0, 0);
    if (child == 0) {
        sys(93, 0, 0, 0, 0, 0, 0);
    }
    if (child < 0) {
        exit_group(97);
    }
    if (sys(260, (u64)child, 0, 0, 0, 0, 0) != child) {
        exit_group(98);
    }
}

#ifdef READERS
static int pipes[READERS][2];
static unsigned char stacks[READERS][16384] __attribute__((aligned(4096)));
static volatile unsigned char pages[READERS][4096] __attribute__((aligned(4096)));
/* Readers running. One starts at a time, so each may take its number from here. */
static int started;

__attribute__((noreturn, used)) void sibling(void) {
    int me = __atomic_load_n(&started, __ATOMIC_SEQ_CST);
    __atomic_store_n(&started, me + 1, __ATOMIC_SEQ_CST);
    for (u64 round = 0;; round++) {
        unsigned char byte = (unsigned char)round;
        if (sys(64, (u64)pipes[me][1], (u64)&byte, 1, 0, 0, 0) != 1) {
            exit_group(96);
        }
        /* After a fork this copy, not a store of ours, is the page's first write. */
        if (sys(63, (u64)pipes[me][0], (u64)&pages[me][64], 1, 0, 0, 0) != 1) {
            exit_group(94);
        }
        if (pages[me][64] != byte) {
            exit_group(95);
        }
    }
}
#else
static int pipe_ends[2];
static unsigned char stack[65536] __attribute__((aligned(4096)));
/* The buffers share this page with nothing the sibling writes. */
static volatile unsigned char page[4096] __attribute__((aligned(4096)));

__attribute__((noreturn, used)) void sibling(void) {
    for (u64 round = 0;; round++) {
        unsigned char byte = (unsigned char)round;
        if (sys(64, (u64)pipe_ends[1], (u64)&byte, 1, 0, 0, 0) != 1) {
            exit_group(96);
        }
        fork_and_reap();
    }
}
#endif

/* CLONE_VM|FS|FILES|SIGHAND|THREAD|SYSVSEM; the child runs sibling(). */
static i64 spawn(void *top) {
    register i64 x0 __asm__("x0") = 0x50f00;
    register u64 x1 __asm__("x1") = (u64)top;
    register u64 x2 __asm__("x2") = 0;
    register u64 x3 __asm__("x3") = 0;
    register u64 x4 __asm__("x4") = 0;
    register u64 x8 __asm__("x8") = 220;
    __asm__ volatile("svc #0\n\tcbnz x0, 1f\n\tbl sibling\n1:"
                     : "+r"(x0)
                     : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x8)
                     : "memory", "x30");
    return x0;
}

#ifdef READERS
__attribute__((noreturn, used)) void _start(void) {
    for (int reader = 0; reader < READERS; reader++) {
        if (sys(59, (u64)pipes[reader], 0, 0, 0, 0, 0) != 0) {
            exit_group(91);
        }
    }
    for (int reader = 0; reader < READERS; reader++) {
        if (spawn(stacks[reader] + sizeof stacks[reader]) < 0) {
            exit_group(92);
        }
        while (__atomic_load_n(&started, __ATOMIC_SEQ_CST) == reader) {
            sys(124 /* sched_yield */, 0, 0, 0, 0, 0, 0);
        }
    }
    for (u64 round = 0; round < ROUNDS; round++) {
        fork_and_reap();
    }
    exit_group(42);
}
#else
__attribute__((noreturn, used)) void _start(void) {
#ifdef IN_CHILD
    i64 child = sys(220, 17 /* SIGCHLD */, 0, 0, 0, 0, 0);
    if (child < 0) {
        exit_group(97);
    }
    if (child > 0) {
        int status = 0;
        if (sys(260, (u64)child, (u64)&status, 0, 0, 0, 0) != child) {
            exit_group(98);
        }
        exit_group((status & 0x7f) ? 99 : (status >> 8) & 0xff);
    }
#endif
    if (sys(59, (u64)pipe_ends, 0, 0, 0, 0, 0) != 0) {
        exit_group(91);
    }
#ifdef EPOLL
    i64 epoll = sys(20, 0, 0, 0, 0, 0, 0);
    struct epoll_event interest = {.events = 1 /* EPOLLIN */, .data = 0x1234567890abcdefUL};
    if (epoll < 0 || sys(21, (u64)epoll, 1, (u64)pipe_ends[0], (u64)&interest, 0, 0) != 0) {
        exit_group(91);
    }
#endif
    if (spawn(stack + sizeof stack) < 0) {
        exit_group(92);
    }
    for (u64 round = 0; round < ROUNDS; round++) {
#ifdef EPOLL
        volatile struct epoll_event *event = (volatile struct epoll_event *)page;
        event->events = 0;
        event->data = 0;
        if (sys(22, (u64)epoll, (u64)event, 1, (u64)-1L, 0, 8) != 1 || event->events != 1
            || event->data != 0x1234567890abcdefUL) {
            exit_group(93);
        }
#endif
        page[64] = (unsigned char)~round;
        if (sys(63, (u64)pipe_ends[0], (u64)&page[64], 1, 0, 0, 0) != 1) {
            exit_group(94);
        }
        if (page[64] != (unsigned char)round) {
            exit_group(95);
        }
    }
    exit_group(42);
}
#endif
