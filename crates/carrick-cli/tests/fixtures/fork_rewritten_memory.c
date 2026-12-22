/*
 * #4394: fork, rewrite every page of 64 MiB, fork again. fork(2) gives the
 * child a copy of the parent's memory as it was at the fork, however often
 * the parent has rewritten it since the last one.
 *
 * Each page the parent rewrites is its own page afterwards, so the second
 * fork is the first to need a kernel record per page, for the parent and for
 * the child. x86's guest kernel had no room for them and answered ENOMEM.
 *
 * Each child checks every page against the round it was forked in, and is
 * reaped before the next fork. Prints `ok`, or the first failure.
 */
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef LEN
#define LEN (64ul << 20)
#endif
#define PAGE 4096ul
#define ROUNDS 2

int main(void) {
    unsigned char *memory = mmap(0, LEN, PROT_READ | PROT_WRITE,
                                 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (memory == MAP_FAILED) {
        printf("mmap: %s\n", strerror(errno));
        return 1;
    }
    for (int round = 1; round <= ROUNDS; round++) {
        for (size_t at = 0; at < LEN; at += PAGE)
            memory[at] = round;
        pid_t child = fork();
        if (child < 0) {
            printf("fork %d: %s\n", round, strerror(errno));
            return 2;
        }
        if (child == 0) {
            for (size_t at = 0; at < LEN; at += PAGE)
                if (memory[at] != round)
                    _exit(3);
            _exit(0);
        }
        int status;
        if (waitpid(child, &status, 0) != child || status != 0) {
            printf("child %d: status %#x\n", round, status);
            return 4;
        }
    }
    puts("ok");
    return 0;
}
