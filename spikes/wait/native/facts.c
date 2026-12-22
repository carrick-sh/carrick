// Black-box facts about native Linux that the wait design depends on.
#define _GNU_SOURCE
#include <errno.h>
#include <linux/futex.h>
#include <poll.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
static long fx(atomic_int *a, int op, int v, void *t, atomic_int *b, int v3) { return syscall(SYS_futex, a, op, v, t, b, v3); }
static void ms(int n) { struct timespec t = {n / 1000, (n % 1000) * 1000000L}; nanosleep(&t, 0); }
struct sh { atomic_int a, b, ready; int ret, err; long waited_ms; };
static struct sh *S;
static void waiter(int timeout_ms) {
  struct timespec t = {timeout_ms / 1000, (timeout_ms % 1000) * 1000000L}, x, y;
  clock_gettime(CLOCK_MONOTONIC, &x);
  S->ready = 1;
  long r = fx(&S->a, FUTEX_WAIT, 0, timeout_ms ? &t : 0, 0, 0);
  S->err = r < 0 ? errno : 0; S->ret = r;
  clock_gettime(CLOCK_MONOTONIC, &y);
  S->waited_ms = (y.tv_sec - x.tv_sec) * 1000 + (y.tv_nsec - x.tv_nsec) / 1000000;
  _exit(0);
}
static pid_t start(int timeout_ms) {
  memset(S, 0, sizeof *S);
  pid_t p = fork(); if (!p) waiter(timeout_ms);
  while (!S->ready) ms(1);
  ms(50); return p;
}
static void stop(pid_t p) { int st; kill(p, SIGSTOP); waitpid(p, &st, WUNTRACED); if (!WIFSTOPPED(st)) puts("not stopped?"); }
static const char *e(int x) { return x ? strerrorname_np(x) : "0"; }
static void fini(pid_t p, const char *what, long wake) {
  int st = 0; ms(100);
  if (waitpid(p, &st, WNOHANG) == 0) { printf("%-58s wake=%ld waiter=STILL ASLEEP\n", what, wake); kill(p, SIGKILL); waitpid(p, &st, 0); return; }
  if (WIFSIGNALED(st)) { printf("%-58s wake=%ld waiter killed by %d\n", what, wake, WTERMSIG(st)); return; }
  printf("%-58s wake=%ld waiter ret=%d err=%s after %ld ms\n", what, wake, S->ret, e(S->err), S->waited_ms);
}
static void nop(int s) { (void)s; }
int main(void) {
  S = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  pid_t p; long w;
  p = start(0); w = fx(&S->a, FUTEX_WAKE, 1, 0, 0, 0); fini(p, "wake a running process's waiter", w);
  p = start(0); stop(p); w = fx(&S->a, FUTEX_WAKE, 1, 0, 0, 0); kill(p, SIGCONT); fini(p, "stop, wake (word unchanged), continue", w);
  p = start(0); stop(p); S->a = 1; w = fx(&S->a, FUTEX_WAKE, 1, 0, 0, 0); kill(p, SIGCONT); fini(p, "stop, change word, wake, continue", w);
  p = start(200); stop(p); ms(300); kill(p, SIGCONT); fini(p, "200 ms deadline passes while stopped, continue", 0);
  p = start(0); stop(p); kill(p, SIGCONT); ms(50); w = fx(&S->a, FUTEX_WAKE, 1, 0, 0, 0); fini(p, "stop, continue, then wake", w);
  p = start(0); stop(p); kill(p, SIGKILL); fini(p, "stop, then SIGKILL with no continue", 0);
  // requeue within one word, and across two
  p = start(0); w = fx(&S->a, FUTEX_CMP_REQUEUE, 0, (void *)1L, &S->a, 0); printf("cmp_requeue(A,A,wake 0,move 1) = %ld %s\n", w, w < 0 ? e(errno) : ""); w = fx(&S->a, FUTEX_WAKE, 9, 0, 0, 0); fini(p, "  then wake A", w);
  p = start(0); w = fx(&S->a, FUTEX_CMP_REQUEUE, 0, (void *)1L, &S->b, 5); printf("cmp_requeue(A,B) with a stale compare = %ld %s\n", w, w < 0 ? e(errno) : ""); w = fx(&S->a, FUTEX_WAKE, 9, 0, 0, 0); fini(p, "  then wake A", w);
  p = start(0); S->a = 0; w = fx(&S->a, FUTEX_CMP_REQUEUE, 0, (void *)1L, &S->b, 0); long wa = fx(&S->a, FUTEX_WAKE, 9, 0, 0, 0); long wb = fx(&S->b, FUTEX_WAKE, 9, 0, 0, 0); printf("cmp_requeue(A,B) = %ld, wake A = %ld, ", w, wa); fini(p, "wake B", wb);
  // ready descriptor and a pending signal that ppoll itself unblocks
  struct sigaction sa = {.sa_handler = nop}; sigaction(SIGUSR1, &sa, 0);
  sigset_t block, none; sigemptyset(&none); sigemptyset(&block); sigaddset(&block, SIGUSR1); sigprocmask(SIG_BLOCK, &block, 0);
  int fd[2]; if (pipe(fd)) return 1;
  struct pollfd pf = {fd[0], POLLIN, 0}; struct timespec sec = {1, 0};
  raise(SIGUSR1); int r = ppoll(&pf, 1, &sec, &none); printf("ppoll, nothing ready, signal pending: %d %s\n", r, r < 0 ? e(errno) : "");
  if (write(fd[1], "x", 1) != 1) return 1;
  raise(SIGUSR1); r = ppoll(&pf, 1, &sec, &none); printf("ppoll, READY, signal pending:         %d %s\n", r, r < 0 ? e(errno) : "");
  return 0;
}
