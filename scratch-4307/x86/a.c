#define _GNU_SOURCE
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdatomic.h>
#include <unistd.h>
#include <sys/syscall.h>
#include <time.h>
#include <errno.h>
/* who gets a process signal: a thread in sigtimedwait (blocks it) or a sibling that has it unblocked */
static atomic_int hits, hit_tid, ready, stop;
static void h(int s){ hits++; hit_tid=syscall(SYS_gettid); }
static void *open_thread(void*a){ sigset_t s; sigemptyset(&s); sigaddset(&s,SIGUSR1); pthread_sigmask(SIG_UNBLOCK,&s,0); ready=1; while(!stop) usleep(1000); return 0;}
static atomic_int got;
static void *waiter(void*a){ sigset_t s; sigemptyset(&s); sigaddset(&s,SIGUSR1); struct timespec t={0,200000000}; ready=1; int r=sigtimedwait(&s,0,&t); got = r>0? 1 : -errno; return 0;}
int main(int c,char**v){
  sigset_t s; sigemptyset(&s); sigaddset(&s,SIGUSR1); pthread_sigmask(SIG_BLOCK,&s,0);
  struct sigaction sa={.sa_handler=h}; sigaction(SIGUSR1,&sa,0);
  int a_wait=0,a_hand=0,b_wait=0,b_hand=0;
  for(int i=0;i<100;i++){ /* A: main waits, sibling open */
    pthread_t t; ready=stop=hits=0; pthread_create(&t,0,open_thread,0); while(!ready); 
    pid_t p=getpid(); pthread_t k; void *kk(void*x){ usleep(3000); kill(getpid(),SIGUSR1); return 0;} pthread_create(&k,0,kk,0);
    struct timespec ts={0,50000000}; int r=sigtimedwait(&s,0,&ts); if(r>0)a_wait++; pthread_join(k,0); if(hits)a_hand++; stop=1; pthread_join(t,0);}
  for(int i=0;i<100;i++){ /* B: main open, sibling waits */
    pthread_t t; ready=stop=hits=got=0; pthread_create(&t,0,waiter,0); while(!ready); usleep(3000);
    pthread_sigmask(SIG_UNBLOCK,&s,0); kill(getpid(),SIGUSR1); usleep(3000); if(hits)b_hand++; pthread_kill(t,0); pthread_sigmask(SIG_BLOCK,&s,0);
    if(!hits||1){ } pthread_join(t,0); if(got==1)b_wait++; if (i==20) break; }
  printf("main waits, sibling open: waiter=%d handler=%d of 100\nmain open, sibling waits: waiter=%d handler=%d of 21\n",a_wait,a_hand,b_wait,b_hand);
}
