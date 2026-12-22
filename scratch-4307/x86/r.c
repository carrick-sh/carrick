#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/select.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
static double now(void){struct timespec t;clock_gettime(CLOCK_MONOTONIC,&t);return t.tv_sec*1e3+t.tv_nsec/1e6;}
static void h(int s){(void)s;}
static void ms(int n){struct timespec t={0,n*1000000L};nanosleep(&t,0);}
int main(void){
  long pg=4096; const char*nm[]={"select","pselect6","ppoll"};
  for(int c=0;c<3;c++) for(int ro=0;ro<2;ro++) for(int how=0;how<3;how++){
    int p[2]; pipe(p); fflush(stdout);
    pid_t k=fork();
    if(!k){
      long*t=mmap(0,pg,3,MAP_PRIVATE|MAP_ANONYMOUS,-1,0); t[0]=0; t[1]=c==0?300000:300000000;
      if(ro) mprotect(t,pg,PROT_READ);
      struct sigaction a={.sa_handler=h,.sa_flags=SA_RESTART}; sigaction(SIGUSR1,&a,0);
      if(how==2) write(p[1],"x",1);
      fd_set r; FD_ZERO(&r); FD_SET(p[0],&r); struct pollfd f={p[0],POLLIN,0};
      double s=now(); long g;
      if(c==0) g=syscall(SYS_select,p[0]+1,&r,0,0,t); else if(c==1) g=syscall(SYS_pselect6,p[0]+1,&r,0,0,t,0); else g=syscall(SYS_ppoll,&f,1,t,0,8);
      int e=errno; printf("%-9s %s %-13s ret=%ld errno=%s ms=%.0f left=%ld.%ld\n",nm[c],ro?"ro":"rw",how==0?"stop/continue":how==1?"handler":"ready",g,g<0?strerrorname_np(e):"-",now()-s,t[0],t[1]); fflush(stdout); _exit(0);
    }
    if(how==0){ms(200);kill(k,SIGSTOP);waitpid(k,0,WUNTRACED);ms(50);kill(k,SIGCONT);} else if(how==1){ms(100);kill(k,SIGUSR1);}
    waitpid(k,0,0); close(p[0]);close(p[1]);
  }
}
