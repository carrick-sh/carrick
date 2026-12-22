#include <stdio.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
/* bigread <touch 0|1> <fork 0|1>: size of single 64 KiB reads from a full pipe */
int main(int c,char**v){int t=atoi(v[1]),f=atoi(v[2]);int p[2];pipe(p);static char s[65536];memset(s,3,65536);
 char*b=mmap(0,65536,3,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);if(t)memset(b,1,65536);
 for(int i=0;i<4;i++){if(f){pid_t k=fork();if(!k)_exit(0);waitpid(k,0,0);}
  long w=write(p[1],s,65536);long got=0;printf("w=%ld r=",w);while(got<w){long r=read(p[0],b+got,65536-got);printf("%ld ",r);if(r<=0)break;got+=r;}printf("\n");}
 return 0;}
