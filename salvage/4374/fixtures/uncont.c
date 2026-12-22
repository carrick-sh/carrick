typedef long i64; typedef unsigned long u64;
#if defined(__x86_64__)
static i64 sc(i64 n,i64 a,i64 b,i64 c,i64 d,i64 e){register i64 r10 __asm__("r10")=d;register i64 r8 __asm__("r8")=e;i64 r;__asm__ volatile("syscall":"=a"(r):"a"(n),"D"(a),"S"(b),"d"(c),"r"(r10),"r"(r8):"rcx","r11","memory");return r;}
enum{MMAP=9,READ=0,WRITE=1,PIPE2=293,FORK=57,EXIT=60,WAIT4=61,EXIT_GROUP=231};
enum{CLOCK=228};
static i64 fork_(void){return sc(FORK,0,0,0,0,0);}
__asm__(".globl _start\n_start: mov %rsp,%rdi\n and $-16,%rsp\n call m\n");
#define SPAWN(sp) ({i64 r;__asm__ volatile("syscall\n test %%rax,%%rax\n jnz 1f\n call sibling\n1:":"=a"(r):"a"(56L),"D"(0x50f00L),"S"(sp),"d"(0L):"rcx","r11","memory","r10","r8");r;})
#else
static i64 sc(i64 n,i64 a,i64 b,i64 c,i64 d,i64 e){register i64 x8 __asm__("x8")=n;register i64 x0 __asm__("x0")=a;register i64 x1 __asm__("x1")=b;register i64 x2 __asm__("x2")=c;register i64 x3 __asm__("x3")=d;register i64 x4 __asm__("x4")=e;__asm__ volatile("svc #0":"+r"(x0):"r"(x8),"r"(x1),"r"(x2),"r"(x3),"r"(x4):"memory");return x0;}
enum{MMAP=222,READ=63,WRITE=64,PIPE2=59,EXIT=93,WAIT4=260,EXIT_GROUP=94};
static i64 fork_(void){return sc(220,17,0,0,0,0);}
__asm__(".globl _start\n_start: mov x0,sp\n bl m\n");
#define SPAWN(sp) ({register i64 x8 __asm__("x8")=220;register i64 x0 __asm__("x0")=0x50f00;register i64 x1 __asm__("x1")=(i64)(sp);register i64 x2 __asm__("x2")=0;register i64 x3 __asm__("x3")=0;register i64 x4 __asm__("x4")=0;__asm__ volatile("svc #0\n cbnz x0,1f\n bl sibling\n1:":"+r"(x0):"r"(x8),"r"(x1),"r"(x2),"r"(x3),"r"(x4):"memory","x30");x0;})
#endif
#if defined(__x86_64__)
static i64 sc6(i64 n,i64 a,i64 b,i64 c,i64 d,i64 e,i64 f){register i64 r10 __asm__("r10")=d;register i64 r8 __asm__("r8")=e;register i64 r9 __asm__("r9")=f;i64 r;__asm__ volatile("syscall":"=a"(r):"a"(n),"D"(a),"S"(b),"d"(c),"r"(r10),"r"(r8),"r"(r9):"rcx","r11","memory");return r;}
#else
static i64 sc6(i64 n,i64 a,i64 b,i64 c,i64 d,i64 e,i64 f){register i64 x5 __asm__("x5")=f;(void)x5;__asm__ volatile("":"+r"(x5));return sc(n,a,b,c,d,e);}
#endif
// uncont <n> <r|e>: one thread, no contention. r: write a byte, read it. e: epoll_wait on a pipe that stays ready.
// Prints the best nanoseconds per round over 10 blocks. Exit 42 = every answer was right.
static int p[2]; static char page[4096] __attribute__((aligned(4096)));
static long nowns(void){long t[2]={0};sc(CLOCK,1,(i64)t,0,0,0);return t[0]*1000000000+t[1];}
static void put(long v){char b[24];int i=23;b[i--]='\n';do{b[i--]='0'+v%10;v/=10;}while(v);sc(WRITE,1,(i64)(b+i+1),23-i,0,0);}
__attribute__((noreturn,used)) void sibling(void){for(;;);}
__attribute__((noreturn,used)) void m(i64*s){char**v=(char**)(s+1);long n=0;for(char*q=v[1];*q;q++)n=n*10+*q-'0';int ep=v[2][0]=='e';
 if(sc(PIPE2,(i64)p,0,0,0,0))sc(EXIT_GROUP,2,0,0,0,0);int e=(int)sc(291,0,0,0,0,0);char ev[12]={1};if(sc(233,e,1,p[0],(i64)ev,0))sc(EXIT_GROUP,9,0,0,0,0);
 char b=7;page[0]=1;if(ep)sc(WRITE,p[1],(i64)&b,1,0,0);long best=1L<<62;
 for(int k=0;k<10;k++){long t=nowns();for(long i=0;i<n;i++){page[0]=0;
  if(ep){if(sc(232,e,(i64)page,1,-1,0)!=1||page[0]!=1)sc(EXIT_GROUP,10,0,0,0,0);}
  else{if(sc(WRITE,p[1],(i64)&b,1,0,0)!=1)sc(EXIT_GROUP,6,0,0,0,0);if(sc(READ,p[0],(i64)page,1,0,0)!=1||page[0]!=7)sc(EXIT_GROUP,7,0,0,0,0);}}
  t=(nowns()-t)/n;if(t<best)best=t;}
 put(best);sc(EXIT_GROUP,42,0,0,0,0);for(;;);}
