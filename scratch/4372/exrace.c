// exrace.c: one thread calls exit(0) while the main thread calls execve. N rounds, each in a forked child (or arg r: once, in the root).
typedef long i64; typedef unsigned long u64;
#if defined(__x86_64__)
static i64 sc(i64 n,i64 a,i64 b,i64 c,i64 d,i64 e){register i64 r10 __asm__("r10")=d;register i64 r8 __asm__("r8")=e;i64 r;__asm__ volatile("syscall":"=a"(r):"a"(n),"D"(a),"S"(b),"d"(c),"r"(r10),"r"(r8):"rcx","r11","memory");return r;}
enum{CLONE=56,FORK=57,EXECVE=59,EXIT=60,WAIT4=61,EXIT_GROUP=231,WRITE=1};
static i64 fork_(void){return sc(FORK,0,0,0,0,0);}
__asm__(".globl _start\n_start: mov %rsp,%rdi\n and $-16,%rsp\n call m\n");
#define SPAWN(sp) ({i64 r;__asm__ volatile("syscall\n test %%rax,%%rax\n jnz 1f\n call sibling\n1:":"=a"(r):"a"(56L),"D"(0x50f00L),"S"(sp),"d"(0L):"rcx","r11","memory","r10","r8");r;})
#else
static i64 sc(i64 n,i64 a,i64 b,i64 c,i64 d,i64 e){register i64 x8 __asm__("x8")=n;register i64 x0 __asm__("x0")=a;register i64 x1 __asm__("x1")=b;register i64 x2 __asm__("x2")=c;register i64 x3 __asm__("x3")=d;register i64 x4 __asm__("x4")=e;__asm__ volatile("svc #0":"+r"(x0):"r"(x8),"r"(x1),"r"(x2),"r"(x3),"r"(x4):"memory");return x0;}
enum{CLONE=220,EXECVE=221,EXIT=93,WAIT4=260,EXIT_GROUP=94,WRITE=64};
static i64 fork_(void){return sc(CLONE,17,0,0,0,0);}
__asm__(".globl _start\n_start: mov x0,sp\n bl m\n");
#define SPAWN(sp) ({register i64 x8 __asm__("x8")=220;register i64 x0 __asm__("x0")=0x50f00;register i64 x1 __asm__("x1")=(i64)(sp);register i64 x2 __asm__("x2")=0;register i64 x3 __asm__("x3")=0;register i64 x4 __asm__("x4")=0;__asm__ volatile("svc #0\n cbnz x0,1f\n bl sibling\n1:":"+r"(x0):"r"(x8),"r"(x1),"r"(x2),"r"(x3),"r"(x4):"memory","x30");x0;})
#endif
static char stack[65536] __attribute__((aligned(16))); static volatile int go; static volatile long lag;
static void spin(long n){for(volatile long i=0;i<n;i++);}
__attribute__((noreturn,used)) void sibling(void){while(!go);spin(lag>0?lag:0);for(;;)sc(EXIT,0,0,0,0,0);}
static void race(char*self,long d){char*av[]={self,"x",0};char*ev[]={0};for(int i=0;i<65536;i+=4096)((volatile char*)stack)[i]=1;lag=d;if(SPAWN(stack+65536-64)<0)sc(EXIT_GROUP,3,0,0,0,0);go=1;spin(d<0?-d:0);sc(EXECVE,(i64)self,(i64)av,(i64)ev,0,0);sc(EXIT_GROUP,4,0,0,0,0);}
__attribute__((noreturn,used)) void m(i64*s){char**v=(char**)(s+1);
 if(s[0]>1&&v[1][0]=='x'){sc(EXIT_GROUP,42,0,0,0,0);}
 long n=0;if(s[0]>2)for(char*p=v[2];*p;p++)n=n*10+*p-'0';
 if(s[0]>1&&v[1][0]=='r')race(v[0],(n%41-20)*50);
 for(long i=0;i<n;i++){i64 c=fork_();if(!c)race(v[0],(i%41-20)*50);int st=0;sc(WAIT4,c,(i64)&st,0,0,0);char ch=st==0x2a00?46:(st&127)?(64+(st&127)):48+((st>>8)&15);sc(WRITE,1,(i64)&ch,1,0,0);if(ch!='.')sc(EXIT_GROUP,1,0,0,0,0);}
 sc(EXIT_GROUP,42,0,0,0,0);for(;;);}
