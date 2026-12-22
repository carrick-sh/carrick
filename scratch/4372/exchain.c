// exchain.c: one thread calls exit(0) while the main thread calls execve, N times in a row in one process (the root).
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
static char num[24];
__attribute__((noreturn,used)) void m(i64*s){char**v=(char**)(s+1);long n=0;for(char*p=v[1];*p;p++)n=n*10+*p-'0';
 if(!n)sc(EXIT_GROUP,42,0,0,0,0);
 char ch='.';sc(WRITE,1,(i64)&ch,1,0,0);
 char*q=num+23;long k=n-1;do{*--q='0'+k%10;k/=10;}while(k);
 char*av[]={v[0],q,0};char*ev[]={0};for(int i=0;i<65536;i+=4096)((volatile char*)stack)[i]=1;
 long d=(n%41-20)*50;lag=d;if(SPAWN(stack+65536-64)<0)sc(EXIT_GROUP,3,0,0,0,0);go=1;spin(d<0?-d:0);
 sc(EXECVE,(i64)v[0],(i64)av,(i64)ev,0,0);sc(EXIT_GROUP,4,0,0,0,0);for(;;);}
