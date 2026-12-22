// vforks.c: one thread spawns children with vfork semantics, one after another, while the main thread keeps busy.
// vforks <n> <0|s|g|r> [e]   0: no second thread  s: main spins  g: main calls getppid  r: main reads a pipe the spawner writes
//                            e: the child execs this program instead of calling exit.   Exit 42 = n children all ended with 7.
typedef long i64; typedef unsigned long u64;
#if defined(__x86_64__)
static i64 sc(i64 n,i64 a,i64 b,i64 c,i64 d,i64 e){register i64 r10 __asm__("r10")=d;register i64 r8 __asm__("r8")=e;i64 r;__asm__ volatile("syscall":"=a"(r):"a"(n),"D"(a),"S"(b),"d"(c),"r"(r10),"r"(r8):"rcx","r11","memory");return r;}
enum{GETPPID=110,CLONE=56,EXECVE=59,MMAP=9,READ=0,WRITE=1,PIPE2=293,FORK=57,EXIT=60,WAIT4=61,EXIT_GROUP=231};
static i64 fork_(void){return sc(FORK,0,0,0,0,0);}
__asm__(".globl _start\n_start: mov %rsp,%rdi\n and $-16,%rsp\n call m\n");
#define SPAWN(sp) ({i64 r;__asm__ volatile("syscall\n test %%rax,%%rax\n jnz 1f\n call sibling\n1:":"=a"(r):"a"(56L),"D"(0x50f00L),"S"(sp),"d"(0L):"rcx","r11","memory","r10","r8");r;})
#else
static i64 sc(i64 n,i64 a,i64 b,i64 c,i64 d,i64 e){register i64 x8 __asm__("x8")=n;register i64 x0 __asm__("x0")=a;register i64 x1 __asm__("x1")=b;register i64 x2 __asm__("x2")=c;register i64 x3 __asm__("x3")=d;register i64 x4 __asm__("x4")=e;__asm__ volatile("svc #0":"+r"(x0):"r"(x8),"r"(x1),"r"(x2),"r"(x3),"r"(x4):"memory");return x0;}
enum{GETPPID=173,CLONE=220,EXECVE=221,MMAP=222,READ=63,WRITE=64,PIPE2=59,EXIT=93,WAIT4=260,EXIT_GROUP=94};
static i64 fork_(void){return sc(220,17,0,0,0,0);}
__asm__(".globl _start\n_start: mov x0,sp\n bl m\n");
#define SPAWN(sp) ({register i64 x8 __asm__("x8")=220;register i64 x0 __asm__("x0")=0x50f00;register i64 x1 __asm__("x1")=(i64)(sp);register i64 x2 __asm__("x2")=0;register i64 x3 __asm__("x3")=0;register i64 x4 __asm__("x4")=0;__asm__ volatile("svc #0\n cbnz x0,1f\n bl sibling\n1:":"+r"(x0):"r"(x8),"r"(x1),"r"(x2),"r"(x3),"r"(x4):"memory","x30");x0;})
#endif
#if defined(__x86_64__)
static i64 sc6(i64 n,i64 a,i64 b,i64 c,i64 d,i64 e,i64 f){register i64 r10 __asm__("r10")=d;register i64 r8 __asm__("r8")=e;register i64 r9 __asm__("r9")=f;i64 r;__asm__ volatile("syscall":"=a"(r):"a"(n),"D"(a),"S"(b),"d"(c),"r"(r10),"r"(r8),"r"(r9):"rcx","r11","memory");return r;}
#else
static i64 sc6(i64 n,i64 a,i64 b,i64 c,i64 d,i64 e,i64 f){register i64 x5 __asm__("x5")=f;(void)x5;__asm__ volatile("":"+r"(x5));return sc(n,a,b,c,d,e);}
#endif
static char stack[65536] __attribute__((aligned(4096)));
static int p[2]; static char *self; static int ex; static volatile long done; static long goal;
// one spawn: clone(CLONE_VM|CLONE_VFORK|SIGCHLD); the child exits or execs this program again (which exits 7)
static void one(void){static char *av[]={(char*)"hello",(char*)"x",0}; static char *ev[]={0};
 i64 c=sc(CLONE,0x4111,0,0,0,0);if(!c){if(ex)sc(EXECVE,(i64)self,(i64)av,(i64)ev,0,0);sc(EXIT,7,0,0,0,0);}
 if(c<0)sc(EXIT_GROUP,5,0,0,0,0);int st=0;if(sc(WAIT4,c,(i64)&st,0,0,0)!=c||st!=0x700)sc(EXIT_GROUP,6,0,0,0,0);}
__attribute__((noreturn,used)) void sibling(void){char b=7;for(;;){if(p[1])sc(WRITE,p[1],(i64)&b,1,0,0);one();if(++done==goal)sc(EXIT_GROUP,42,0,0,0,0);if(done%500==0)sc(WRITE,1,(i64)".",1,0,0);}}
__attribute__((noreturn,used)) void m(i64*s){char**v=(char**)(s+1);self=v[0];if(s[0]>1&&v[1][0]=='x')sc(EXIT_GROUP,7,0,0,0,0);
 for(char*q=v[1];*q;q++)goal=goal*10+*q-'0';char k=v[2][0];ex=s[0]>3;
 if(k=='r'&&sc(PIPE2,(i64)p,0,0,0,0))sc(EXIT_GROUP,2,0,0,0,0);
 for(int i=0;i<65536;i+=4096)((volatile char*)stack)[i]=1;
 if(k=='0'){sibling();}
 if(SPAWN(stack+65536-64)<0)sc(EXIT_GROUP,3,0,0,0,0);
 char b;for(;;){if(k=='r'){if(sc(READ,p[0],(i64)&b,1,0,0)!=1)sc(EXIT_GROUP,8,0,0,0,0);}else if(k=='g')sc(GETPPID,0,0,0,0,0);}}
