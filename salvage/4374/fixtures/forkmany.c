// forkmany.c: forkread with <k> more threads that only fork in a loop. forkmany <rounds> <r|e> <k>
// Prints the longest single read (us). Exit 42 = every read returned the byte.
// forkread <rounds> <r|f> [s]   f: do it in a forked child; s: read into a MAP_SHARED page. Exit 42 = every read returned the byte.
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
static char stack[65536] __attribute__((aligned(4096)));
static int p[2]; static char priv[4096] __attribute__((aligned(4096))); static char *page=priv; static int ep;
static int born; static char stacks[8][16384] __attribute__((aligned(4096)));
static long now(void){long t[2]={0};sc(CLOCK,1,(i64)t,0,0,0);return t[0]*1000000+t[1]/1000;}
static void put(long v){char b[24];int i=23;b[i--]='\n';do{b[i--]='0'+v%10;v/=10;}while(v);sc(WRITE,1,(i64)(b+i+1),23-i,0,0);}
__attribute__((noreturn,used)) void sibling(void){char b=7;int me=__atomic_fetch_add(&born,1,__ATOMIC_SEQ_CST);for(;me;){i64 c=fork_();if(!c)sc(EXIT,0,0,0,0,0);if(c<0)sc(EXIT_GROUP,5,0,0,0,0);int st;sc(WAIT4,c,(i64)&st,0,0,0);}for(;;){if(sc(WRITE,p[1],(i64)&b,1,0,0)!=1)sc(EXIT_GROUP,6,0,0,0,0);i64 c=fork_();if(!c)sc(EXIT,0,0,0,0,0);if(c<0)sc(EXIT_GROUP,5,0,0,0,0);int st;sc(WAIT4,c,(i64)&st,0,0,0);}}
static int more; static __attribute__((noreturn)) void run(long n){long worst=0;if(sc(PIPE2,(i64)p,0,0,0,0))sc(EXIT_GROUP,2,0,0,0,0);
 for(int i=0;i<65536;i+=4096)((volatile char*)stack)[i]=1;if(SPAWN(stack+65536-64)<0)sc(EXIT_GROUP,3,0,0,0,0);
 while(!__atomic_load_n(&born,__ATOMIC_SEQ_CST));for(int k=0;k<more;k++){stacks[k][0]=1;stacks[k][16000]=1;if(SPAWN(stacks[k]+16384-64)<0)sc(EXIT_GROUP,3,0,0,0,0);}
 int e=-1;if(ep){e=(int)sc(291,0,0,0,0,0);char ev[12]={1};if(sc(233,e,1,p[0],(i64)ev,0))sc(EXIT_GROUP,9,0,0,0,0);}
 for(long i=0;i<n;i++){char c=7;page[0]=0;long t0=now();if(ep){priv[0]=0;if(sc(232,e,(i64)priv,1,-1,0)!=1||priv[0]!=1)sc(EXIT_GROUP,10,0,0,0,0);}i64 r=sc(READ,p[0],(i64)page,1,0,0);if(r!=1)sc(EXIT_GROUP,7,0,0,0,0);if(page[0]!=c)sc(EXIT_GROUP,8,0,0,0,0);t0=now()-t0;if(t0>worst)worst=t0;if(i%1000==999)sc(WRITE,1,(i64)".",1,0,0);}
 put(worst);sc(EXIT_GROUP,42,0,0,0,0);for(;;);}
__attribute__((noreturn,used)) void m(i64*s){char**v=(char**)(s+1);long n=0;if(s[0]>1)for(char*p=v[1];*p;p++)n=n*10+*p-'0';
 ep=s[0]>2&&v[2][0]=='e';if(s[0]>3)more=v[3][0]-'0';
 if(s[0]>2&&v[2][0]=='f'){i64 c=fork_();if(!c)run(n);int st=0;sc(WAIT4,c,(i64)&st,0,0,0);sc(EXIT_GROUP,(st&127)?128+(st&127):(st>>8)&255,0,0,0,0);}
 run(n);}
