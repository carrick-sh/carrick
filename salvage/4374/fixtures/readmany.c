// readmany.c: a thread that forks <n> times beside <k> threads that never stop reading into their own
// private memory. readmany <n> <r|e|b> <k>: r one byte, e epoll_wait, b 64 KiB (16 pages) a read.
// Prints the longest and the mean fork (us), the reads that went by, and how many came in parts. Exit 42 = every fork returned
// and every read brought its bytes.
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
static int p[8][2],ep[8]; static char buf[8][65536] __attribute__((aligned(4096))); static char src[65536];
static char stacks[8][16384] __attribute__((aligned(4096)));
static int born,mode; static long reads[8][8];
static long now(void){long t[2]={0};sc(CLOCK,1,(i64)t,0,0,0);return t[0]*1000000+t[1]/1000;}
static void put(long v,char end){char b[24];int i=23;b[i--]=end;do{b[i--]='0'+v%10;v/=10;}while(v);sc(WRITE,1,(i64)(b+i+1),23-i,0,0);}
__attribute__((noreturn,used)) void sibling(void){int me=__atomic_fetch_add(&born,1,__ATOMIC_SEQ_CST);char*to=buf[me];long len=mode=='b'?65536:1;
 for(char c=1;;c=c%100+1){
  // The buffer is not touched here: after a fork the kernel's copy is its first write.
  char one=c;if(sc(WRITE,p[me][1],mode=='b'?(i64)src:(i64)&one,len,0,0)!=len)sc(EXIT_GROUP,6,0,0,0,0);
  if(mode=='e'){char ev[12];if(sc(232,ep[me],(i64)(to+4096),1,-1,0)!=1||to[4096]!=1)sc(EXIT_GROUP,10,0,0,0,0);(void)ev;}
  long got=0;while(got<len){i64 r=sc(READ,p[me][0],(i64)(to+got),len-got,0,0);if(r<=0)sc(EXIT_GROUP,7,0,0,0,0);got+=r;if(got<len)reads[me][1]++;}
  if(mode=='b'){for(long i=0;i<len;i++)if(to[i]!=src[i])sc(EXIT_GROUP,8,0,0,0,0);}else if(to[0]!=c)sc(EXIT_GROUP,8,0,0,0,0);
  __atomic_fetch_add(&reads[me][0],1,__ATOMIC_RELAXED);}}
static __attribute__((noreturn)) void run(long n,int k){
 for(long i=0;i<65536;i++)src[i]=(char)(i%251);
 for(int i=0;i<k;i++){if(sc(PIPE2,(i64)p[i],0,0,0,0))sc(EXIT_GROUP,2,0,0,0,0);
  if(mode=='e'){ep[i]=(int)sc(291,0,0,0,0,0);char ev[12]={1};if(sc(233,ep[i],1,p[i][0],(i64)ev,0))sc(EXIT_GROUP,9,0,0,0,0);}}
 for(int i=0;i<k;i++){stacks[i][0]=1;stacks[i][16000]=1;if(SPAWN(stacks[i]+16384-64)<0)sc(EXIT_GROUP,3,0,0,0,0);}
 while(__atomic_load_n(&born,__ATOMIC_SEQ_CST)<k);
 long worst=0,sum=0;for(long i=0;i<n;i++){long t0=now();i64 c=fork_();if(!c)sc(EXIT,0,0,0,0,0);t0=now()-t0;if(c<0)sc(EXIT_GROUP,5,0,0,0,0);
  sum+=t0;if(t0>worst)worst=t0;int st;sc(WAIT4,c,(i64)&st,0,0,0);}
 long all=0;long cut=0;for(int i=0;i<k;i++)all+=reads[i][0],cut+=reads[i][1];
 put(worst,' ');put(sum/n,' ');put(all,' ');put(cut,'\n');sc(EXIT_GROUP,42,0,0,0,0);for(;;);}
__attribute__((noreturn,used)) void m(i64*s){char**v=(char**)(s+1);long n=0;for(char*q=v[1];*q;q++)n=n*10+*q-'0';mode=v[2][0];run(n,v[3][0]-'0');}
