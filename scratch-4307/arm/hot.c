/* root waits (MODE 1 guest pipe read, 2 host ppoll on stdin, 3 futex); a sibling waits in a futex; a blocked worker sends SIGUSR1 to the process 8 times. R/s says who took it. */
typedef long i64; typedef unsigned long u64; typedef unsigned u32;
#if defined(__aarch64__)
enum{N_read=63,N_write=64,N_act=134,N_mask=135,N_getpid=172,N_clone=220,N_eg=94,N_kill=129,N_futex=98,N_ppoll=73,N_pipe2=59,N_ns=101,N_exit=93};
static i64 sys(u64 n,u64 a,u64 b,u64 c,u64 d){register u64 x8 __asm__("x8")=n,x0 __asm__("x0")=a,x1 __asm__("x1")=b,x2 __asm__("x2")=c,x3 __asm__("x3")=d,x4 __asm__("x4")=0;__asm__ volatile("svc #0":"+r"(x0):"r"(x8),"r"(x1),"r"(x2),"r"(x3),"r"(x4):"memory");return x0;}
__asm__(".global restorer\nrestorer:\n mov x8,#139\n svc #0\n");
static i64 spawn(void*stk,void(*fn)(void)){register u64 x0 __asm__("x0")=0x50f00,x1 __asm__("x1")=(u64)stk,x2 __asm__("x2")=0,x3 __asm__("x3")=0,x4 __asm__("x4")=0,x8 __asm__("x8")=220;register u64 x9 __asm__("x9")=(u64)fn;__asm__ volatile("svc #0\ncbnz x0,1f\nmov x29,#0\nblr x9\n1:":"+r"(x0):"r"(x1),"r"(x2),"r"(x3),"r"(x4),"r"(x8),"r"(x9):"memory","x30");return x0;}
#else
enum{N_read=0,N_write=1,N_act=13,N_mask=14,N_getpid=39,N_clone=56,N_eg=231,N_kill=62,N_futex=202,N_ppoll=271,N_pipe2=293,N_ns=35,N_exit=60};
static i64 sys(u64 n,u64 a,u64 b,u64 c,u64 d){i64 r;register u64 r10 __asm__("r10")=d;register u64 r8 __asm__("r8")=0;__asm__ volatile("syscall":"=a"(r):"a"(n),"D"(a),"S"(b),"d"(c),"r"(r10),"r"(r8):"rcx","r11","memory");return r;}
__asm__(".global restorer\nrestorer:\n mov $15,%eax\n syscall\n");
static i64 spawn(void*stk,void(*fn)(void)){i64 r;register void*r9 __asm__("r9")=fn;register u64 r10 __asm__("r10")=0;register u64 r8 __asm__("r8")=0;__asm__ volatile("syscall\ntest %%eax,%%eax\njnz 1f\nxor %%ebp,%%ebp\ncall *%%r9\n1:":"=a"(r):"a"(56),"D"(0x50f00),"S"(stk),"d"(0),"r"(r10),"r"(r8),"r"(r9):"rcx","r11","memory");return r;}
#endif
extern void restorer(void);
static unsigned char s1[262144] __attribute__((aligned(16))),s2[262144] __attribute__((aligned(16)));
static volatile u32 handled,never,who_root; static int p[2];
static void h(int s){u64 f=(u64)__builtin_frame_address(0);who_root=!(f-(u64)s1<sizeof s1||f-(u64)s2<sizeof s2);__atomic_store_n(&handled,handled+1,5);sys(N_futex,(u64)&handled,129,1,0);}
static void nap(void){i64 t[2]={0,30000000};while(sys(N_ns,(u64)t,0,0,0)==-4){}}
static char log[65];static volatile u32 go;
static void worker(void){u64 m=~0UL;sys(N_mask,0,(u64)&m,0,8);char b[2]="?";
 for(u32 i=0;i<64;i++){{u32 g=go;i64 w[2]={0,20000000};if(g<=i)sys(N_futex,(u64)&go,128,g,(u64)w);}sys(N_kill,sys(N_getpid,0,0,0,0),10,0,0);u32 v;int n=0;while((v=handled)==i){i64 t[2]={2,0};if(sys(N_futex,(u64)&handled,128,v,(u64)t)==-110&&++n==1){sys(N_write,1,(u64)"HUNG\n",5,0);sys(N_eg,9,0,0,0);}}
 log[i]=who_root?'R':'s';}
 sys(N_write,1,(u64)log,64,0);
 sys(N_write,1,(u64)"\n",1,0);sys(N_eg,0,0,0,0);}
static void sib(void){for(;;)sys(N_futex,(u64)&never,128,0,0);}
__attribute__((noreturn,used)) void main_(void){sys(N_pipe2,(u64)p,0,0,0);struct{u64 h,f,r,m;}a={(u64)h,0x04000000|0x10000000*0,(u64)restorer,0};sys(N_act,10,(u64)&a,0,8);
 spawn(s1+sizeof s1,sib);spawn(s2+sizeof s2,worker);char c;struct{int fd;short e,r;}pf={0,1,0};
 for(;;){__atomic_store_n(&go,handled+1,5);sys(N_futex,(u64)&go,129,1,0);if(MODE==1)sys(N_read,p[0],(u64)&c,1,0);else if(MODE==2)sys(N_ppoll,(u64)&pf,1,0,0);else sys(N_futex,(u64)&never,128,0,0);}}
#if defined(__aarch64__)
__asm__(".global _start\n_start:\n mov x29,#0\n b main_\n");
#else
__asm__(".global _start\n_start:\n xor %ebp,%ebp\n and $-16,%rsp\n call main_\n");
#endif
