typedef long i64; typedef unsigned long u64; typedef unsigned u32;
static i64 sys(u64 n,u64 a,u64 b,u64 c,u64 d,u64 e){register u64 x8 __asm__("x8")=n,x0 __asm__("x0")=a,x1 __asm__("x1")=b,x2 __asm__("x2")=c,x3 __asm__("x3")=d,x4 __asm__("x4")=e;__asm__ volatile("svc #0":"+r"(x0):"r"(x8),"r"(x1),"r"(x2),"r"(x3),"r"(x4):"memory");return x0;}
static void num(const char*s,i64 v){char b[64];int n=0;while(*s)b[n++]=*s++;if(v<0){b[n++]='-';v=-v;}char t[20];int k=0;do{t[k++]='0'+v%10;v/=10;}while(v);while(k)b[n++]=t[--k];b[n++]='\n';sys(64,1,(u64)b,n,0,0);}
void _start(void){
  u32 ev[4]={1,0,0,0}; i64 ep=sys(20,0,0,0,0,0); num("epoll_create1 ",ep);
  num("ctl add stdin ",sys(21,ep,1,0,(u64)ev,0));
  i64 d=sys(23,0,0,0,0,0); num("dup ",d); num("ctl add dup ",sys(21,ep,1,d,(u64)ev,0)); u32 out[4]; num("epoll_pwait 200ms ",sys(22,ep,(u64)out,1,200,0));
  int p[2]; num("pipe2 ",sys(59,(u64)p,0,0,0,0)); num("ctl add pipe ",sys(21,ep,1,p[0],(u64)ev,0));
  i64 child=sys(220,17,0,0,0,0);
  if(child==0){ num("child ctl add 2 ",sys(21,ep,1,0,(u64)ev,0)); sys(94,0,0,0,0,0);} 
  int st; sys(260,child,(u64)&st,0,0,0);
  i64 e2=sys(20,0,0,0,0,0); num("epoll2 ",e2); num("ctl add stdin after fork ",sys(21,e2,1,0,(u64)ev,0));
  sys(94,0,0,0,0,0);
}
