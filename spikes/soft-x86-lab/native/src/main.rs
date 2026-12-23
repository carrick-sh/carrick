//! What this CPU itself does, for three claims about the engine.
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::*};
std::arch::global_asm!(
    ".globl landed",
    "landed:",
    "movb $1, {done}(%rip)",
    "mov %rsp, {seen}(%rip)", "mov %rcx, {rcx}(%rip)",
    "mov {back}(%rip), %rsp",
    "ret",
    ".globl go",
    "go:",            // rdi = pid, rsi = tid: tgkill(self, SIGUSR1)
    "mov %rsp, {back}(%rip)",
    "mov $10, %edx",
    "mov $234, %eax",
    "syscall",
    "ud2",
    rcx = sym RCX, done = sym DONE, seen = sym SEEN, back = sym BACK, options(att_syntax));
#[unsafe(no_mangle)] static DONE: AtomicBool = AtomicBool::new(false);
static SEEN: AtomicU64 = AtomicU64::new(0);
static RCX: AtomicU64 = AtomicU64::new(0);
static BACK: AtomicU64 = AtomicU64::new(0);
unsafe extern "C" { fn landed(); fn go(pid: i64, tid: i64); }
const BAD: u64 = 0x8000_0000_0000_0000;
extern "C" fn handler(sig: i32, _: *mut libc::siginfo_t, uc: *mut libc::c_void) {
    if sig != libc::SIGUSR1 { println!("signal {sig}: IRETQ itself refused the stack pointer"); std::process::exit(1) }
    let uc = unsafe { &mut *(uc as *mut libc::ucontext_t) };
    uc.uc_mcontext.gregs[libc::REG_RIP as usize] = landed as *const () as i64;
    uc.uc_mcontext.gregs[libc::REG_RSP as usize] = BAD as i64;
}
#[repr(align(64))] struct Line([AtomicU64; 8]);
static L: Line = Line([const { AtomicU64::new(0) }; 8]);
fn tear(how: &str) {
    let stop = AtomicBool::new(false);
    let at = L.0.as_ptr() as *mut u8;
    let at = at as usize;
    let (mut torn, mut seen_both, mut n) = (0u64, [0u64; 2], 0u64);
    std::thread::scope(|s| {
        s.spawn(|| { let (at, zero, ones) = (at as *mut u8, [0u64; 2], [!0u64; 2]);
            while !stop.load(Relaxed) { unsafe {
                if how == "16" { std::arch::asm!("vmovdqu xmm0,[{z}]","vmovdqu xmm1,[{o}]","2: vmovdqa [{a}],xmm0","vmovdqa [{a}],xmm1","dec {n:e}","jnz 2b", z=in(reg)zero.as_ptr(), o=in(reg)ones.as_ptr(), a=in(reg)at, n=inout(reg)1000u32=>_, out("xmm0")_, out("xmm1")_) }
                else { std::arch::asm!("2: mov qword ptr [{a}],0","mov qword ptr [{a}+8],0","mov qword ptr [{a}],-1","mov qword ptr [{a}+8],-1","dec {n:e}","jnz 2b", a=in(reg)at, n=inout(reg)1000u32=>_) } } } });
        while n < 20_000_000 { let (lo, hi): (u64, u64); unsafe { std::arch::asm!("vmovdqa xmm0,[{a}]","vmovq {l},xmm0","vpextrq {h},xmm0,1", a=in(reg)at, l=out(reg)lo, h=out(reg)hi, out("xmm0")_) };
            if lo != hi { torn += 1 } seen_both[(lo & 1) as usize] += 1; n += 1; }
        stop.store(true, Relaxed);
    });
    println!("stores of {how}: {torn} torn of {n} loads (saw {seen_both:?})");
}
fn main() {
    println!("{}", std::fs::read_to_string("/proc/cpuinfo").unwrap().lines().find(|l| l.starts_with("model name")).unwrap());
    tear("16"); tear("two pieces of 8");
    unsafe {
        let stack = Box::leak(vec![0u8; 65536].into_boxed_slice());
        let ss = libc::stack_t { ss_sp: stack.as_mut_ptr().cast(), ss_flags: 0, ss_size: 65536 };
        libc::sigaltstack(&ss, std::ptr::null_mut());
        for sig in [libc::SIGUSR1, libc::SIGSEGV, libc::SIGBUS] {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = handler as *const () as usize; sa.sa_flags = libc::SA_SIGINFO | libc::SA_ONSTACK;
            libc::sigaction(sig, &sa, std::ptr::null_mut());
        }
        go(libc::getpid() as i64, libc::gettid() as i64);
    }
    println!("came back with rsp = {:#x}: rcx {} rip, so it was {}", SEEN.load(SeqCst), if RCX.load(SeqCst) == landed as *const () as u64 {"=="} else {"!="}, if RCX.load(SeqCst) == landed as *const () as u64 {"perhaps SYSRET"} else {"IRETQ"});
}
