//! The CPU's own instruction for a debugger's stop (`brk` on arm64, `int3` on x86-64) in a program without a debugger gives
//! SIGTRAP. The handler can let the program go on after it.
//!
//! The two CPUs differ. On arm64 `si_code` is TRAP_BRKPT, and the program counter is still at the instruction. On x86-64
//! `si_code` is SI_KERNEL, and it is behind it already.

use std::sync::atomic::{AtomicI32, AtomicU32, AtomicUsize, Ordering};

static DELIVERED: AtomicU32 = AtomicU32::new(0);
static CODE: AtomicI32 = AtomicI32::new(0);
static AT: AtomicUsize = AtomicUsize::new(0);

extern "C" fn handler(_signal: i32, info: *mut libc::siginfo_t, context: *mut libc::c_void) {
    unsafe {
        DELIVERED.fetch_add(1, Ordering::SeqCst);
        CODE.store((*info).si_code, Ordering::SeqCst);
        let machine = &mut (*context.cast::<libc::ucontext_t>()).uc_mcontext;
        #[cfg(target_arch = "aarch64")]
        {
            AT.store(machine.pc as usize, Ordering::SeqCst);
            machine.pc += 4;
        }
        #[cfg(target_arch = "x86_64")]
        AT.store(
            machine.gregs[libc::REG_RIP as usize] as usize,
            Ordering::SeqCst,
        );
    }
}

/// Where the instruction is.
unsafe fn trap() -> usize {
    let at: usize;
    #[cfg(target_arch = "aarch64")]
    core::arch::asm!("adr {at}, 2f", "2: brk #0x1234", at = out(reg) at);
    #[cfg(target_arch = "x86_64")]
    core::arch::asm!("lea {at}, [rip + 2f]", "2: int3", at = out(reg) at);
    at
}

fn main() {
    let at = unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = handler as *const () as usize;
        action.sa_flags = libc::SA_SIGINFO;
        libc::sigemptyset(&mut action.sa_mask);
        assert_eq!(
            libc::sigaction(libc::SIGTRAP, &action, std::ptr::null_mut()),
            0
        );
        trap()
    };
    println!("delivered_sigtrap={}", DELIVERED.load(Ordering::SeqCst));
    println!("si_code={}", CODE.load(Ordering::SeqCst));
    println!(
        "program_counter_behind_it_by={}",
        AT.load(Ordering::SeqCst).wrapping_sub(at)
    );
    println!("resumed_after_brk=true");
}
