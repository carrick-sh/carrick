//! What the programs need that touch memory which they may not touch, or run code that they have written themselves.
//!
//! Each access here is one instruction. When it faults, our handler notes the signal and its `si_code`, and the program
//! goes on behind it.
#![allow(dead_code)]

use core::arch::asm;
use std::sync::atomic::{AtomicI32, Ordering};

static SIGNAL: AtomicI32 = AtomicI32::new(0);
static CODE: AtomicI32 = AtomicI32::new(0);

/// The CPU's `ret`, as often as it fits.
#[cfg(target_arch = "aarch64")]
pub const RETURN: u32 = 0xd65f_03c0;
#[cfg(target_arch = "x86_64")]
pub const RETURN: u32 = 0xc3c3_c3c3;

/// SIGSEGV, SIGBUS and SIGILL are noted from now on. Only one thread at a time may use what follows.
pub unsafe fn note_faults() {
    let mut action: libc::sigaction = core::mem::zeroed();
    action.sa_sigaction = note as *const () as usize;
    action.sa_flags = libc::SA_SIGINFO | libc::SA_NODEFER;
    libc::sigemptyset(&mut action.sa_mask);
    for signal in [libc::SIGSEGV, libc::SIGBUS, libc::SIGILL] {
        let rc = libc::sigaction(signal, &action, core::ptr::null_mut());
        assert_eq!(rc, 0, "sigaction: {}", conformance_probes::errno());
    }
}

extern "C" fn note(signal: i32, info: *mut libc::siginfo_t, context: *mut libc::c_void) {
    unsafe {
        SIGNAL.store(signal, Ordering::SeqCst);
        CODE.store((*info).si_code, Ordering::SeqCst);
        let at = (*info).si_addr() as u64;
        let machine = &mut (*context.cast::<libc::ucontext_t>()).uc_mcontext;
        // A fetch that faults has its own address in both. Then we go back to where `run` called it.
        #[cfg(target_arch = "aarch64")]
        {
            machine.pc = if at == machine.pc {
                machine.regs[30]
            } else {
                machine.pc + 4
            };
        }
        #[cfg(target_arch = "x86_64")]
        {
            let [pc, stack] = [libc::REG_RIP, libc::REG_RSP].map(|register| register as usize);
            if at == machine.gregs[pc] as u64 {
                machine.gregs[pc] = *(machine.gregs[stack] as *const i64);
                machine.gregs[stack] += 8;
            } else {
                // `read` and `write` have instructions of two bytes.
                machine.gregs[pc] += 2;
            }
        }
    }
}

/// The signal and `si_code` of the last access, or zeros if it was fine.
fn noted() -> (i32, i32) {
    (
        SIGNAL.swap(0, Ordering::SeqCst),
        CODE.swap(0, Ordering::SeqCst),
    )
}

/// Reads four bytes there.
pub unsafe fn read(at: u64) -> (i32, i32) {
    #[cfg(target_arch = "aarch64")]
    asm!("ldr {value:w}, [{at}]", at = in(reg) at, value = out(reg) _, options(nostack));
    #[cfg(target_arch = "x86_64")]
    asm!("mov eax, [rdi]", in("rdi") at, out("eax") _, options(nostack));
    noted()
}

/// Writes [`RETURN`] there.
pub unsafe fn write(at: u64) -> (i32, i32) {
    #[cfg(target_arch = "aarch64")]
    asm!("str {value:w}, [{at}]", at = in(reg) at, value = in(reg) RETURN, options(nostack));
    #[cfg(target_arch = "x86_64")]
    asm!("mov [rdi], eax", in("rdi") at, in("eax") RETURN, options(nostack));
    noted()
}

/// Calls what is there.
pub unsafe fn run(at: u64) -> (i32, i32) {
    #[cfg(target_arch = "aarch64")]
    asm!("blr {at}", at = in(reg) at, clobber_abi("C"));
    #[cfg(target_arch = "x86_64")]
    asm!("call {at}", at = in(reg) at, clobber_abi("C"));
    noted()
}

/// The CPU may run what was written here. Arm64 needs to be told, for each line of its caches.
pub unsafe fn code_written(at: *mut u8, len: usize) {
    #[cfg(target_arch = "aarch64")]
    {
        // Lines have at least 16 bytes.
        for line in (0..len).step_by(16) {
            asm!("dc cvau, {at}", at = in(reg) at.add(line), options(nostack, preserves_flags));
        }
        asm!("dsb ish", options(nostack, preserves_flags));
        for line in (0..len).step_by(16) {
            asm!("ic ivau, {at}", at = in(reg) at.add(line), options(nostack, preserves_flags));
        }
        asm!("dsb ish", "isb", options(nostack, preserves_flags));
    }
    #[cfg(target_arch = "x86_64")]
    let _ = (at, len);
}

/// Fills this memory with functions that only return.
pub unsafe fn fill_with_returns(at: *mut u8, len: usize) {
    for word in 0..len / 4 {
        at.cast::<u32>().add(word).write_volatile(RETURN);
    }
    code_written(at, len);
}
