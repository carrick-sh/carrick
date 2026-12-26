#![no_std]
#![no_main]

//! A program sets each bit of `MXCSR` that its CPU has, a signal comes, and its handler returns. sigreturn(2) says that a program goes on as
//! if nothing had happened, and so it has every bit then. AMD's CPUs have one more than Intel's, bit 17. So this asks the CPU which ones
//! there are, and says nothing that depends on it.
//!
//! arm64 has no such register.

use core::sync::atomic::{AtomicU64, Ordering::SeqCst};

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

static RUNS: AtomicU64 = AtomicU64::new(0);
extern "C" fn runs(_: i32) {
    RUNS.fetch_add(1, SeqCst);
}

/// What `FXSAVE` writes: its bytes 24 to 27 are `MXCSR`, and the next four say which bits that has. 0 stands for 0xffbf.
#[cfg(target_arch = "x86_64")]
fn asks() {
    #[repr(C, align(16))]
    struct Area([u32; 128]);
    let mut area = Area([0; 128]);
    let (before, mut after) = (0x1f80u32, 0u32);
    // SAFETY: the area is as large as `FXSAVE` wants it, and is aligned.
    unsafe { core::arch::asm!("fxsave64 [{}]", in(reg) &raw mut area) };
    let each = match area.0[7] {
        0 => 0xffbf,
        some => some,
    };
    let [process, thread] = [GETPID, GETTID].map(|which| must(call(which, [])));
    let answer: i64;
    // SAFETY: the CPU has said that it takes all of these. Nothing computes with them, and the usual ones are there again afterwards.
    unsafe {
        core::arch::asm!(
            "ldmxcsr dword ptr [{each}]",
            "syscall",
            "stmxcsr dword ptr [{after}]",
            "ldmxcsr dword ptr [{before}]",
            each = in(reg) &raw const each,
            after = in(reg) &raw mut after,
            before = in(reg) &raw const before,
            inout("rax") TGKILL => answer,
            in("rdi") process,
            in("rsi") thread,
            in("rdx") SIGUSR1,
            out("rcx") _,
            out("r11") _,
        )
    }
    say(b"it has sent itself a signal ", answer);
    say(b"  the handler has run ", RUNS.load(SeqCst) as i64);
    say(b"  each bit is there still ", (after == each).into());
}
#[cfg(target_arch = "aarch64")]
fn asks() {
    title(b"this CPU has no such register");
}

fn main(_: Start) {
    block_only(NONE_AT_ALL);
    Action {
        handler: runs as *const () as u64,
        mask: NONE_AT_ALL,
        ..Action::heard(0)
    }
    .set(SIGUSR1);
    asks()
}
