//! Verifies that running off the bottom of a kernel stack faults into the crash record.
use crate::support::*;
use carrick_arch::*;

use core::cell::UnsafeCell;

/// Chosen far from `switch.rs` (0..5) and `boot_guard.rs` (128..).
const STACK_PLACE: usize = 64;
/// Known marker stored in `CrashRecord.thread` so the host can confirm it came through.
const THREAD_MARK: u64 = 0xdead_beef_cafe_babe;

struct Home(UnsafeCell<SavedSp>);
// SAFETY: only CPU 0 accesses `HOME`.
unsafe impl Sync for Home {}
static HOME: Home = Home(UnsafeCell::new(SavedSp(0)));

pub fn is_caught(cx: &mut Cx) {
    if cx.cpu != FIRST {
        return;
    }
    cx.shared.out[0].store(cx.rounds() as u64, Relaxed);
    cx.shared.done.store(cx.rounds(), Release);
    let mut stack = new_stack(STACK_PLACE);
    cx.shared.out[1].store(stack.lowest().as_ptr() as u64, Release);
    set_crash_thread(cx.cpu, THREAD_MARK);
    let target = A::prepare_stack(&mut stack, recurse_entry, 0);
    // SAFETY: only CPU 0 touches `HOME`, and `stack` is freshly mapped and never reused.
    unsafe { A::switch(HOME.0.get(), target) };
    unreachable!("stack overflow returned")
}

extern "C" fn recurse_entry(depth: usize) -> ! {
    recurse(depth)
}

#[inline(never)]
#[allow(
    unconditional_recursion,
    reason = "deliberately overflows the kernel stack into its guard page"
)]
fn recurse(depth: usize) -> ! {
    let mut buf = [depth as u64; 128]; // 1 KiB per frame
    let p = core::hint::black_box(&mut buf);
    p[0] = p[0].wrapping_add(1);
    recurse(depth + 1)
}
