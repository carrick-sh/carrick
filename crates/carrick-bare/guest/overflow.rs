//! Verifies that running off the bottom of a kernel stack faults into the crash record, and that using one
//! that has gone does too, in other words.
use crate::{stacks, support::*};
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
    cx.record_done(cx.rounds());
    let mut stack = new_stack(STACK_PLACE);
    let lowest = stack.lowest().as_ptr() as usize;
    cx.shared.out[1].store(lowest as u64, Release);
    cx.shared.trap_stack.store(stacks::trap_stack(cx), Relaxed);
    set_crash_thread(cx.cpu, THREAD_MARK);
    let target = A::prepare_stack(&mut stack, recurse_entry, lowest);
    // SAFETY: only CPU 0 touches `HOME`, and `stack` is freshly mapped and never reused.
    unsafe { A::switch(HOME.0.get(), target) };
    unreachable!("stack overflow returned")
}

pub fn has_gone(cx: &mut Cx) {
    if cx.cpu != FIRST {
        return;
    }
    let lowest = new_stack(STACK_PLACE).lowest();
    cx.shared.out[1].store(lowest.as_ptr() as u64, Release);
    // SAFETY: nobody has ever run on it.
    unsafe { A::unmap_stack(STACK_PLACE) };
    A::flush_stacks(&[STACK_PLACE]).wait();
    // SAFETY: none. That's the mistake.
    unsafe { lowest.write_volatile(1) };
    unreachable!("a stack that has gone was written to")
}

extern "C" fn recurse_entry(lowest: usize) -> ! {
    recurse(0, lowest)
}

#[inline(never)]
fn recurse(depth: usize, lowest: usize) -> ! {
    let mut buf = [depth as u64; 128]; // 1 KiB per frame
    let p = core::hint::black_box(&mut buf);
    assert!(
        (p.as_ptr() as usize) >= lowest,
        "something is mapped below the stack"
    );
    p[0] = p[0].wrapping_add(1);
    recurse(depth + 1, lowest)
}
