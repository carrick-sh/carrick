//! How deep a CPU has ever used the two stacks that are its own.
use crate::support::*;
use carrick_arch::*;

/// What both CPU layers have for each CPU, from the bottom: a page of nothing, two for traps, nothing, and the
/// stack that it starts on. The tests run on that one.
const PLACE: usize = 2 * KernelStack::LEN;
const TRAP_END: usize = 3 * PAGE;
const TRAP_LEN: usize = 2 * PAGE;
/// What a function may use below its own lowest variable, and an interrupt that comes just then.
const MORE: usize = 1024;

/// Each CPU uses one of its two stacks down to some depth, again and again. Then the CPU layer says the
/// greatest depth so far, of the fuller stack.
pub fn are_measured(cx: &mut Cx) {
    let place = address(&*cx) / PLACE * PLACE;
    let top = place + PLACE;
    let fresh = A::own_stack_use();
    assert!(
        (1..PAGE).contains(&fresh.deepest),
        "nobody has filled this CPU's stacks: {fresh:?}"
    );
    // All that this test itself needs is less than that.
    let mut start = top - go_down(top - PAGE);
    let mut trap = 0;
    for _ in 0..cx.rounds() {
        // No deeper than STACK allows.
        if cx.chance.below(2) == 0 {
            let depth = PAGE + cx.chance.below(7 * 1024) as usize;
            start = start.max(top - go_down(top - depth));
        } else {
            let depth = 1024 + cx.chance.below(5 * 1024 / 8 + 1) as usize * 8;
            // SAFETY: this CPU's trap stack. An interrupt may be on it, but never so deep.
            unsafe { ((place + TRAP_END - depth) as *mut u64).write_volatile(0) };
            trap = trap.max(depth);
        }
        let StackUse { deepest, len } = A::own_stack_use();
        let right = if len == TRAP_LEN {
            deepest == trap && trap * 2 >= start
        } else {
            len == KernelStack::LEN
                && (start..start + MORE).contains(&deepest)
                && deepest >= trap * 2
        };
        assert!(
            right,
            "{deepest} of {len}, after {start} of the first stack and {trap} of the one for traps"
        );
        cx.bump_done();
    }
}
/// Uses this stack down to `to`, or a little further. Returns the lowest address that it has written to.
#[inline(never)]
fn go_down(to: usize) -> usize {
    let mut here = [0u64; 16];
    let here = core::hint::black_box(&mut here);
    let lowest = address(here);
    if lowest <= to {
        return lowest;
    }
    // `min` comes after the call, so each call has a frame of its own.
    go_down(to).min(lowest)
}
fn address<T>(of: &T) -> usize {
    (&raw const *of).addr()
}
