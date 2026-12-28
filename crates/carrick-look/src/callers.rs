//! The first question of all (#5401): who waits for a lock, and who called it there.
use crate::{Looks, State};
use carrick_inspect::{Named, Names};
use carrick_wire::wrong;
use std::collections::BTreeMap;

/// How many looks found a CPU in each place, by whoever had called for it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Waiters {
    /// Of all looks at a CPU, whatever it did.
    ///
    /// Bare: counts of looks, here and below.
    pub looks: usize,
    /// Those that waited for a lock.
    pub waited: usize,
    /// By the functions above the lock's own, from the innermost one out. As many as [`waiters`] was asked for, or fewer if the stack ends.
    pub by: BTreeMap<Vec<Named>, usize>,
}
/// Whether this only takes a lock for somebody else: all of `carrick-sync`, so its gates too, and the one place in the kernel that says which lock
/// it is. The compiler has put most of these into their callers, and the files of the source still tell them apart.
fn is_the_locks_own(named: &Named) -> bool {
    let is_kernel_lock = named.is_in("carrick-kernel/src/sched.rs") && named.short() == "hold";
    named.is_in("carrick-sync/src/") || is_kernel_lock
}
/// `SpinLock::wait`, which nobody goes to who gets the lock at once.
fn is_the_wait(named: &Named) -> bool {
    named.is_in("carrick-sync/src/lock.rs") && named.short() == "wait"
}
/// Counts whoever waits for a spinlock by those functions that wanted it, `callers` of them. That needs a file with lines, as
/// [`Names`] has it from a kernel that was built with them.
///
/// Bare: a count of functions.
pub fn waiters(looks: &Looks, names: &Names, callers: usize) -> Waiters {
    let mut all = Waiters::default();
    for look in looks.seen.iter().filter(|look| look.cpu.is_some()) {
        all.looks = all.looks.saturating_add(1);
        if look.state != State::InTheKernel {
            continue;
        }
        let calls = look.stack.calls.iter();
        let functions: Vec<_> = calls.flat_map(|call| names.at(*call)).collect();
        // What it runs right there may be somebody else's, such as the pause between two looks.
        let Some(waits) = functions.iter().position(is_the_wait) else {
            continue;
        };
        all.waited = all.waited.saturating_add(1);
        let above = functions.into_iter().skip(waits);
        let skip = usize::from(wrong!(TheCallersCallerIsNamed));
        let above = above.skip_while(is_the_locks_own).skip(skip);
        let count = all.by.entry(above.take(callers).collect()).or_default();
        *count = count.saturating_add(1);
    }
    all
}
