//! One write that a CPU refuses twice, and nobody has done anything wrong (#5362).
//!
//! After a fork, the last one that has a page only gets its right to write back, and on x86-64 no CPU is told of that (#5214). The CPU
//! refuses the write and forgets the old entry with that. But it may look at the tables again whenever it likes, also before the kernel has
//! written the new entry. Then it has the old one once more, and refuses the write a second time. The program notices nothing, and an
//! exact count of faults is one too high.
//!
//! The kernel counts such a refusal by its own name, [`Count::StaleRefusal`]: the entry was right already. **A second fault with which
//! the kernel still had something to do isn't one of these,** and nothing excuses it.
#[cfg(not(target_os = "none"))]
use crate::cpus;
use carrick_wire::{Count, wrong};
#[cfg(not(target_os = "none"))]
use std::io::{self, Write};

/// So many of the faults were refusals by an old entry that had come back. `count` says how often the kernel has counted something. If the
/// CPU doesn't refuse twice, or if there are more of them than rights that came back, a CPU has kept an entry that it should have
/// lost.
///
/// Bare: all are counts.
#[track_caller]
pub fn so_many(count: impl Fn(Count) -> u64, refuses_twice: bool) -> u64 {
    let [old, rights] = [Count::StaleRefusal, Count::RightBack].map(count);
    let most = if refuses_twice { rights } else { 0 };
    assert!(
        old <= most || wrong!(AnyOldEntryIsFine),
        "{old} refusals by an old entry, and only {most} can be"
    );
    old
}

/// Writes how many there were, and on which CPU. The log has it also if all is well, because a test's harness doesn't keep this back.
/// Or nobody would hear which CPUs do this.
///
/// Bare: both are counts.
#[cfg(not(target_os = "none"))]
pub fn tells(whose: &str, old: u64, rights: u64) {
    let cpu = cpus::name().unwrap_or_else(|why| format!("a CPU without a name ({why})"));
    let line = format!(
        "{whose}: {old} refusals by an old entry, and {rights} rights that came back, on {cpu}\n"
    );
    let told = io::stderr().write_all(line.as_bytes());
    told.expect("our own stderr")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::panic::catch_unwind;

    /// Each right that comes back excuses one, and only where a CPU can do that. All others are a CPU that nobody has told of a change.
    #[test]
    fn only_a_right_excuses_an_old_entry() {
        let run = |old, rights, refuses_twice| {
            let mut counts = [0; Count::ALL];
            counts[Count::StaleRefusal as usize] = old;
            counts[Count::RightBack as usize] = rights;
            let count = move |what: Count| counts[what as usize];
            catch_unwind(|| so_many(count, refuses_twice)).ok()
        };
        for (old, rights) in [(0, 0), (0, 3), (1, 1), (2, 3)] {
            assert_eq!(run(old, rights, true), Some(old), "{old} for {rights}");
        }
        for (old, rights, refuses_twice) in [(1, 0, true), (4, 3, true), (1, 3, false)] {
            let said = run(old, rights, refuses_twice);
            assert_eq!(
                said, None,
                "{old} old entries are excused by {rights} rights"
            )
        }
    }
}
