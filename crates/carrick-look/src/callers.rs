//! The first question of all (#5401): who waits for a lock, and who called it there.
use crate::{Look, Looks, State};
use carrick_inspect::{Call, Cut, KernelVa, Named, Names, StackEnd};
use carrick_wire::wrong;
use std::{collections::BTreeMap, fmt};

/// How many looks found a CPU in each place, by whoever had called for it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Waiters {
    /// Of all looks at a CPU, whatever it did.
    ///
    /// Bare: counts of looks, here and below.
    pub looks: usize,
    /// Those that found it in the kernel.
    pub in_the_kernel: usize,
    /// Those in the kernel whose stack nobody could follow to its beginning, by the reason. One that was cut before the wait hides somebody who waits,
    /// so whoever shows the others shows these too. One that was cut further up counts here and in [`waited`](Waiters::waited), with fewer callers.
    pub cut: BTreeMap<Cut, usize>,
    /// Those that waited for a lock.
    pub waited: usize,
    /// By what they wanted, and who wanted it.
    pub by: BTreeMap<Wanted, usize>,
}
/// A lock that somebody waited for.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Wanted {
    /// `None` if no name on the stack says it.
    pub lock: Option<Lock>,
    /// The functions above the lock's own, from the innermost one out. As many as [`waiters`] was asked for, or fewer if the stack ends.
    pub callers: Vec<Caller>,
}
/// A function on a stack.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Caller {
    /// The kernel's file has a name for it.
    Named(Named),
    /// It has none for this place. It keeps its place in the row, or the next function would seem to have called.
    Unknown(KernelVa),
}
impl Caller {
    fn named(&self) -> Option<&Named> {
        match self {
            Caller::Named(named) => Some(named),
            Caller::Unknown(_) => None,
        }
    }
}
impl fmt::Display for Caller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Caller::Named(named) => named.fmt(f),
            Caller::Unknown(KernelVa(at)) => write!(f, "unknown at {at:#x}"),
        }
    }
}
/// Which lock, as far as the types in the names of the lock's functions say it. All locks of one kind look the same here.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Lock {
    /// Where it comes in the kernel's order. The kernel's one lock has many of these.
    pub level: LockLevel,
    /// The type of what it's for, without its path.
    pub of: String,
}
/// `carrick_sync::Level::RANK`. That crate also says which of these are the kernel's one lock.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LockLevel(pub u8);
impl Lock {
    /// `Locked::hold_and_part<T, L, ..>` takes one lock, and `hold_pair` two of the same types.
    fn of(named: &Named) -> Option<Lock> {
        let takes = ["hold_and_part", "hold_pair"].contains(&named.short());
        let mut types = types_of(&named.function).filter(|_| takes)?.into_iter();
        let (of, level) = (types.next()?, types.next()?);
        let rank =
            types_of(level).filter(|_| own_name(level) == "Rank" || wrong!(AnyTypeIsALevel))?;
        Some(Lock {
            level: LockLevel(rank.first()?.parse().ok()?),
            of: what_for(of).to_owned(),
        })
    }
}
/// `a::B<C, D<E>>` has `C` and `D<E>`. `None` if it has none.
fn types_of(name: &str) -> Option<Vec<&str>> {
    let (_, inside) = name.split_once('<')?;
    let (mut types, mut deep, mut from, mut before) = (Vec::new(), 0u32, 0, ' ');
    for (at, one) in inside.char_indices() {
        let is_the_end = one == '>' && before != '-' && deep == 0;
        if is_the_end || (one == ',' && deep == 0) {
            types.push(inside.get(from..at)?.trim());
            from = at.saturating_add(1)
        }
        if is_the_end {
            return Some(types);
        }
        match one {
            '<' | '(' | '[' => deep = deep.saturating_add(1),
            // That of `->` closes nothing.
            '>' if before == '-' => {}
            '>' | ')' | ']' => deep = deep.saturating_sub(1),
            _ => {}
        }
        before = one
    }
    None
}
/// `a::B<C>` is `B`.
fn own_name(name: &str) -> &str {
    let path = name.split_once('<').map_or(name, |(path, _)| path);
    path.rsplit_once("::").map_or(path, |(_, own)| own)
}
/// A gate and a list put their own type around what they're for.
fn what_for(name: &str) -> &str {
    let within = types_of(name).filter(|_| name.starts_with("carrick_sync::"));
    match within.as_deref() {
        Some([first, ..]) => what_for(first),
        _ => own_name(name),
    }
}
/// Whether this only takes a lock for somebody else: all of `carrick-sync`, so its gates too, and the two functions in the kernel that say which lock
/// it is. The compiler has put most of these into their callers, and the files of the source still tell them apart.
fn is_the_locks_own(caller: &Caller) -> bool {
    let Some(named) = caller.named() else {
        return false;
    };
    let is_hold =
        ["hold", "hold_it"].contains(&named.short()) || wrong!(TheSchedulerNeverWantsALock);
    let is_kernel_lock = named.is_in("carrick-kernel/src/sched.rs") && is_hold;
    named.is_in("carrick-sync/src/") || is_kernel_lock
}
/// `SpinLock::wait`, which nobody goes to who gets the lock at once. A thread that sleeps at a gate has a `wait` in the same crate on its stack.
fn is_the_wait(caller: &Caller) -> bool {
    let file = if wrong!(AnyWaitIsForALock) {
        "carrick-sync/src/"
    } else {
        "carrick-sync/src/lock.rs"
    };
    let named = caller.named();
    named.is_some_and(|named| named.is_in(file) && named.short() == "wait")
}
/// Counts whoever waits for a spinlock by those functions that wanted it, `callers` of them. That needs a file with lines, as
/// [`Names`] has it from a kernel that was built with them.
///
/// Bare: a count of functions.
pub fn waiters(looks: &Looks, names: &Names, callers: usize) -> Waiters {
    counted(
        looks,
        |look| functions(look, |call| names.at(call)),
        callers,
    )
}
/// Which lock this one look found somebody waiting for, and who wanted it: what [`waiters`] counts. `None` if it waits for no lock, or if its stack
/// was [cut](Waiters::cut) before that place.
///
/// Bare: a count of functions.
pub fn waits_for(look: &Look, names: &Names, callers: usize) -> Option<Wanted> {
    wanted(functions(look, |call| names.at(call)), callers)
}
/// All functions on its stack, from the innermost one out. `names` has those at one place.
fn functions(look: &Look, names: impl Fn(Call) -> Vec<Named>) -> Vec<Caller> {
    let calls = look.stack.calls.iter();
    let at = |call: &Call| {
        let known = names(*call);
        if known.is_empty() && !wrong!(WhoeverHasNoNameVanishes) {
            return vec![Caller::Unknown(call.place())];
        }
        known.into_iter().map(Caller::Named).collect()
    };
    calls.flat_map(at).collect()
}
fn wanted(functions: Vec<Caller>, callers: usize) -> Option<Wanted> {
    // What it runs right there may be somebody else's, such as the pause between two looks.
    let waits = if wrong!(TheOuterWaitCounts) {
        functions.iter().rposition(is_the_wait)?
    } else {
        functions.iter().position(is_the_wait)?
    };
    let above = functions.into_iter().skip(waits);
    let mut own = above.clone().take_while(is_the_locks_own);
    let lock = own.find_map(|caller| caller.named().and_then(Lock::of));
    let skip = usize::from(wrong!(TheCallersCallerIsNamed));
    let above = above.skip_while(is_the_locks_own).skip(skip);
    Some(Wanted {
        lock,
        callers: above.take(callers).collect(),
    })
}
fn counted(looks: &Looks, functions: impl Fn(&Look) -> Vec<Caller>, callers: usize) -> Waiters {
    let mut all = Waiters::default();
    for look in looks.seen.iter().filter(|look| look.cpu.is_some()) {
        all.looks = all.looks.saturating_add(1);
        if look.state != State::InTheKernel {
            continue;
        }
        all.in_the_kernel = all.in_the_kernel.saturating_add(1);
        if let StackEnd::Cut(why) = look.stack.end
            && !wrong!(ACutStackIsWhole)
        {
            let count = all.cut.entry(why).or_default();
            *count = count.saturating_add(1);
            if wrong!(WhoeverIsCutWaitsForNothing) {
                continue;
            }
        }
        let Some(wanted) = wanted(functions(look), callers) else {
            continue;
        };
        all.waited = all.waited.saturating_add(1);
        let count = all.by.entry(wanted).or_default();
        *count = count.saturating_add(1);
        if wrong!(EachWaiterIsTheFirst) {
            *count = 1
        }
    }
    all
}

#[cfg(test)]
mod tests {
    use super::*;
    use carrick_inspect::{KernelId, Line, Stack};
    use carrick_machine::{CpuId, Ticks};
    use std::num::NonZeroU64;

    /// Names as the compiler writes them: a gate, which is a lock around the state and whoever waits for it, a plain lock, and what is none.
    #[test]
    fn a_lock_is_known_by_its_types() {
        let of = |function: &str| {
            Lock::of(&Named {
                function: function.into(),
                declared: None,
                line: None,
            })
        };
        let real = "carrick_kernel::sched::Real<cpu::X86>";
        let rank = |of| format!("carrick_sync::level::Rank<{of}>");
        let token = format!(
            "carrick_sync::gate::Waiting<toy::Token, {}, {real}>",
            rank(60)
        );
        let gate = format!("hold_and_part<{token}, {}, {real}, (u8, u8)>", rank(60));
        let known = "carrick_guest::Known<fn(u8, u8) -> core::Result<(), u8>>";
        let plain = format!("hold_pair<{known}, {}, {real}>", rank(30));
        let lock = |level, of: &str| {
            Some(Lock {
                level: LockLevel(level),
                of: of.into(),
            })
        };
        assert_eq!(of(&gate), lock(60, "Token"), "a gate's lock");
        assert_eq!(of(&plain), lock(30, "Known"), "a plain lock");
        let others = [
            "hold_and_part",
            "hold_and_part<A, B>",
            "hold<A, Rank<3>>",
            "hold_and_part<A, Rank<3",
            "hold_and_part<A, carrick_kernel::Slots<3>>",
        ];
        assert_eq!(others.map(of), [const { None }; 5], "nothing says it");
    }
    /// As a file with lines has it.
    fn named(function: &str, file: &str) -> Named {
        Named {
            function: function.into(),
            declared: Some(Line {
                file: format!("/somewhere/crates/{file}"),
                line: 1,
            }),
            line: None,
        }
    }
    fn callers(all: &[Named]) -> Vec<Caller> {
        all.iter().cloned().map(Caller::Named).collect()
    }
    /// Which functions wanted a lock, if this is on the stack.
    fn who_wants(all: &[Named]) -> Option<Vec<Caller>> {
        wanted(callers(all), 1).map(|wanted| wanted.callers)
    }
    /// The scheduler has the two functions that take the kernel's lock for everybody, and wants it often itself.
    #[test]
    fn the_scheduler_wants_locks_too() {
        let wait = named("wait", "carrick-sync/src/lock.rs");
        let [hold_it, hold] =
            ["hold_it", "hold"].map(|name| named(name, "carrick-kernel/src/sched.rs"));
        let wakes = named("wakes", "carrick-kernel/src/sched.rs");
        let write = named("write", "carrick-kernel/src/pipe.rs");
        let who = who_wants(&[wait, hold_it, hold, wakes.clone(), write]);
        assert_eq!(who, Some(callers(&[wakes])), "who wants it");
    }
    /// A thread sleeps at a gate, and that is no lock.
    #[test]
    fn a_wait_at_a_gate_is_for_no_lock() {
        let gate = named("wait", "carrick-sync/src/gate.rs");
        let reads = named("read", "carrick-kernel/src/pipe.rs");
        assert_eq!(who_wants(&[gate, reads]), None, "it waits for no lock");
    }
    /// The file has no name for the one that wants the lock. The next one hasn't wanted it.
    #[test]
    fn a_caller_without_a_name_is_unknown() {
        let [at, unknown, further] = [0x10, 0x21, 0x31].map(KernelVa);
        let calls = vec![Call::At(at), Call::BackTo(unknown), Call::BackTo(further)];
        let end = StackEnd::Whole;
        let look = Look::new(Ticks(1), State::InTheKernel, Stack { calls, end });
        let write = named("write", "carrick-kernel/src/pipe.rs");
        let functions = functions(&look, |call| match call {
            Call::At(_) => vec![named("wait", "carrick-sync/src/lock.rs")],
            Call::BackTo(place) if place == further => vec![write.clone()],
            Call::BackTo(_) => vec![],
        });
        let found = wanted(functions, 2).expect("it waits").callers;
        let unknown = Caller::Unknown(KernelVa(0x20));
        assert_eq!(found, [unknown, Caller::Named(write)], "who wants it");
        let says = found.first().map(Caller::to_string);
        assert_eq!(says.as_deref(), Some("unknown at 0x20"));
    }
    /// Two CPUs wait for the same lock, and want it for the same function. The stack of the second is cut further up. The third one waits too, and
    /// an interrupt came meanwhile, which waits for another lock. The stack of the fourth was cut before anybody could say that it waits.
    #[test]
    fn everybody_who_waits_is_added_up() {
        let wait = || named("wait", "carrick-sync/src/lock.rs");
        let takes = |level: u8| {
            let types = format!("hold_and_part<Pipe, carrick_sync::Rank<{level}>>");
            named(&types, "carrick-sync/src/gate.rs")
        };
        let [read, write] = ["read", "write"].map(|name| named(name, "carrick-kernel/src/pipe.rs"));
        let functions = |look: &Look| {
            callers(&match look.cpu {
                Some(CpuId(0)) => vec![wait(), takes(3), read.clone(), write.clone()],
                Some(CpuId(1)) => vec![wait(), takes(3), read.clone()],
                Some(CpuId(2)) => vec![
                    wait(),
                    takes(4),
                    write.clone(),
                    wait(),
                    takes(3),
                    read.clone(),
                ],
                _ => vec![],
            })
        };
        let cut = StackEnd::Cut(Cut::OutsideTheStack);
        let mut looks = Looks::new(KernelId([0; 32]), NonZeroU64::MIN);
        let ends = [StackEnd::Whole, cut, StackEnd::Whole, cut];
        looks.seen = (0..)
            .map(CpuId)
            .zip(ends)
            .map(|(cpu, end)| Look {
                cpu: Some(cpu),
                ..Look::new(Ticks(1), State::InTheKernel, Stack { calls: vec![], end })
            })
            .collect();
        let found = counted(&looks, functions, 1);
        let wants = |level, by: &Named| Wanted {
            lock: Some(Lock {
                level: LockLevel(level),
                of: "Pipe".into(),
            }),
            callers: vec![Caller::Named(by.clone())],
        };
        let by = BTreeMap::from([(wants(3, &read), 2), (wants(4, &write), 1)]);
        assert_eq!(found.by, by, "who waits, and how many");
        assert_eq!((found.waited, found.cut.values().sum()), (3, 2));
    }
    /// Three CPUs in the kernel, one in a program, and a thread that is on none. The stacks of two of the first three end too early.
    #[test]
    fn whoever_counts_says_how_many_stacks_were_cut() {
        let mut looks = Looks::new(KernelId([0; 32]), NonZeroU64::MIN);
        let look = |cpu, state, end| Look {
            cpu,
            ..Look::new(Ticks(1), state, Stack { calls: vec![], end })
        };
        let cut = StackEnd::Cut(Cut::NoTable);
        looks.seen = vec![
            look(Some(CpuId(0)), State::InTheKernel, StackEnd::Whole),
            look(Some(CpuId(1)), State::InTheKernel, cut),
            look(Some(CpuId(2)), State::InTheKernel, cut),
            look(Some(CpuId(3)), State::InAProgram, StackEnd::Whole),
            look(None, State::Sleeps, cut),
        ];
        let found = counted(&looks, |_| Vec::new(), 1);
        assert_eq!((found.looks, found.in_the_kernel), (4, 3));
        let wanted = BTreeMap::from([(Cut::NoTable, 2)]);
        assert_eq!(found.cut, wanted, "stacks that were cut");
    }
}
