//! One place picks who ends when memory runs out (#4980). These two scenarios came before the code: they say whether its plan can stand.
//!
//! **The circle.** B and D stand in line for memory. C is D's partner: they have one memory, and D has its `change` just now, because it
//! forks. Somebody has killed C, whose last word needs that `change` too, and there it hears no kill. If the picker waited for each
//! program that ends, it would wait for C, C for D, D for B, and B for the picker. So it waits only for a memory that ends as a whole.
//!
//! The line here is a sketch with only what these two need. The gate, the lock on `change` and the threads' words are the kernel's own.
//! These are its rules:
//!
//! 1. The picker waits in one place, for a line that is *dry*: somebody stands there, no frame is free, and no memory is ending.
//! 2. It chooses and marks the memory in one hold, before the first kill. Whoever stands in line for that memory leaves it then, and so does
//!    whoever comes later. The fourth rule marks it too, with the last kill. But a program that makes children faster than the picker kills them
//!    would keep it busy for ever until then.
//! 3. Then it kills one program after the other. A child that joins such a memory never begins.
//! 4. The hold in which the last program of a memory closes gives back what it had. If somebody has killed each of them, the memory is
//!    marked without the picker.
//!
//! No thread in line listens to a kill, so nothing here needs a wait that a kill ends under `change`. The mark is enough.
//!
//! **The gap.** A process has closed, and the stack of its last thread isn't on its CPU's list yet. Another thread of it may even be
//! further behind, on another CPU. Whoever hears that the process has closed, and then stands in line, must wait for both. This runs
//! `carrick-mem`'s own frames and its own bits that say who gives. A thread here is only what its end does: it says that it goes, and later
//! somebody buries what was its stack.
use super::{
    machine::beside,
    memory::{Frame, over, take, with_free},
    platform::{Loom, Seat, World, cpu, go, join, top, whole},
};
use crate::drain_here;
use carrick_mem::Bytes;
use carrick_sync::{ChangeL, Current, Ended, Gate, Mutex, ObjectL, Prompt, State, Until, Word};
use carrick_wire::wrong;
use std::{sync::Arc, vec::Vec};

scenarios! {
    whoever_is_first_in_line_ends = the_first_ends::<ONE>, Some(1), Some(1);
    whoever_changes_the_memory_ends = the_circle::<ONE>, Some(2), Some(2);
    a_child_joins_a_memory_that_ends = a_child_joins::<ONE>, Some(2), Some(2);
    a_stack_after_the_close = a_stack_after_the_close::<ONE>, Some(2), Some(2);
}

// ---- the circle ---------------------------------------------------------------------------------

/// The threads. Each program has one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Who {
    B,
    C,
    D,
    Child,
    Picker,
}
const EVERYBODY: usize = 5;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Whose {
    Bs,
    /// C's and D's.
    Theirs,
}
struct OneMemory {
    /// Those that haven't closed.
    programs: Vec<Who>,
    /// Those of them that have to go.
    killed: Vec<Who>,
    /// Bare: a count of frames.
    frames: u32,
    /// All of its programs end, and so do those that join it.
    ends: bool,
}
impl OneMemory {
    fn new(programs: &[Who], frames: u32) -> OneMemory {
        OneMemory {
            programs: programs.to_vec(),
            killed: Vec::new(),
            frames,
            ends: false,
        }
    }
    fn is_ending(&self) -> bool {
        let as_a_whole = self.ends && !self.programs.is_empty();
        as_a_whole || wrong!(ThePickerWaitsForAnyEnd) && !self.killed.is_empty()
    }
    fn hears_of_a_kill(&mut self, who: Who) {
        if !self.killed.contains(&who) {
            self.killed.push(who)
        }
        self.ends |= self.killed.len() == self.programs.len() && !wrong!(TheMarkComesAfterTheKills)
    }
}
struct Line {
    /// Bare: a count of frames.
    free: u32,
    stand: Vec<Who>,
    memories: [OneMemory; 2],
}
#[derive(Clone, Copy, Debug)]
enum Want {
    AFrame(Who, Whose),
    /// The picker's.
    Dry,
    /// A program that only computes. Nobody ever has this for it.
    Nothing,
}
#[derive(Debug, PartialEq, Eq)]
enum Got {
    AFrame,
    /// There won't be one: its memory ends.
    ItEnds,
    Picks(Whose),
    /// No program is left, so nobody will ever need the picker.
    NobodyIsLeft,
}
impl Line {
    fn of(&self, whose: Whose) -> &OneMemory {
        &self.memories[whose as usize]
    }
    fn of_mut(&mut self, whose: Whose) -> &mut OneMemory {
        &mut self.memories[whose as usize]
    }
    fn is_dry(&self) -> bool {
        let somebody_ends = self.memories.iter().any(OneMemory::is_ending);
        !self.stand.is_empty() && self.free == 0 && !somebody_ends
    }
    fn is_empty(&self) -> bool {
        let mut all = self.memories.iter();
        all.all(|memory| memory.programs.is_empty())
    }
}
impl State for Line {
    type Shared = ();
    type Want = Want;
    type Got = Got;
    const NAME: &'static str = "memory, or a line that is dry";
    fn ready(&self, (): &(), want: &Want) -> bool {
        match *want {
            Want::AFrame(who, whose) => {
                let its_turn = self.stand.first() == Some(&who) && self.free > 0;
                its_turn || self.of(whose).ends && !wrong!(AnEndLeavesThemInLine)
            }
            Want::Dry => self.is_dry() || self.is_empty(),
            Want::Nothing => false,
        }
    }
    fn take(&mut self, (): &(), want: &Want) -> Got {
        match *want {
            Want::AFrame(who, whose) => {
                self.stand.retain(|other| *other != who);
                if self.of(whose).ends {
                    return Got::ItEnds;
                }
                self.free -= 1;
                self.of_mut(whose).frames += 1;
                Got::AFrame
            }
            Want::Dry if self.is_empty() => Got::NobodyIsLeft,
            Want::Dry => {
                let [bs, theirs] = &self.memories;
                let whose = if bs.frames > theirs.frames {
                    Whose::Bs
                } else {
                    Whose::Theirs
                };
                if !wrong!(TheMarkComesAfterTheKills) {
                    self.of_mut(whose).ends = true
                }
                Got::Picks(whose)
            }
            Want::Nothing => unreachable!("nobody has it"),
        }
    }
}
impl Prompt for Line {}

struct Machine<const ONE: bool> {
    line: Gate<Line, ObjectL, Loom<ONE>>,
    /// Of the memory that C and D have.
    change: Mutex<(), ChangeL, Loom<ONE>>,
    words: [Word<Loom<ONE>>; EVERYBODY],
    _clocks: Arc<World<ONE>>,
}
impl<const ONE: bool> Machine<ONE> {
    /// B, if it takes part, and C and D. The numbers are how many frames each memory has.
    fn new(bs: Option<u32>, theirs: u32) -> Arc<Self> {
        Arc::new(Machine {
            line: Gate::new(Line {
                free: 0,
                stand: Vec::new(),
                memories: [
                    bs.map_or(OneMemory::new(&[], 0), |bs| OneMemory::new(&[Who::B], bs)),
                    OneMemory::new(&[Who::C, Who::D], theirs),
                ],
            }),
            change: Mutex::new(()),
            words: [(); EVERYBODY].map(|_| Word::new(Seat::new())),
            _clocks: World::new(),
        })
    }
    fn me(&self, who: Who) -> Current<'_, Loom<ONE>> {
        // SAFETY: each thread here has its own.
        unsafe { Current::new(&self.words[who as usize]) }
    }
    fn is_killed(&self, who: Who, whose: Whose) {
        self.line.with(&mut top(), |line, _| {
            line.of_mut(whose).hears_of_a_kill(who)
        });
        self.words[who as usize].kill(&mut top())
    }
    /// The hold in which it closes. It touches nothing of its memory afterwards.
    fn closes(&self, who: Who, whose: Whose) {
        self.line.with(&mut top(), |line, _| {
            let memory = line.of_mut(whose);
            memory.programs.retain(|other| *other != who);
            memory.killed.retain(|other| *other != who);
            if memory.programs.is_empty() {
                let back = std::mem::take(&mut memory.frames);
                line.free += back
            } else {
                memory.ends |= memory.killed.len() == memory.programs.len()
            }
        })
    }
    /// The only thread that decides. It has nothing in its hands between two rounds.
    fn picks(&self) {
        loop {
            match self
                .line
                .wait_prompt(&mut top(), &self.me(Who::Picker), Want::Dry)
            {
                Got::NobodyIsLeft => return,
                Got::Picks(whose) => {
                    self.kills(whose);
                    if wrong!(TheMarkComesAfterTheKills) {
                        self.line
                            .with(&mut top(), |line, _| line.of_mut(whose).ends = true)
                    }
                }
                other @ (Got::AFrame | Got::ItEnds) => {
                    unreachable!("the picker got {other:?}")
                }
            }
        }
    }
    /// One after the other, each in a hold of its own.
    fn kills(&self, whose: Whose) {
        let next = || {
            self.line.with(&mut top(), |line, _| {
                let memory = line.of(whose);
                let mut its = memory.programs.iter();
                its.find(|who| !memory.killed.contains(who)).copied()
            })
        };
        while let Some(who) = next() {
            self.is_killed(who, whose);
            if wrong!(OnlyOneOfThemIsKilled) {
                return;
            }
        }
    }
    /// It can't do without a frame. Under a lock on a change this still builds: it hears no kill.
    fn stands_in_line<H: carrick_sync::MaySleep>(
        &self,
        at: &mut carrick_sync::At<'_, H>,
        who: Who,
        whose: Whose,
    ) -> Got {
        let want = Want::AFrame(who, whose);
        self.line
            .wait_prompt_after(at, &self.me(who), want, |line| line.stand.push(who))
    }
    /// It wants one more frame for itself, and ends.
    fn b(&self) {
        self.stands_in_line(&mut top(), Who::B, Whose::Bs);
        self.closes(Who::B, Whose::Bs)
    }
    /// It has been killed, and its last word needs a page, for which it needs the `change` first.
    fn c(&self) {
        self.change
            .with_prompt(&mut top(), &self.me(Who::C), |(), at| {
                self.stands_in_line(at, Who::C, Whose::Theirs)
            });
        self.closes(Who::C, Whose::Theirs)
    }
    /// It forks: it has the `change`, and needs a frame. Then it ends.
    fn d(&self) {
        let until = Until::default();
        let forks = self
            .change
            .with(&mut top(), &self.me(Who::D), until, |(), at| {
                self.stands_in_line(at, Who::D, Whose::Theirs)
            });
        assert!(
            matches!(forks, Ok(_) | Err(Ended::Killed(_))),
            "nothing else ends that wait"
        );
        self.closes(Who::D, Whose::Theirs)
    }
}

/// C has been killed, and D stands in line with the `change` that C needs. Their memory is all that there is, so the picker takes it. If it
/// waited for C first, that would be the circle.
fn the_circle<const ONE: bool>() {
    let it = Machine::<ONE>::new(None, 3);
    it.is_killed(Who::C, Whose::Theirs);
    let c = go!([it] it.c());
    let d = go!([it] it.d());
    it.picks();
    [c, d].into_iter().for_each(join);
    is_over(&it, 3)
}
/// The same, and B stands there too. It has the most memory, so it ends. What it had is enough for the others.
fn the_first_ends<const ONE: bool>() {
    let it = Machine::<ONE>::new(Some(3), 1);
    it.is_killed(Who::C, Whose::Theirs);
    let b = go!([it] it.b());
    let c = go!([it] it.c());
    let d = go!([it] it.d());
    it.picks();
    [b, c, d].into_iter().for_each(join);
    is_over(&it, 4)
}
/// Nobody is left, and all frames are back.
///
/// Bare: a count of frames.
fn is_over<const ONE: bool>(it: &Machine<ONE>, all: u32) {
    it.line.with(&mut top(), |line, _| {
        assert!(line.is_empty(), "a program is left");
        assert_eq!(line.stand, [], "somebody still stands in line");
        assert_eq!(line.free, all, "what is free")
    })
}
/// D stands in line, and makes a child in the same memory just as the picker ends that. The child only computes, so nobody but a kill ends it.
fn a_child_joins<const ONE: bool>() {
    let it = Machine::<ONE>::new(None, 3);
    // C has gone before, and nobody has heard of the child yet.
    it.closes(Who::C, Whose::Theirs);
    let child = go!([it] {
        let begins = it.line.with(&mut top(), |line, _| {
            let memory = line.of_mut(Whose::Theirs);
            // If its maker has closed, nobody is there to make it.
            let begins = memory.programs.contains(&Who::D)
                && (!memory.ends || wrong!(AChildJoinsWhatEnds));
            if begins {
                memory.programs.push(Who::Child)
            }
            begins
        });
        if begins {
            let me = it.me(Who::Child);
            let computes = it.line.wait(&mut top(), &me, Want::Nothing, Until::default());
            assert!(matches!(computes, Err(Ended::Killed(_))), "it only computes");
            it.closes(Who::Child, Whose::Theirs)
        }
    });
    let d = go!([it] {
        it.stands_in_line(&mut top(), Who::D, Whose::Theirs);
        it.closes(Who::D, Whose::Theirs)
    });
    it.picks();
    [child, d].into_iter().for_each(join);
    is_over(&it, 3)
}

// ---- the gap ------------------------------------------------------------------------------------

/// The threads of a process that haven't retired.
struct Members {
    /// Bare: a count of threads.
    stay: u32,
}
#[derive(Clone, Copy, Debug)]
struct Closed;
impl State for Members {
    type Shared = ();
    type Want = Closed;
    type Got = ();
    const NAME: &'static str = "a process that closes";
    fn ready(&self, (): &(), _: &Closed) -> bool {
        self.stay == 0
    }
    fn take(&mut self, (): &(), _: &Closed) {}
}
impl Prompt for Members {}

/// All that a thread leaves behind.
struct Remains<const ONE: bool> {
    /// It goes in the hold in which the thread retires. With it, `carrick-mem` notes that this CPU gives something: its `gives_soon`. The
    /// code will call that itself.
    says_so: Bytes<Loom<ONE>>,
    /// This stands for its stack. It goes once nobody runs on it.
    stack: Frame<ONE>,
}
/// Two threads of a process end, each on a CPU of its own, and whoever hears that it has closed wants the frames of both stacks. Nothing
/// else is free. It gets both, and never hears that there is no memory.
fn a_stack_after_the_close<const ONE: bool>() {
    let (world, mut all) = with_free::<ONE>(0);
    let stacks = [all.pop(), all.pop()].map(|frame| frame.expect("somebody has them all"));
    drop(all.pop());
    let threads = stacks.map(|stack| Remains::<ONE> {
        says_so: Bytes::new(&mut top(), &[0; 64]).expect("a frame to cut"),
        stack,
    });
    // The heap may have had a piece already.
    all.extend(std::iter::from_fn(take::<ONE>));
    let process = Arc::new(Gate::<Members, ObjectL, Loom<ONE>>::new(Members {
        stay: 2,
    }));
    for Remains { says_so, stack } in threads {
        let process = process.clone();
        beside::<ONE>(move || {
            let later = process.with(&mut top(), |members, _| {
                members.stay -= 1;
                let says_it_later = members.stay > 0 && wrong!(OnlyTheLastOneSaysThatItGives);
                says_it_later.then_some(says_so)
            });
            if wrong!(ADrainBeforeTheStack) {
                drain_here::<Loom<ONE>>(&mut top().lend())
            }
            drop((later, stack));
            drain_here::<Loom<ONE>>(&mut top().lend())
        })
    }
    process.wait_prompt(&mut top(), &world.me(0), Closed);
    let both = [(); 2].map(|_| take::<ONE>());
    let had = both.iter().flatten().count();
    assert_eq!(had, 2, "no memory, and a stack was on its way back");
    drop(both);
    over(all)
}
