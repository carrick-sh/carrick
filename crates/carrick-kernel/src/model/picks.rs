//! One place picks who ends when memory runs out (#4980). These scenarios came before the code: they say whether its plan can stand.
//!
//! **The circle.** B and D stand in line for memory. C is D's partner: they have one memory, and D has its `change` just now, because it
//! forks. Somebody has killed C, whose last word needs that `change` too, and there it hears no kill. If the picker waited for each
//! program that ends, it would wait for C, C for D, D for B, and B for the picker. So it waits only for a memory that ends as a whole.
//!
//! The line here is a sketch with only what these two need. The gate, the lock on `change` and the threads' words are the kernel's own.
//! These are its rules:
//!
//! 1. The picker waits in one place, for a line that is *dry*: somebody stands there, no frame is free or on its way,
//!    and no memory is ending.
//! 2. It chooses and marks the memory in one hold, before the first kill. Whoever comes to the line for that memory after this leaves it at once.
//!    A program that makes children faster than the picker kills them would keep it busy for ever otherwise.
//! 3. Then it goes over all programs of that memory, one after the other, and tells each that the memory ends. Whoever stands in line hears that,
//!    also for its last word, and also if it was killed long ago. A child that joins such a memory never begins.
//! 4. Somebody may have killed each program of a memory already. Nobody marks it for that: whoever kills can't go over other programs, so one that
//!    stands behind another in line for its last word would never hear of the mark. But if the line is dry, the picker takes such a memory
//!    before any other. So nobody ends who would go on.
//! 5. The hold in which the last program of a memory closes says that what it had is on its way. The frames come in a later hold: in the
//!    kernel they go through a CPU's list. Whoever is first in line stood there before, so nobody but the close can tell it.
//! 6. Whoever needs no page any more leaves the line. For that, whoever kills a thread tells the line in the same step. A thread that is killed alone needs one only for its last word: its partner may sleep
//!    on that.
//! 7. If no program is left and nothing is on its way, a wish of the kernel's own hears that there is no memory.
//!
//! No wait here is ended by a kill while its thread has a `change`. The line knows who has been killed and who has been told, and lets them out.
//! For that it must let somebody leave from the middle, and the kernel's line can't do that yet.
//!
//! **The gap.** A process has closed, and the stack of its last thread isn't on its CPU's list yet. Another thread of it may even be
//! further behind, on another CPU. Whoever hears that the process has closed, and then stands in line, must wait for both. This runs
//! `carrick-mem`'s own frames and its own bits that say who gives. A thread here is only what its end does: it says that it goes, and later
//! somebody buries what was its stack.
//!
//! **What this leaves out.** Each program of the circle has one thread, so no sibling stands in line too. There are two memories at most. No page is
//! there that nobody has used, and no CPU has a small stock. How the picker chooses is only "the largest". Loom switches threads by force
//! twice at most, and once where three programs take part.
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
    whoever_is_first_in_line_ends = the_first_ends::<SHIPS>, Some(1), Some(1);
    another_memory_ends_meanwhile = another_ends::<SHIPS>, Some(2), Some(2);
    whoever_needs_no_page_leaves = nobody_needs_it::<SHIPS>, Some(2), Some(2);
    whoever_is_killed_in_line_leaves = killed_in_line::<SHIPS>, Some(2), Some(2);
    whoever_is_killed_behind_another_leaves = killed_behind::<SHIPS>, Some(1), Some(1);
    nobody_is_left_to_pick = nobody_is_left::<SHIPS>, Some(2), Some(2);
    a_memory_whose_programs_were_all_killed = all_were_killed::<SHIPS>, Some(1), Some(1);
    whoever_changes_the_memory_ends = the_circle::<SHIPS>, Some(2), Some(2);
    a_child_joins_a_memory_that_ends = a_child_joins::<SHIPS>, Some(2), Some(2);
    a_stack_after_the_close = a_stack_after_the_close::<SHIPS>, Some(2), Some(2);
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
    /// A thread of the kernel's own. It belongs to no program.
    Kernel,
}
const EVERYBODY: usize = 6;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Whose {
    Bs,
    /// C's and D's.
    Theirs,
}
/// What the page is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Need {
    /// Nobody needs it once the thread is killed.
    Itself,
    /// A partner may sleep on it.
    LastWord,
}
struct OneMemory {
    /// Those that haven't closed.
    programs: Vec<Who>,
    /// Those of them that have to go.
    killed: Vec<Who>,
    /// Those of them that have heard that the memory ends.
    told: Vec<Who>,
    /// Bare: a count of frames.
    frames: u32,
    /// All of its programs end, and so do those that join it. Only the picker says so.
    ends: bool,
}
impl OneMemory {
    fn new(programs: &[Who], frames: u32) -> OneMemory {
        OneMemory {
            programs: programs.to_vec(),
            killed: Vec::new(),
            told: Vec::new(),
            frames,
            ends: false,
        }
    }
    fn is_ending(&self) -> bool {
        let as_a_whole = self.ends && !self.programs.is_empty();
        as_a_whole || wrong!(ThePickerWaitsForAnyEnd) && !self.killed.is_empty()
    }
    fn all_were_killed(&self) -> bool {
        !self.programs.is_empty() && self.killed.len() == self.programs.len()
    }
    fn hears_of_a_kill(&mut self, who: Who) {
        if !self.killed.contains(&who) {
            self.killed.push(who)
        }
        self.ends |= wrong!(TheLastKillMarksToo) && self.all_were_killed()
    }
}
struct Line {
    /// Bare: a count of frames.
    free: u32,
    /// Bare: a count of frames. Somebody has closed, and they aren't free yet.
    on_their_way: u32,
    stand: Vec<Who>,
    memories: [OneMemory; 2],
    /// Those that the picker has chosen, one after the other.
    picked: Vec<Whose>,
}
#[derive(Clone, Copy, Debug)]
enum Want {
    AFrame(Who, Whose, Need),
    ForTheKernel,
    /// The picker's.
    Dry,
    /// For a scenario that goes on once so many stand in line.
    SoMany(usize),
    /// A program that only computes. Nobody ever has this for it.
    Nothing,
}
#[derive(Debug, PartialEq, Eq)]
enum Got {
    AFrame,
    /// There won't be one: its memory ends.
    ItEnds,
    /// It has been killed, and nobody else needs that page.
    NotNeeded,
    /// Nobody is left who could give any. Only the kernel hears this.
    NoMemory,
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
        let mut all = self.memories.iter();
        let somebody_ends = all.any(OneMemory::is_ending) && !wrong!(ThePickerKnowsOnlyItsOwn);
        !self.stand.is_empty() && !self.has_or_gets_any() && !somebody_ends
    }
    fn has_or_gets_any(&self) -> bool {
        self.free > 0 || self.on_their_way > 0 && !wrong!(ACloseForgetsWhatComes)
    }
    fn is_first(&self, who: Who) -> bool {
        self.stand.first() == Some(&who)
    }
    fn needs_none_any_more(&self, who: Who, whose: Whose, need: Need) -> bool {
        let needs_none = match need {
            Need::Itself => !wrong!(WhoeverNeedsNoPageStays),
            Need::LastWord => wrong!(ALastWordIsLost),
        };
        needs_none && self.of(whose).killed.contains(&who)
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
            Want::AFrame(who, whose, need) => {
                let is_first = self.is_first(who);
                let hears_of_the_end =
                    self.of(whose).told.contains(&who) && !wrong!(AnEndLeavesThemInLine);
                let wants_to_leave = hears_of_the_end || self.needs_none_any_more(who, whose, need);
                is_first && self.free > 0
                    || wants_to_leave && (is_first || !wrong!(OnlyTheFirstMayLeave))
            }
            Want::ForTheKernel => {
                let nobody_gives = self.is_empty() && !self.has_or_gets_any();
                self.is_first(Who::Kernel) && self.free > 0
                    || nobody_gives && !wrong!(TheKernelWaitsForNobody)
            }
            Want::Dry => self.is_dry() || self.is_empty(),
            Want::SoMany(n) => self.stand.len() == n,
            Want::Nothing => false,
        }
    }
    fn take(&mut self, (): &(), want: &Want) -> Got {
        match *want {
            Want::AFrame(who, whose, need) => {
                self.stand.retain(|other| *other != who);
                if self.of(whose).told.contains(&who) {
                    return Got::ItEnds;
                }
                if self.needs_none_any_more(who, whose, need) {
                    return Got::NotNeeded;
                }
                self.free -= 1;
                self.of_mut(whose).frames += 1;
                Got::AFrame
            }
            Want::ForTheKernel => {
                self.stand.retain(|other| *other != Who::Kernel);
                if self.free == 0 {
                    return Got::NoMemory;
                }
                self.free -= 1;
                Got::AFrame
            }
            Want::Dry if self.is_empty() => Got::NobodyIsLeft,
            Want::Dry => {
                let mut all = self.memories.iter();
                assert!(
                    !all.any(|it| it.ends && !it.programs.is_empty()),
                    "it picks although a memory is ending"
                );
                let [bs, theirs] = &self.memories;
                let goes_anyway = |memory: &OneMemory| {
                    memory.all_were_killed() && !wrong!(ThePickerPassesOverWhoGoesAnyway)
                };
                let whose = if goes_anyway(bs) {
                    Whose::Bs
                } else if goes_anyway(theirs) {
                    Whose::Theirs
                } else if bs.frames > theirs.frames {
                    Whose::Bs
                } else {
                    Whose::Theirs
                };
                if !wrong!(TheMarkComesAfterTheKills) {
                    self.of_mut(whose).ends = true
                }
                self.picked.push(whose);
                Got::Picks(whose)
            }
            Want::SoMany(_) => Got::NotNeeded,
            Want::Nothing => unreachable!("nobody has it"),
        }
    }
}
impl Prompt for Line {}

struct Machine<const SHIPS: bool> {
    line: Gate<Line, ObjectL, Loom<SHIPS>>,
    /// Of the memory that C and D have.
    change: Mutex<(), ChangeL, Loom<SHIPS>>,
    words: [Word<Loom<SHIPS>>; EVERYBODY],
    _clocks: Arc<World<SHIPS>>,
}
impl<const SHIPS: bool> Machine<SHIPS> {
    /// B, if it takes part, and C and D. The numbers are how many frames each memory has.
    fn new(bs: Option<u32>, theirs: u32) -> Arc<Self> {
        Arc::new(Machine {
            line: Gate::new(Line {
                free: 0,
                on_their_way: 0,
                stand: Vec::new(),
                picked: Vec::new(),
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
    fn me(&self, who: Who) -> Current<'_, Loom<SHIPS>> {
        // SAFETY: each thread here has its own.
        unsafe { Current::new(&self.words[who as usize]) }
    }
    fn is_killed(&self, who: Who, whose: Whose) {
        self.line.with(&mut top(), |line, _| {
            let is_forgotten = wrong!(AKillForgetsTheLine) && line.stand.contains(&who);
            if !is_forgotten {
                line.of_mut(whose).hears_of_a_kill(who)
            }
        });
        self.words[who as usize].kill(&mut top())
    }
    /// The hold in which it closes. It touches nothing of its memory afterwards. If it was the last one, the frames come in another hold.
    fn closes(&self, who: Who, whose: Whose) {
        let back = self.line.with(&mut top(), |line, _| {
            let memory = line.of_mut(whose);
            memory.programs.retain(|other| *other != who);
            memory.killed.retain(|other| *other != who);
            memory.told.retain(|other| *other != who);
            if memory.programs.is_empty() {
                let back = std::mem::take(&mut memory.frames);
                line.on_their_way += back;
                back
            } else {
                0
            }
        });
        if back > 0 {
            self.line.with(&mut top(), |line, _| {
                line.on_their_way -= back;
                line.free += back
            })
        }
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
                    self.tells(whose);
                    if wrong!(TheMarkComesAfterTheKills) {
                        self.line
                            .with(&mut top(), |line, _| line.of_mut(whose).ends = true)
                    }
                }
                other @ (Got::AFrame | Got::ItEnds | Got::NotNeeded | Got::NoMemory) => {
                    unreachable!("the picker got {other:?}")
                }
            }
        }
    }
    /// Two in a hold, and then it lets others in. They hear that their memory ends also if they were killed long ago.
    fn tells(&self, whose: Whose) {
        let next = || {
            self.line.with(&mut top(), |line, _| {
                let memory = line.of_mut(whose);
                let mut next = memory.programs.clone();
                next.retain(|who| !memory.told.contains(who));
                next.truncate(if wrong!(OnlyOneOfThemIsKilled) { 1 } else { 2 });
                memory.told.extend(&next);
                let is_last = next.is_empty();
                next.retain(|who| !memory.killed.contains(who));
                next.iter().for_each(|who| memory.hears_of_a_kill(*who));
                (next, is_last)
            })
        };
        loop {
            let (alive, is_last) = next();
            for who in alive {
                self.words[who as usize].kill(&mut top())
            }
            if is_last || wrong!(OnlyOneOfThemIsKilled) {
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
        need: Need,
    ) -> Got {
        let want = Want::AFrame(who, whose, need);
        self.line
            .wait_prompt_after(at, &self.me(who), want, |line| {
                line.stand.push(who);
                // It comes after the mark, and sees it.
                let memory = line.of_mut(whose);
                if memory.ends && !memory.told.contains(&who) {
                    memory.told.push(who)
                }
            })
    }
    /// It wants one more frame for itself, and ends.
    fn b(&self) {
        self.stands_in_line(&mut top(), Who::B, Whose::Bs, Need::Itself);
        self.closes(Who::B, Whose::Bs)
    }
    /// It has been killed, and its last word needs a page, for which it needs the `change` first.
    fn c(&self) {
        let word = self
            .change
            .with_prompt(&mut top(), &self.me(Who::C), |(), at| {
                self.stands_in_line(at, Who::C, Whose::Theirs, Need::LastWord)
            });
        assert_ne!(
            word,
            Got::NotNeeded,
            "its last word is lost, and its partner goes on"
        );
        self.closes(Who::C, Whose::Theirs)
    }
    /// It only computes, until somebody kills it.
    fn computes(&self, who: Who, whose: Whose) {
        let until = Until::default();
        let computes = (self.line).wait(&mut top(), &self.me(who), Want::Nothing, until);
        assert!(
            matches!(computes, Err(Ended::Killed(_))),
            "it only computes"
        );
        self.closes(who, whose)
    }
    /// It forks: it has the `change`, and needs a frame. Then it ends. `None` if a kill came before it had the `change`.
    fn d(&self) -> Option<Got> {
        let until = Until::default();
        let forks = self
            .change
            .with(&mut top(), &self.me(Who::D), until, |(), at| {
                self.stands_in_line(at, Who::D, Whose::Theirs, Need::Itself)
            });
        self.closes(Who::D, Whose::Theirs);
        match forks {
            Ok(got) => Some(got),
            Err(Ended::Killed(_)) => None,
            Err(other) => panic!("nothing else ends that wait: {other:?}"),
        }
    }
}

/// C has been killed, and D stands in line with the `change` that C needs. Their memory is all that there is, so the picker takes it. If it
/// waited for C first, that would be the circle.
fn the_circle<const SHIPS: bool>() {
    let it = Machine::<SHIPS>::new(None, 3);
    it.is_killed(Who::C, Whose::Theirs);
    let c = go!([it] it.c());
    let d = go!([it] {
        let forks = it.d();
        assert!(matches!(forks, None | Some(Got::ItEnds)), "there is no frame for it: {forks:?}")
    });
    it.picks();
    [c, d].into_iter().for_each(join);
    is_over(&it, 3, &[Whose::Theirs])
}
/// The same, and B stands there too. It has the most memory, so it ends. What it had is enough for the others.
fn the_first_ends<const SHIPS: bool>() {
    let it = Machine::<SHIPS>::new(Some(3), 1);
    it.is_killed(Who::C, Whose::Theirs);
    let b = go!([it] it.b());
    let c = go!([it] it.c());
    let d = go!([it] {
        let forks = it.d();
        assert_eq!(forks, Some(Got::AFrame), "what B had is enough, and somebody else ends too")
    });
    it.picks();
    [b, c, d].into_iter().for_each(join);
    is_over(&it, 4, &[Whose::Bs])
}
/// D stands in line, and somebody kills B meanwhile, whom the picker wouldn't choose. Whichever is first, only one of the two has to go.
fn another_ends<const SHIPS: bool>() {
    let it = Machine::<SHIPS>::new(Some(1), 3);
    it.closes(Who::C, Whose::Theirs);
    let b = go!([it] it.computes(Who::B, Whose::Bs));
    let d = go!([it] {
        let got = it.stands_in_line(&mut top(), Who::D, Whose::Theirs, Need::Itself);
        let is_picked = (it.line).with(&mut top(), |line, _| line.picked.contains(&Whose::Theirs));
        // What B had may come between the mark and the word that its memory ends. Then it gets that one frame.
        assert!(is_picked || got == Got::AFrame, "D ends, and nobody has picked it");
        it.closes(Who::D, Whose::Theirs)
    });
    let picker = go!([it] it.picks());
    it.is_killed(Who::B, Whose::Bs);
    [b, d, picker].into_iter().for_each(join);
    let picked = it.line.with(&mut top(), |line, _| line.picked.clone());
    assert!(picked.len() <= 1, "it picks again: {picked:?}");
    is_over(&it, 4, &picked)
}
/// B stands in line, and C behind it for its last word: somebody has killed C. Then somebody kills D too, which has the same memory. Nobody of
/// that memory goes on, so it ends, though B has more. And C has to hear of that behind B.
fn all_were_killed<const SHIPS: bool>() {
    let it = Machine::<SHIPS>::new(Some(3), 1);
    it.is_killed(Who::C, Whose::Theirs);
    let so_many_stand = |n| {
        let me = it.me(Who::Kernel);
        it.line.wait_prompt(&mut top(), &me, Want::SoMany(n));
    };
    let b = go!([it] {
        let got = it.stands_in_line(&mut top(), Who::B, Whose::Bs, Need::Itself);
        assert_eq!(got, Got::AFrame, "B ends, and another memory goes anyway");
        it.closes(Who::B, Whose::Bs)
    });
    so_many_stand(1);
    let c = go!([it] it.c());
    so_many_stand(2);
    let d = go!([it] it.computes(Who::D, Whose::Theirs));
    it.is_killed(Who::D, Whose::Theirs);
    it.picks();
    [b, c, d].into_iter().for_each(join);
    is_over(&it, 4, &[Whose::Theirs])
}
/// Somebody has killed C alone, and it asks for a page of its own all the same. Its partner goes on, so nothing is marked. It leaves the
/// line, and nobody ends for that page.
fn nobody_needs_it<const SHIPS: bool>() {
    let it = Machine::<SHIPS>::new(Some(3), 1);
    it.is_killed(Who::C, Whose::Theirs);
    let b = go!([it] it.computes(Who::B, Whose::Bs));
    let picker = go!([it] it.picks());
    it.stands_in_line(&mut top(), Who::C, Whose::Theirs, Need::Itself);
    let picked = it.line.with(&mut top(), |line, _| line.picked.clone());
    assert_eq!(picked, [], "somebody ends for a page that nobody needs");
    it.closes(Who::C, Whose::Theirs);
    it.closes(Who::D, Whose::Theirs);
    it.is_killed(Who::B, Whose::Bs);
    [b, picker].into_iter().for_each(join);
    is_over(&it, 4, &[])
}
/// The same, but the kill comes before C stands in line or while it does. The picker begins only then, so no time decides who has to end.
fn killed_in_line<const SHIPS: bool>() {
    let it = Machine::<SHIPS>::new(Some(3), 1);
    let b = go!([it] it.computes(Who::B, Whose::Bs));
    let c = go!([it] {
        let got = it.stands_in_line(&mut top(), Who::C, Whose::Theirs, Need::Itself);
        assert_eq!(got, Got::NotNeeded, "the line hears nothing of the kill");
        it.closes(Who::C, Whose::Theirs);
        it.closes(Who::D, Whose::Theirs);
        it.is_killed(Who::B, Whose::Bs)
    });
    it.is_killed(Who::C, Whose::Theirs);
    it.picks();
    [b, c].into_iter().for_each(join);
    is_over(&it, 4, &[])
}
/// D stands in line too, and needs its page. So B ends for D, and C leaves without a page, also from behind D.
fn killed_behind<const SHIPS: bool>() {
    let it = Machine::<SHIPS>::new(Some(3), 1);
    let b = go!([it] it.computes(Who::B, Whose::Bs));
    let d = go!([it] {
        let got = it.stands_in_line(&mut top(), Who::D, Whose::Theirs, Need::Itself);
        assert_eq!(got, Got::AFrame, "D goes on");
        it.closes(Who::D, Whose::Theirs)
    });
    let c = go!([it] {
        let got = it.stands_in_line(&mut top(), Who::C, Whose::Theirs, Need::Itself);
        assert_ne!(got, Got::AFrame, "the line hears nothing of the kill");
        it.closes(Who::C, Whose::Theirs)
    });
    it.is_killed(Who::C, Whose::Theirs);
    it.picks();
    [b, c, d].into_iter().for_each(join);
    is_over(&it, 4, &[Whose::Bs])
}
/// The kernel wants two frames, and B has one. B goes for the first. For the second nobody is left.
fn nobody_is_left<const SHIPS: bool>() {
    let it = Machine::<SHIPS>::new(Some(1), 0);
    it.closes(Who::C, Whose::Theirs);
    it.closes(Who::D, Whose::Theirs);
    let b = go!([it] it.computes(Who::B, Whose::Bs));
    let picker = go!([it] it.picks());
    let me = it.me(Who::Kernel);
    let [first, second] = [(); 2].map(|_| {
        let stands = |line: &mut Line| line.stand.push(Who::Kernel);
        it.line
            .wait_prompt_after(&mut top(), &me, Want::ForTheKernel, stands)
    });
    assert_eq!(first, Got::AFrame, "what B had was on its way");
    assert_eq!(second, Got::NoMemory, "nobody has any");
    [b, picker].into_iter().for_each(join);
    is_over(&it, 0, &[Whose::Bs])
}
/// Nobody is left, all frames are back, and the picker has chosen these and nobody else.
///
/// Bare: a count of frames.
fn is_over<const SHIPS: bool>(it: &Machine<SHIPS>, all: u32, picked: &[Whose]) {
    it.line.with(&mut top(), |line, _| {
        assert!(line.is_empty(), "a program is left");
        assert_eq!(line.stand, [], "somebody still stands in line");
        assert_eq!((line.free, line.on_their_way), (all, 0), "what is free");
        assert_eq!(line.picked, picked, "who had to end")
    })
}
/// D stands in line, and makes a child in the same memory just as the picker ends that. The child only computes, so nobody but a kill ends it.
fn a_child_joins<const SHIPS: bool>() {
    let it = Machine::<SHIPS>::new(None, 3);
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
            it.computes(Who::Child, Whose::Theirs)
        }
    });
    let d = go!([it] {
        it.stands_in_line(&mut top(), Who::D, Whose::Theirs, Need::Itself);
        it.closes(Who::D, Whose::Theirs)
    });
    it.picks();
    [child, d].into_iter().for_each(join);
    is_over(&it, 3, &[Whose::Theirs])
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
struct Remains<const SHIPS: bool> {
    /// It goes in the hold in which the thread retires. With it, `carrick-mem` notes that this CPU gives something: its `gives_soon`. The
    /// code will call that itself.
    says_so: Bytes<Loom<SHIPS>>,
    /// This stands for its stack. It goes once nobody runs on it.
    stack: Frame<SHIPS>,
}
/// Two threads of a process end, each on a CPU of its own, and whoever hears that it has closed wants the frames of both stacks. Nothing
/// else is free. It gets both, and never hears that there is no memory.
fn a_stack_after_the_close<const SHIPS: bool>() {
    let (world, mut all) = with_free::<SHIPS>(0);
    let stacks = [all.pop(), all.pop()].map(|frame| frame.expect("somebody has them all"));
    drop(all.pop());
    let threads = stacks.map(|stack| Remains::<SHIPS> {
        says_so: Bytes::new(&mut top(), &[0; 64]).expect("a frame to cut"),
        stack,
    });
    // The heap may have had a piece already.
    all.extend(std::iter::from_fn(take::<SHIPS>));
    let process = Arc::new(Gate::<Members, ObjectL, Loom<SHIPS>>::new(Members {
        stay: 2,
    }));
    for Remains { says_so, stack } in threads {
        let process = process.clone();
        beside::<SHIPS>(move || {
            let later = process.with(&mut top(), |members, _| {
                members.stay -= 1;
                let says_it_later = members.stay > 0 && wrong!(OnlyTheLastOneSaysThatItGives);
                says_it_later.then_some(says_so)
            });
            if wrong!(ADrainBeforeTheStack) {
                drain_here::<Loom<SHIPS>>(&mut top().lend())
            }
            drop((later, stack));
            drain_here::<Loom<SHIPS>>(&mut top().lend())
        })
    }
    process.wait_prompt(&mut top(), &world.me(0), Closed);
    let both = [(); 2].map(|_| take::<SHIPS>());
    let had = both.iter().flatten().count();
    assert_eq!(had, 2, "no memory, and a stack was on its way back");
    drop(both);
    over(all)
}
