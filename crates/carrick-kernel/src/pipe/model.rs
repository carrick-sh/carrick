//! The protocol of `pipe.rs` as a model: a pipe of 2 pages with 4 bytes each, and every order in which a few programs
//! can use it.
//!
//! One step is one lock hold, or one copy. What happens inside a hold nobody sees, so this needs no model of memory,
//! and a search through all states is complete. (The gates themselves have their models in `carrick-sync`, under loom.)
//!
//! **What must hold:** each end that programs can come to here is one that they can come to with [`Shape::Whole`].
//! There a turn is one step, as if copying took no time. That is what Linux promises, and what the records say.
//! [`Shape::HandedOver`] is what this pipe did first, and the review of #4697 found two mistakes in it. The model has
//! to find them too.
extern crate std;
use std::{
    collections::BTreeSet,
    string::{String, ToString},
    vec,
    vec::Vec,
};

const PAGE: usize = 4;
const PAGES: usize = 2;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Shape {
    /// Whoever has a turn does all of it, and nobody comes in between.
    Whole,
    /// Ours. One program at a time has the pipe's turn, reader or writer. A turn has many steps, and meanwhile the
    /// others come, sleep, wake, or die.
    OneTurn,
    /// Readers have a turn, and writers have another. So a page can be read empty while somebody copies behind its
    /// bytes.
    TwoTurns,
    /// Ours, but nobody hears of what a write has put there before it failed.
    FailsInSilence,
    /// Ours, but a write that goes on after a breath looks before it lines up, like a new one.
    LooksAfterABreath,
    /// A free page is given to whoever sleeps, and is filled without a turn. A read that mustn't wait doesn't wait for
    /// a turn either.
    HandedOver,
    /// Ours, but whoever polls sleeps in the line, like a reader or a writer.
    PollsInLine,
    /// Ours, but whoever empties the pipe into a file keeps the file's turn while it sleeps.
    SleepsWithTheFile,
    /// Ours, but whoever empties the pipe into a file asks for the file's turn before it has seen that there is something.
    AsksTheFileFirst,
    /// Ours, but it keeps its place in the line of readers while it waits for the file's turn.
    WaitsForTheFileInLine,
    /// Ours, but what goes into a file has left the pipe before the file has room for it.
    LeavesTooEarly,
    /// Ours, but whoever has filled pages and finds no room for them forgets them, and goes on behind them in its file.
    ForgetsItsPages,
}
/// One call. `waits` is false with `O_NONBLOCK`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Does {
    /// Only so many bytes of its buffer are `good`, and then comes a hole.
    Write {
        n: usize,
        good: usize,
        waits: bool,
    },
    Read {
        most: usize,
        waits: bool,
    },
    /// Until there is something for this side, or nobody has the other side any more. Without `asks`, only until that.
    Poll {
        side: usize,
        asks: bool,
    },
    /// From a file with `n` bytes into the pipe, in pages of its own. It fills them before it takes a turn.
    FromAFile {
        n: usize,
        waits: bool,
    },
    /// From the pipe into the one file that all share here, in the file's turn and the pipe's.
    IntoTheFile {
        most: usize,
        waits: bool,
    },
    /// Something else writes to that file, and it takes a while.
    WriteTheFile {
        n: usize,
    },
}
use Does::{FromAFile, IntoTheFile, Poll, Read, Write, WriteTheFile};
fn write(n: usize) -> Does {
    let (good, waits) = (n, true);
    Write { n, good, waits }
}
fn read(most: usize) -> Does {
    Read { most, waits: true }
}
/// What a poll says: the sum of these.
const THERE: usize = 1;
const GONE: usize = 2;
fn poll(side: usize) -> Does {
    Poll { side, asks: true }
}
fn poll_for_the_end(side: usize) -> Does {
    Poll { side, asks: false }
}
impl Does {
    fn now(mut self) -> Does {
        match &mut self {
            Write { waits, .. }
            | Read { waits, .. }
            | FromAFile { waits, .. }
            | IntoTheFile { waits, .. } => *waits = false,
            Poll { .. } | WriteTheFile { .. } => panic!("the model has none of these"),
        }
        self
    }
    fn side(self) -> usize {
        match self {
            Write { .. } | FromAFile { .. } => WRITERS,
            Read { .. } | IntoTheFile { .. } => READERS,
            Poll { side, .. } => side,
            WriteTheFile { .. } => NEITHER,
        }
    }
}
const WRITERS: usize = 0;
const READERS: usize = 1;
/// Whoever has nothing to do with the pipe.
const NEITHER: usize = 2;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum No {
    Again,
    Fault,
    NobodyReads,
    /// The file can't get longer.
    TheTreeIsFull,
}
/// How many bytes, and why no more. Both, because some may have gone when nobody reads any more, and the caller has to hear of that.
type Said = (usize, Result<(), No>);

/// Where a call is.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Step {
    /// It wants its side's turn.
    Begins,
    /// It has the turn, and looks.
    Looks,
    /// It copies so many bytes, a writer into a new page or behind the last one.
    Copies { n: usize, new: bool },
    /// It wants to come to the front of its line.
    Lines,
    /// It is at the front, and sleeps until there is something.
    Sleeps,
    /// Only in the old shape: it has been given a page.
    Given,
    /// It has no turn, and fills as many pages from its file as there was room for.
    Fills { room: usize },
}
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Debug)]
struct Program {
    /// Which ends it has.
    ends: [bool; 2],
    todo: Vec<Does>,
    step: Step,
    /// Of this call: bytes, and pages that it has emptied.
    done: usize,
    emptied: usize,
    /// It has copied something in this turn. A writer asks only at the beginning of a turn whether anybody reads.
    copied: bool,
    /// It has the front of its line.
    front: bool,
    /// It has left its line in the middle of its write, to let others have its CPU. The model does so once at most.
    breathed: bool,
    said: Vec<Said>,
    /// Whose bytes it has read, in their order.
    got: String,
    /// Pages that it has filled and not handed over, and where in its file it goes on.
    filled: usize,
    place: usize,
    dead: bool,
}
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Debug)]
struct Page {
    bytes: String,
    /// So many have been put there, also those that have been read since.
    end: usize,
    grows: bool,
}
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Debug)]
struct Pipe {
    pages: Vec<Page>,
    free: usize,
    /// With one turn, only the first is used.
    turn: [Option<usize>; 2],
    /// What a sleeper sees: is there room for writers, and are there bytes for readers? It's set as a turn ends.
    there: [bool; 2],
    programs: Vec<Program>,
    /// Whoever is done closes its ends. Otherwise somebody else has them too, and does nothing.
    closes: bool,
    /// In the old shape: the writers that sleep, longest first.
    asleep: Vec<usize>,
    /// Somebody kills this one at any time, or never.
    may_kill: Option<usize>,
    file: TheFile,
}
/// The file into which the pipe is emptied.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Debug)]
struct TheFile {
    turn: Option<usize>,
    bytes: String,
    /// So many more may come.
    room: usize,
}
/// What programs can tell of an end: what each has heard and read, who sleeps for ever, and what is left in the pipe and in the file.
type End = (Vec<(Vec<Said>, String, &'static str)>, [String; 2]);

impl Pipe {
    fn new(before: usize, programs: &[&[Does]]) -> Pipe {
        let mut pages = vec![];
        let mut left = before;
        while left > 0 {
            let end = left.min(PAGE);
            let bytes = "-".repeat(end);
            let grows = false;
            pages.push(Page { bytes, end, grows });
            left -= end
        }
        let programs = programs.iter().map(|todo| Program {
            ends: [WRITERS, READERS].map(|side| todo.iter().any(|does| does.side() == side)),
            todo: todo.to_vec(),
            step: Step::Begins,
            done: 0,
            emptied: 0,
            copied: false,
            front: false,
            breathed: false,
            said: vec![],
            got: String::new(),
            filled: 0,
            place: 0,
            dead: false,
        });
        Pipe {
            there: [pages.len() < PAGES, !pages.is_empty()],
            free: PAGES - pages.len(),
            pages,
            turn: [None; 2],
            programs: programs.collect(),
            closes: false,
            asleep: vec![],
            may_kill: None,
            file: TheFile {
                turn: None,
                bytes: String::new(),
                room: usize::MAX,
            },
        }
    }
    fn file_has_room(mut self, room: usize) -> Pipe {
        self.file.room = room;
        self
    }
    fn closes(mut self) -> Pipe {
        self.closes = true;
        self
    }
    fn kills(mut self, who: usize) -> Pipe {
        self.may_kill = Some(who);
        self
    }

    fn gone(&self, side: usize) -> bool {
        let has = |p: &Program| p.ends[side] && !p.dead && !p.todo.is_empty();
        self.closes && !self.programs.iter().any(has)
    }
    fn fits(&self, n: usize) -> bool {
        self.pages.last().is_some_and(|last| last.end + n <= PAGE)
    }
    fn readable(&self) -> bool {
        self.pages
            .first()
            .is_some_and(|page| !page.bytes.is_empty())
    }
    /// The pipe's, and the file's with it.
    fn gives_back_the_turn(&mut self, who: usize) {
        self.file.turn = self.file.turn.filter(|&other| other != who);
        self.programs[who].copied = false;
        if self.turn.contains(&Some(who)) {
            self.turn = self.turn.map(|turn| turn.filter(|&other| other != who));
            self.there = [self.free > 0, self.readable()]
        }
    }
    /// A call ends.
    fn ends(&mut self, who: usize, what: Result<(), No>) {
        self.free += std::mem::take(&mut self.programs[who].emptied);
        self.gives_back_the_turn(who);
        let program = &mut self.programs[who];
        let done = program.done;
        program.said.push((done, what));
        program.todo.remove(0);
        (program.step, program.done, program.emptied, program.front) = (Step::Begins, 0, 0, false);
        (program.filled, program.place) = (0, 0)
    }
    fn found_nothing(&mut self, who: usize, waits: bool) {
        if !waits {
            return self.ends(who, Err(No::Again));
        }
        self.gives_back_the_turn(who);
        let program = &mut self.programs[who];
        program.step = if program.front {
            Step::Sleeps
        } else {
            Step::Lines
        }
    }
    /// In the old shape, whoever frees a page gives it away in the same hold.
    fn hand_over(&mut self, shape: Shape) {
        while shape == Shape::HandedOver && self.free > 0 && !self.asleep.is_empty() {
            let who = self.asleep.remove(0);
            self.free -= 1;
            self.programs[who].step = Step::Given
        }
    }

    /// What a sleeper of each side goes by. Linux's go by the pipe itself. If they went by our signal, a signal that never comes would
    /// look right.
    fn sees(&self, shape: Shape) -> [bool; 2] {
        match shape {
            Shape::Whole | Shape::TwoTurns | Shape::HandedOver => [self.free > 0, self.readable()],
            Shape::OneTurn
            | Shape::FailsInSilence
            | Shape::LooksAfterABreath
            | Shape::PollsInLine
            | Shape::SleepsWithTheFile
            | Shape::AsksTheFileFirst
            | Shape::WaitsForTheFileInLine
            | Shape::LeavesTooEarly
            | Shape::ForgetsItsPages => self.there,
        }
    }
    fn has_a_first(&self, side: usize) -> bool {
        let first = |p: &Program| p.front && p.todo.first().is_some_and(|does| does.side() == side);
        self.programs.iter().any(first)
    }
    /// It looks and says what it sees, or it sleeps. That is one step, because it queues in the hold in which it looks. It needs no turn.
    fn polls(&self, who: usize, side: usize, asks: bool, shape: Shape) -> Option<Pipe> {
        let mut next = self.clone();
        if shape == Shape::PollsInLine && !self.programs[who].front {
            next.programs[who].front = true;
            return (!self.has_a_first(side)).then_some(next);
        }
        let (there, gone) = (self.sees(shape)[side], self.gone(1 - side));
        if !(gone || asks && there) {
            return None;
        }
        next.programs[who].done = THERE * usize::from(there) + GONE * usize::from(gone);
        next.ends(who, Ok(()));
        Some(next)
    }

    /// The next step of this program, unless it has to wait.
    fn step(&self, who: usize, shape: Shape) -> Option<Pipe> {
        let program = &self.programs[who];
        let does = *program.todo.first().filter(|_| !program.dead)?;
        let side = does.side();
        if let Poll { asks, .. } = does {
            return self.polls(who, side, asks, shape);
        }
        if let WriteTheFile { n } = does {
            return self.writes_the_file(who, n);
        }
        // It looks at the pipe without a turn. Then the file's turn comes first, and the pipe's in it.
        if let IntoTheFile { waits, .. } = does
            && program.step == Step::Begins
            && self.file.turn != Some(who)
        {
            let mut next = self.clone();
            let nothing = !self.sees(shape)[READERS] && !self.gone(WRITERS);
            if nothing && shape != Shape::AsksTheFileFirst {
                next.found_nothing(who, waits);
                return Some(next);
            }
            // Others in the line don't wait for the file.
            let keeps_its_place = shape == Shape::WaitsForTheFileInLine && program.front;
            (next.file.turn, next.programs[who].front) = (Some(who), keeps_its_place);
            if self.file.turn.is_some() {
                let leaves = program.front && !keeps_its_place;
                next.file.turn = self.file.turn;
                return leaves.then_some(next);
            }
            return Some(next);
        }
        let two = matches!(shape, Shape::TwoTurns | Shape::HandedOver);
        let turn = if two { side } else { 0 };
        let mut next = self.clone();
        match program.step {
            Step::Begins if self.turn[turn].is_some() => {
                let old = shape == Shape::HandedOver && matches!(does, Read { waits: false, .. });
                if !old {
                    return None;
                }
                next.ends(who, Err(No::Again))
            }
            Step::Begins => {
                next.turn[turn] = Some(who);
                next.programs[who].step = Step::Looks
            }
            Step::Lines => {
                if self.has_a_first(side) {
                    return None;
                }
                next.programs[who].front = true;
                // It looks again before it sleeps.
                next.programs[who].step = Step::Begins
            }
            Step::Sleeps => {
                if !self.sees(shape)[side] && !self.gone(1 - side) {
                    return None;
                }
                next.programs[who].step = Step::Begins
            }
            Step::Fills { room } => next.fills(who, room),
            Step::Looks | Step::Given | Step::Copies { .. } => match does {
                Read { most, waits } => next.reads(who, most, waits),
                IntoTheFile { most, waits } => next.empties(who, most, waits, shape),
                Write { n, good, waits } => next.writes(who, n, good, waits, shape),
                FromAFile { n, waits } => next.hands_in(who, n, waits, shape),
                Poll { .. } | WriteTheFile { .. } => unreachable!("it has no turn"),
            },
        }
        next.hand_over(shape);
        let pages = next.pages.len() + next.free;
        assert!(pages <= PAGES, "more pages than a pipe has: {next:?}");
        Some(next)
    }
    /// Instead of sleeping, a writer that has put something in leaves its line, and then stands behind the others there.
    /// If it looked first, a short sleeper could miss the page that it has been waiting for, and never wake.
    fn breathes(&self, who: usize, then: Step) -> Option<Pipe> {
        let program = &self.programs[who];
        let writes = matches!(program.todo.first(), Some(Write { waits: true, .. }));
        let may = writes && program.done > 0 && !program.breathed && !program.dead;
        let mut next = self.clone();
        let its = &mut next.programs[who];
        (its.step, its.front, its.breathed) = (then, false, true);
        (may && program.step == Step::Sleeps).then_some(next)
    }
    /// Whether its next step is the look before the file's turn.
    fn only_looks(&self, who: usize) -> bool {
        let Program { step, todo, .. } = &self.programs[who];
        let empties = matches!(todo.first(), Some(IntoTheFile { .. }));
        empties && *step == Step::Begins && self.file.turn != Some(who)
    }
    /// It takes a step for each byte.
    fn writes_the_file(&self, who: usize, n: usize) -> Option<Pipe> {
        let mut next = self.clone();
        if self.file.turn != Some(who) {
            next.file.turn = Some(who);
            return self.file.turn.is_none().then_some(next);
        }
        next.file.bytes += &Self::letters(who, 1);
        next.programs[who].done += 1;
        if next.programs[who].done == n {
            next.ends(who, Ok(()))
        }
        Some(next)
    }
    /// A page of a file, which no write goes into. Each of its bytes has a letter of its own.
    fn hands_in(&mut self, who: usize, n: usize, waits: bool, shape: Shape) {
        if self.gone(READERS) {
            return self.ends(who, Err(No::NobodyReads));
        }
        let program = &self.programs[who];
        let filled = program.filled;
        if self.free == 0 {
            if program.done > 0 {
                return self.ends(who, Ok(()));
            }
            if shape == Shape::ForgetsItsPages {
                let program = &mut self.programs[who];
                program.place = n.min(program.place + PAGE * std::mem::take(&mut program.filled))
            }
            return self.found_nothing(who, waits);
        }
        if filled == 0 {
            let room = self.free;
            self.gives_back_the_turn(who);
            let program = &mut self.programs[who];
            (program.step, program.front) = (Step::Fills { room }, false);
            return;
        }
        // Linux looks at the pipe before it reads the file too. It promises nothing about more than a page, so somebody may come between two.
        let pages = if shape == Shape::Whole { 1 } else { filled };
        for _ in 0..pages.min(self.free) {
            let program = &mut self.programs[who];
            let end = n.min(program.place + PAGE);
            let bytes = (program.place..end).map(|at| char::from(b'a' + at as u8));
            self.pages.push(Page {
                bytes: bytes.collect(),
                end: PAGE,
                grows: false,
            });
            self.free -= 1;
            program.done += end - program.place;
            program.place = end;
            if shape != Shape::Whole {
                program.filled -= 1
            }
        }
        if self.programs[who].place == n {
            return self.ends(who, Ok(()));
        }
        self.gives_back_the_turn(who);
        let program = &mut self.programs[who];
        (program.step, program.front) = (Step::Begins, false)
    }
    fn fills(&mut self, who: usize, room: usize) {
        let program = &mut self.programs[who];
        let Some(FromAFile { n, .. }) = program.todo.first() else {
            unreachable!("nobody else fills pages")
        };
        program.filled = (n - program.place).div_ceil(PAGE).min(room);
        program.step = Step::Begins;
        if program.filled == 0 {
            self.ends(who, Ok(()))
        }
    }
    /// As a reader, but the bytes go into the file, as far as it has room.
    fn empties(&mut self, who: usize, most: usize, waits: bool, shape: Shape) {
        let (before, room) = (self.programs[who].got.len(), self.file.room);
        if self.programs[who].step == Step::Looks && self.readable() && room == 0 {
            if shape == Shape::LeavesTooEarly {
                self.pages.remove(0);
                self.free += 1
            }
            let nothing = self.programs[who].done == 0;
            return self.ends(
                who,
                if nothing {
                    Err(No::TheTreeIsFull)
                } else {
                    Ok(())
                },
            );
        }
        self.reads(
            who,
            most.min(self.programs[who].done.saturating_add(room)),
            waits,
        );
        let bytes = self.programs[who].got.split_off(before);
        self.file.room -= bytes.len();
        self.file.bytes += &bytes;
        let sleeps = matches!(self.programs[who].step, Step::Lines | Step::Sleeps);
        if shape == Shape::SleepsWithTheFile && sleeps {
            self.file.turn = Some(who)
        }
    }
    fn reads(&mut self, who: usize, most: usize, waits: bool) {
        let left = most - self.programs[who].done;
        if let Step::Copies { n, .. } = self.programs[who].step {
            let page = &mut self.pages[0];
            let bytes: String = page.bytes.drain(..n).collect();
            let (empty, grows) = (page.bytes.is_empty(), page.grows);
            let program = &mut self.programs[who];
            program.got += &bytes;
            program.done += n;
            program.step = Step::Looks;
            if empty && !grows {
                self.pages.remove(0);
                program.emptied += 1
            } else if empty {
                // Only in the old shape can there be a page behind it.
                let page = self.pages.remove(0);
                self.pages.push(page)
            }
            if n == left {
                self.ends(who, Ok(()))
            }
            return;
        }
        if self.readable() {
            let n = self.pages[0].bytes.len().min(left);
            self.programs[who].step = Step::Copies { n, new: false }
        } else if self.gone(WRITERS) || self.programs[who].done > 0 {
            self.ends(who, Ok(()))
        } else {
            self.found_nothing(who, waits)
        }
    }
    fn writes(&mut self, who: usize, n: usize, good: usize, waits: bool, shape: Shape) {
        let old = shape == Shape::HandedOver;
        let done = self.programs[who].done;
        let left = n - done;
        match self.programs[who].step {
            Step::Copies { n, new } => {
                let copied = done + n <= good;
                if !copied || !new {
                    self.stops_growing(new, if copied { n } else { 0 }, who)
                } else if new {
                    self.puts(who, n)
                }
                if new && (copied != old) {
                    // The old shape had counted it already, and ours counts it only now.
                    self.free = if old { self.free + 1 } else { self.free - 1 }
                }
                self.programs[who].step = Step::Looks;
                self.programs[who].copied = true;
                if !copied {
                    if shape == Shape::FailsInSilence {
                        self.turn = [None; 2]
                    }
                    return self.ends(who, Err(No::Fault));
                }
                self.programs[who].done += n;
                if old {
                    self.gives_back_the_turn(who)
                }
                if n == left {
                    self.ends(who, Ok(()))
                }
            }
            Step::Given => {
                let (n, new) = (left.min(PAGE), true);
                self.programs[who].step = Step::Copies { n, new }
            }
            _ if self.gone(READERS) && !self.programs[who].copied => {
                self.ends(who, Err(No::NobodyReads))
            }
            Step::Begins | Step::Looks | Step::Lines | Step::Sleeps | Step::Fills { .. } => {
                let first = if done == 0 { left % PAGE } else { 0 };
                let has_turn = self.turn[WRITERS] == Some(who);
                if first > 0 && has_turn && self.fits(first) {
                    self.pages.last_mut().unwrap().grows = true;
                    self.programs[who].step = Step::Copies {
                        n: first,
                        new: false,
                    }
                } else if old {
                    self.gives_back_the_turn(who);
                    if self.free > 0 {
                        self.free -= 1;
                        self.programs[who].step = Step::Given
                    } else if waits {
                        self.asleep.push(who);
                        self.programs[who].step = Step::Sleeps
                    } else {
                        self.found_nothing(who, false)
                    }
                } else if self.free > 0 {
                    let (n, new) = (left.min(PAGE), true);
                    self.programs[who].step = Step::Copies { n, new }
                } else {
                    self.found_nothing(who, waits)
                }
            }
        }
    }
    fn letters(who: usize, n: usize) -> String {
        char::from(b'A' + who as u8).to_string().repeat(n)
    }
    fn puts(&mut self, who: usize, n: usize) {
        let page = Page {
            bytes: Self::letters(who, n),
            end: n,
            grows: false,
        };
        let behind = self.pages.last().is_some_and(|last| last.bytes.is_empty());
        self.pages
            .insert(self.pages.len() - usize::from(behind), page)
    }
    fn stops_growing(&mut self, new: bool, n: usize, who: usize) {
        if new {
            return;
        }
        let at = self.pages.iter().position(|page| page.grows).unwrap();
        let page = &mut self.pages[at];
        page.bytes += &Self::letters(who, n);
        page.end += n;
        page.grows = false;
        if page.bytes.is_empty() {
            self.pages.remove(at);
            self.free += 1
        }
    }
    /// It gives back what it has, and does nothing more.
    fn kill(&mut self, who: usize, shape: Shape) {
        let Program { step, todo, .. } = self.programs[who].clone();
        let Some(does) = todo.first() else { return };
        if does.side() == WRITERS {
            if let Step::Copies { new, .. } = step {
                self.stops_growing(new, 0, who)
            }
            let has_page = matches!(step, Step::Given | Step::Copies { new: true, .. });
            self.free += usize::from(shape == Shape::HandedOver && has_page)
        }
        self.free += std::mem::take(&mut self.programs[who].emptied);
        self.asleep.retain(|&other| other != who);
        self.gives_back_the_turn(who);
        let program = &mut self.programs[who];
        (program.dead, program.front) = (true, false);
        self.hand_over(shape)
    }
    fn end(&self) -> End {
        let one = |p: &Program| {
            let how = match (p.dead, p.todo.is_empty()) {
                (true, _) => "is dead",
                (_, true) => "is done",
                _ => "sleeps for ever",
            };
            (p.said.clone(), p.got.clone(), how)
        };
        let left = self.pages.iter().map(|page| page.bytes.as_str());
        let left = if self.gone(READERS) {
            String::new()
        } else {
            left.collect()
        };
        let left = [left, self.file.bytes.clone()];
        (self.programs.iter().map(one).collect(), left)
    }
}

/// Every end that these programs can come to, in every order.
fn ends(shape: Shape, start: &Pipe) -> BTreeSet<End> {
    let (mut seen, mut ends) = (BTreeSet::from([start.clone()]), BTreeSet::new());
    let mut open = vec![start.clone()];
    while let Some(pipe) = open.pop() {
        let alone = pipe.turn.iter().flatten().next();
        let alone = alone.copied().filter(|_| shape == Shape::Whole);
        // A look without a turn may come in the middle of somebody else's. No program can tell whether that one had begun by then.
        let who = (0..pipe.programs.len())
            .filter(|&who| alone.is_none_or(|other| other == who) || pipe.only_looks(who));
        let mut all: Vec<Pipe> = who.filter_map(|who| pipe.step(who, shape)).collect();
        if all.is_empty() {
            ends.insert(pipe.end());
        }
        let then = match shape {
            Shape::OneTurn
            | Shape::PollsInLine
            | Shape::SleepsWithTheFile
            | Shape::AsksTheFileFirst
            | Shape::WaitsForTheFileInLine
            | Shape::LeavesTooEarly
            | Shape::ForgetsItsPages => Some(Step::Lines),
            Shape::LooksAfterABreath => Some(Step::Begins),
            Shape::Whole | Shape::TwoTurns | Shape::FailsInSilence | Shape::HandedOver => None,
        };
        if let Some(then) = then {
            let all_of_them = 0..pipe.programs.len();
            all.extend(all_of_them.filter_map(|who| pipe.breathes(who, then)))
        }
        if let Some(who) = pipe.may_kill {
            let mut next = pipe.clone();
            next.may_kill = None;
            next.kill(who, shape);
            all.push(next)
        }
        open.extend(all.into_iter().filter(|next| seen.insert(next.clone())))
    }
    ends
}
/// Ends that nobody can come to on Linux.
fn wrong(shape: Shape, start: &Pipe) -> Vec<End> {
    let right = ends(Shape::Whole, start);
    ends(shape, start).difference(&right).cloned().collect()
}

/// All of the starts that the model tries, each with a name.
fn starts() -> Vec<(String, Pipe)> {
    let mut all = vec![];
    let mut add = |name: &str, pipe: Pipe| {
        for (kills, who) in (0..pipe.programs.len()).map(|who| (" and one is killed", who)) {
            all.push((
                std::format!("{name}{kills}: {who}"),
                pipe.clone().kills(who),
            ))
        }
        all.push((name.to_string(), pipe.clone()));
        all.push((std::format!("{name}, and they close"), pipe.closes()));
    };
    for before in 0..=PAGES * PAGE {
        let (a, b, long) = (&[write(1)][..], &[write(2)][..], &[write(2 * PAGE + 1)][..]);
        // Two short writers, a long one, and a reader. These have by far the most orders.
        if [0, 3, 5, 8].contains(&before) {
            for reads in [
                &[read(4)][..],
                &[read(3), read(6)],
                &[read(8), read(8), read(8)],
            ] {
                add(
                    &std::format!("two short, one long, behind {before}, {reads:?}"),
                    Pipe::new(before, &[a, b, long, reads]),
                )
            }
            let now = [write(1).now()];
            for reads in [&[read(4)][..], &[read(8), read(2).now()]] {
                add(
                    &std::format!("some don't wait, behind {before}, {reads:?}"),
                    Pipe::new(before, &[a, &now, long, reads]),
                )
            }
        }
        // #4662, with a short sleeper, a whole page, and a long one.
        for n in [1, PAGE, PAGE + 1] {
            for last in [write(1), write(1).now(), write(3)] {
                let name = std::format!(
                    "the only reader writes too: {last:?} beside {n}, behind {before}"
                );
                add(
                    &name,
                    Pipe::new(before, &[&[write(n)], &[read(PAGE), last]]),
                );
                let name = std::format!(
                    "the same with two sleepers: {last:?} beside {n}, behind {before}"
                );
                add(
                    &name,
                    Pipe::new(before, &[&[write(n)], b, &[read(PAGE), last]]),
                )
            }
        }
        // Two readers.
        for waits in [read(3), read(3).now()] {
            let name = std::format!("two readers, {waits:?}, behind {before}");
            add(
                &name,
                Pipe::new(before, &[a, &[read(5), read(5)], &[waits, waits]]),
            )
        }
        // One polls, and then does what it was told. Somebody else may have been faster.
        let (reads, writes) = (
            [poll(READERS), read(4).now()],
            [poll(WRITERS), write(1).now()],
        );
        for (name, polls) in [("reads", &reads[..]), ("writes", &writes)] {
            let name = std::format!("one polls and {name}, behind {before}");
            add(
                &name,
                Pipe::new(before, &[long, &[read(5), read(8)], polls]),
            )
        }
        // One hears only of the end, and holds up nobody.
        for side in [READERS, WRITERS] {
            let (polls, others) = (&[poll_for_the_end(side)][..], &[read(3), read(6)]);
            let name = std::format!("one waits for the end of side {side}, behind {before}");
            add(&name, Pipe::new(before, &[long, others, polls]))
        }
        // A buffer with a hole.
        for good in 0..=PAGE + 2 {
            let hole = Write {
                n: PAGE + 3,
                good,
                waits: true,
            };
            let name = std::format!("{good} good bytes, behind {before}");
            add(&name, Pipe::new(before, &[&[hole], b, &[read(4), read(4)]]))
        }
    }
    all
}

/// The same for what goes between the pipe and a file.
///
/// Both shapes take the same steps, and only who may come in between differs. So this finds what an order can break, and no step that is wrong in itself, such as
/// a wrong answer at a full pipe. The records have those: `filetopipe`.
fn starts_with_files() -> Vec<(String, Pipe)> {
    let mut all = vec![];
    let mut add = |name: &str, pipe: Pipe| {
        for who in 0..pipe.programs.len() {
            all.push((
                std::format!("{name} and one is killed: {who}"),
                pipe.clone().kills(who),
            ))
        }
        all.push((name.to_string(), pipe.clone()));
        all.push((std::format!("{name}, and they close"), pipe.closes()));
    };
    let into = |most| IntoTheFile { most, waits: true };
    // Nothing, a part of a page, a whole one, and a full pipe.
    for before in [0, 3, PAGE, PAGES * PAGE] {
        // From a file, beside short and long writers.
        for n in [0, 1, PAGE + 1, 3 * PAGE + 1] {
            for fills in [from(n), from(n).now()] {
                for writes in [write(1), write(PAGE + 1)] {
                    let name = std::format!("{fills:?} beside {writes:?}, behind {before}");
                    let reads = [read(3), read(6), read(8).now()];
                    add(&name, Pipe::new(before, &[&[fills], &[writes], &reads]))
                }
                let name = std::format!("{fills:?} beside another one, behind {before}");
                let two = &[&[fills][..], &[from(PAGE)], &[read(5), read(PAGE)]];
                add(&name, Pipe::new(before, two))
            }
        }
        // Into the file, beside a reader and somebody who writes to the file.
        for room in [0, 2, PAGE, usize::MAX] {
            for empties in [into(3), into(3).now(), into(2 * PAGE)] {
                for reads in [read(3), read(3).now()] {
                    let name = std::format!(
                        "{empties:?} beside {reads:?}, behind {before}, room for {room}"
                    );
                    let others = [&[empties][..], &[reads], &[write(PAGE + 1)]];
                    let all = [&others[..], &[&[WriteTheFile { n: 2 }]]].concat();
                    add(&name, Pipe::new(before, &all).file_has_room(room))
                }
            }
            // From one file into another one.
            let both = [&[from(2 * PAGE + 1)][..], &[into(5), into(8)], &[write(1)]];
            let name = std::format!("from file to file, behind {before}, room for {room}");
            add(&name, Pipe::new(before, &both).file_has_room(room))
        }
    }
    all
}
fn from(n: usize) -> Does {
    FromAFile { n, waits: true }
}
/// No mistake: as below.
#[test]
fn a_file_at_a_pipe_is_as_good_as_linux() {
    let all = starts_with_files();
    assert!(all.len() > 500, "only {} starts", all.len());
    for (name, start) in all {
        let wrong = wrong(Shape::OneTurn, &start);
        assert!(
            wrong.is_empty(),
            "{name}: nobody can come to this on Linux:\n{wrong:#?}"
        )
    }
}
/// A sleep with the file's turn, bytes that leave the pipe and come nowhere, and pages that somebody has filled and lost.
///
/// No mistake: these shapes are the mistakes, and it notices each of them.
#[test]
fn other_shapes_with_a_file_are_found_out() {
    let into = IntoTheFile {
        most: 1,
        waits: true,
    };
    // Nobody ever writes to the pipe, and somebody else only wants to write to the file.
    let two: [&[Does]; 3] = [&[into], &[read(1)], &[WriteTheFile { n: 1 }]];
    // There is a byte as it looks, and then a reader is faster.
    let hangs = wrong(Shape::SleepsWithTheFile, &Pipe::new(1, &two));
    let sleeps = |end: &End| end.0[2].2 == "sleeps for ever";
    assert!(hangs.iter().any(sleeps), "{hangs:#?}");
    // The pipe is empty, and somebody writes to the file for long. Whoever mustn't wait says so at once.
    let mut start = Pipe::new(0, &[&[into.now()], &[WriteTheFile { n: 2 }]]);
    start.file.turn = Some(1);
    assert!(start.step(0, Shape::AsksTheFileFirst).is_none());
    let next = start.step(0, Shape::OneTurn).expect("it has an answer");
    assert_eq!(next.programs[0].said, [(0, Err(No::Again))]);
    // Two sleep at the pipe, and the first one wants the bytes for the file. They come, and somebody writes to the file for long.
    let mut start = Pipe::new(1, &[&[into], &[read(1)], &[WriteTheFile { n: 2 }]]);
    (start.file.turn, start.programs[0].front) = (Some(2), true);
    (start.programs[0].step, start.programs[1].step) = (Step::Sleeps, Step::Lines);
    let next = |pipe: &Pipe, who: usize, shape: Shape| pipe.step(who, shape);
    for (shape, goes_on) in [
        (Shape::WaitsForTheFileInLine, false),
        (Shape::OneTurn, true),
    ] {
        let mut pipe = next(&start, 0, shape).expect("there is a byte");
        while let Some(more) = next(&pipe, 0, shape) {
            pipe = more
        }
        assert_eq!(next(&pipe, 1, shape).is_some(), goes_on, "the next in line")
    }
    // The file is full.
    let start = Pipe::new(1, &[&[into]]).file_has_room(0);
    let loses = wrong(Shape::LeavesTooEarly, &start);
    assert!(loses.iter().any(|end| end.1[0].is_empty()), "{loses:#?}");
    // There was room for a page, and a writer was faster.
    let start = Pipe::new(
        PAGE,
        &[&[from(PAGE + 1)], &[write(PAGE)], &[read(8), read(8)]],
    );
    let loses = wrong(Shape::ForgetsItsPages, &start);
    let lacks = |end: &End| end.0[2].1.contains('e') && !end.0[2].1.contains('a');
    assert!(loses.iter().any(lacks), "{loses:#?}");
}

/// No mistake: it tries the sketch in this file, which has none planted. The test below has the wrong shapes.
#[test]
fn one_turn_is_as_good_as_linux() {
    let mut tried = 0;
    let all = starts();
    std::eprintln!("{} starts", all.len());
    for (name, start) in all {
        let wrong = wrong(Shape::OneTurn, &start);
        assert!(
            wrong.is_empty(),
            "{name}: nobody can come to this on Linux:\n{wrong:#?}"
        );
        tried += 1
    }
    assert!(tried > 800, "only {tried} starts")
}
/// The two mistakes that the review found (#4697), one that this model found in the first mend, a signal that is missing, a breath in
/// the wrong place, and a poll that stands in the way of others.
///
/// No mistake: these shapes are the mistakes, and it notices each of them.
#[test]
fn other_shapes_are_found_out() {
    let sleeps = |end: &End, who: usize| end.0[who].2 == "sleeps for ever";
    // The only reader takes a page, and then writes one byte beside a short sleeper.
    let start = Pipe::new(PAGES * PAGE, &[&[write(1)], &[read(PAGE), write(1)]]);
    let hangs = wrong(Shape::HandedOver, &start);
    assert!(hangs.iter().any(|end| sleeps(end, 1)), "{hangs:#?}");
    // Two short writes, and one page is free.
    let start = Pipe::new(PAGE, &[&[write(1)], &[write(1).now()]]);
    let again = wrong(Shape::HandedOver, &start);
    let refused = |end: &End| end.0[1].0 == [(0, Err(No::Again))];
    assert!(again.iter().any(refused), "{again:#?}");
    // A reader takes a page's only bytes while somebody copies behind them. That page isn't free then, and has lost
    // room.
    let start = Pipe::new(1, &[&[write(2 * PAGE + 1)], &[read(PAGE)]]);
    assert!(!wrong(Shape::TwoTurns, &start).is_empty());
    // One page goes in, and the next one is a hole.
    let hole = Write {
        n: PAGE + 3,
        good: PAGE,
        waits: true,
    };
    let start = Pipe::new(0, &[&[hole], &[read(PAGE)]]);
    let hangs = wrong(Shape::FailsInSilence, &start);
    assert!(hangs.iter().any(|end| sleeps(end, 1)), "{hangs:#?}");
    // A long write breathes, and takes the page that a short sleeper would have found.
    let long = [write(2 * PAGE + 1)];
    let start = Pipe::new(0, &[&[write(1)], &long, &[read(PAGE)]]);
    let hangs = wrong(Shape::LooksAfterABreath, &start);
    assert!(hangs.iter().any(|end| sleeps(end, 0)), "{hangs:#?}");
    // One polls for the end only. A reader comes after it, and never gets the byte that is there.
    let start = Pipe::new(0, &[&[write(1)], &[read(1)], &[poll_for_the_end(READERS)]]);
    let hangs = wrong(Shape::PollsInLine, &start);
    assert!(hangs.iter().any(|end| sleeps(end, 1)), "{hangs:#?}");
    // Two readers, and the last writer has gone.
    let start = Pipe::new(3, &[&[read(3)], &[read(3).now()]]).closes();
    let again = wrong(Shape::HandedOver, &start);
    assert!(again.iter().any(refused), "{again:#?}");
}
