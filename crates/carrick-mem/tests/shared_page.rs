//! A page that spaces share until one of them writes: a model of the rule, in every order.
//!
//! **It runs no code of `space.rs`.** It has the steps that F2 is to have, each as large as one hold of a spinlock,
//! or smaller. Between any two of them, every other CPU may do anything: use the page, look ahead at an entry,
//! forget one, or answer a flush. So it says whether the rule is right, and nothing about whether the code keeps
//! it. The rows on the fake CPU and on real ones say that.
//!
//! After each step:
//! - What a space should find in the page is what is in the frame that it has there. So no write is lost, and none
//!   is in another space's page.
//! - Whoever reads finds what was written last in its own space. Nobody uses a frame that is free.
//! - Everybody can come to an end, without a CPU having to forget something by itself.
//!
//! At the end every frame is back. Each [`Mistake`] leaves out one thing, and then one of these fails.
//! `shared_count.rs` has the order of memory accesses around the count, because here every step sees all before it.
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

/// Threads, each on a CPU of its own. Each writes its own word of the page.
const THREADS: usize = 5;
const SPACES: usize = 3;
const FRAMES: usize = 5;
/// What is in a frame that is free.
const POISON: u8 = 99;
type Words = [u8; THREADS];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Op {
    Write,
    Read,
    /// All threads of that space start with it.
    Fork(u8),
    Unmap,
    /// May the program write there from now on?
    Protect(bool),
    /// Waits for the end of that thread.
    After(u8),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mistake {
    /// A fork shares the page, and flushes after that.
    SharesBeforeTheFlush,
    /// A repair holds the layout lock shared.
    BreaksBesideAnother,
    /// The same, and `fill` doesn't check that the entry is empty. So nothing stops the kernel before the harm.
    BreaksBesideAnotherUnchecked,
    /// It looks at the page with the lock shared, takes it alone, and doesn't look again.
    TrustsItsFirstLook,
    /// The old entry goes, and nobody is told.
    BreakDoesntFlush,
    /// The entry goes from the old page straight to the new one, and the flush comes after that.
    GoesStraightOver,
    /// The old page loses this space's count before the flush is over.
    CountGoesBeforeTheFlush,
    /// The only one that has the page gets its right back, and the CPUs aren't told, though they need it.
    RaisedRightDoesntFlush,
    /// Nobody is told because a CPU looks again after a refusal, and it doesn't.
    ARefusedCpuKeepsItsEntry,
    /// The lock is only shared meanwhile, so others hear of the new right before the flush is over. Nothing goes
    /// wrong, but they fault in vain.
    RaisesBesideOthers,
    /// `protect` gives an entry the mapping's rights, whoever else has the page.
    ProtectOpensSharedPages,
    /// Whoever writes gets its right back, whoever else has the page.
    NobodyCounts,
    /// `unmap` gives the page back before the flush is over.
    UnmapGivesBackEarly,
    /// A fork shares the page, and the program may go on writing there.
    ForkLowersNothing,
}
use Mistake::*;

/// Ways to do it that should all be right.
#[derive(Clone, Copy, Debug)]
struct Way {
    /// The new page is filled before the old entry goes. Otherwise after the flush.
    copies_first: bool,
    /// The new page is the space's in the same hold that takes the old entry out, and the `Shootdown` keeps the old
    /// one until the flush is over. Otherwise the pages change places after the flush.
    swaps_at_once: bool,
    /// Whoever only has to fill an empty entry holds the lock shared.
    fills_together: bool,
    /// Whoever gets its right back tells every CPU, as on arm64: a refusal alone doesn't make one forget its entry there.
    /// Otherwise nobody is told, as on x86-64, where it does.
    tells_everybody: bool,
}
/// What F2 should build.
const PLAIN: Way = Way {
    copies_first: true,
    swaps_at_once: true,
    fills_together: false,
    tells_everybody: false,
};
const ON_ARM64: Way = Way {
    tells_everybody: true,
    ..PLAIN
};
#[derive(Clone, Copy)]
struct Setup<'a> {
    threads: &'a [(u8, &'a [Op])],
    way: Way,
    mistake: Option<Mistake>,
    /// Each frame that is asked for may be refused.
    memory_may_run_out: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Step {
    /// In the program, or about to call.
    User,
    /// Before the lock. The first look, if it is shared.
    FirstLook,
    Alone,
    /// The lock is ours from here on.
    Look,
    Take,
    Copy(u8),
    Out,
    Swap,
    Fill,
    ForkTake,
    Lower,
    Share,
    TakeOut,
    GiveBack,
    Change,
    SetRights,
    /// Until every CPU has answered. Then the next step.
    Wait(Next),
    Open,
    Done,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Next {
    Copy,
    Swap,
    Share,
    GiveBack,
    SetRights,
    Open,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct Entry {
    frame: u8,
    write: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct Thread {
    space: u8,
    started: bool,
    op: u8,
    step: Step,
    /// What its CPU remembers.
    known: Option<Entry>,
    /// The CPUs whose answers its flush waits for, one bit for each.
    asked: u8,
    old: u8,
    new: u8,
    /// Its hold of the lock is a shared one.
    shares: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct Space {
    lives: bool,
    alone: bool,
    readers: u8,
    /// `None` if nothing is mapped. Otherwise, whether the program may write.
    mapped: Option<bool>,
    slot: Option<u8>,
    entry: Option<Entry>,
    /// What the program should find.
    truth: Words,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct Frame {
    count: u8,
    words: Words,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct Cost {
    faults: u8,
    flushes: u8,
    copies: u8,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct State {
    threads: [Thread; THREADS],
    spaces: [Space; SPACES],
    frames: [Frame; FRAMES],
    cost: Cost,
}
type Bad = &'static str;
const LOST: Bad = "a write got lost";
const OTHERS: Bad = "a write went into another space's page";
const OLD: Bad = "a CPU read an old page";
const FREE: Bad = "a CPU used a free frame";
const RIGHT: Bad = "a right was still there";
const STRAIGHT: Bad = "an entry goes from one page to another";
const STUCK: Bad = "somebody never comes to an end";
const LEFT: Bad = "a frame stayed behind";

impl State {
    fn new(setup: &Setup) -> State {
        let mut threads = [Thread {
            space: 0,
            started: false,
            op: 0,
            step: Step::Done,
            known: None,
            asked: 0,
            old: 0,
            new: 0,
            shares: false,
        }; THREADS];
        for (thread, (space, _)) in threads.iter_mut().zip(setup.threads) {
            thread.space = *space;
            thread.started = *space == 0;
            thread.step = Step::User;
        }
        let mut spaces = [Space {
            lives: false,
            alone: false,
            readers: 0,
            mapped: None,
            slot: None,
            entry: None,
            truth: [0; THREADS],
        }; SPACES];
        spaces[0].lives = true;
        spaces[0].mapped = Some(true);
        spaces[0].slot = Some(0);
        spaces[0].entry = Some(Entry {
            frame: 0,
            write: true,
        });
        let mut frames = [Frame {
            count: 0,
            words: [POISON; THREADS],
        }; FRAMES];
        frames[0] = Frame {
            count: 1,
            words: [0; THREADS],
        };
        State {
            threads,
            spaces,
            frames,
            cost: Cost::default(),
        }
    }
    fn space(&mut self, t: usize) -> &mut Space {
        &mut self.spaces[self.threads[t].space as usize]
    }
    fn go(mut self, t: usize, step: Step) -> State {
        self.threads[t].step = step;
        self
    }
    fn let_go(&mut self, frame: u8) {
        let frame = &mut self.frames[frame as usize];
        frame.count -= 1;
        if frame.count == 0 {
            frame.words = [POISON; THREADS]
        }
    }
    /// A new frame, with one count.
    fn take(&mut self) -> u8 {
        let free = self.frames.iter().position(|frame| frame.count == 0);
        let free = free.expect("the model has frames enough");
        self.frames[free].count = 1;
        free as u8
    }
    /// Asks every CPU that has the space, and does this one's own part at once.
    fn flush(mut self, t: usize, next: Next) -> State {
        self.cost.flushes = (self.cost.flushes + 1).min(9);
        self.threads[t].known = None;
        let space = self.threads[t].space;
        let others = (0..THREADS).filter(|o| {
            let other = &self.threads[*o];
            *o != t && other.space == space && other.started && other.step != Step::Done
        });
        self.threads[t].asked = others.fold(0, |all, o| all | 1 << o);
        self.go(t, Step::Wait(next))
    }
    /// What must hold after every step.
    fn check(&self) -> Result<(), Bad> {
        for space in self.spaces.iter().filter(|space| space.lives) {
            if let Some(slot) = space.slot {
                let frame = &self.frames[slot as usize];
                if frame.count == 0 {
                    return Err(FREE);
                }
                if frame.words != space.truth {
                    return Err(LOST);
                }
            }
        }
        let left = self.frames.iter().any(|frame| frame.count != 0);
        if self.is_over() && left {
            Err(LEFT)
        } else {
            Ok(())
        }
    }
    fn is_over(&self) -> bool {
        (self.threads.iter()).all(|thread| !thread.started || thread.step == Step::Done)
    }

    /// The program uses the page. `None` if its CPU refuses.
    fn access(&mut self, t: usize, write: bool) -> Result<Option<()>, Bad> {
        let entry = self.space(t).entry;
        let known = &mut self.threads[t].known;
        // It keeps what it finds, whether that allows the access or not.
        *known = known.or(entry);
        let Some(known) = known.filter(|known| known.write || !write) else {
            return Ok(None);
        };
        if self.frames[known.frame as usize].count == 0 {
            return Err(FREE);
        }
        let space = *self.space(t);
        match space.mapped {
            None => return Err(RIGHT),
            Some(false) if write => return Err(RIGHT),
            Some(_) => {}
        }
        if write {
            let value = self.threads[t].op + 1;
            self.frames[known.frame as usize].words[t] = value;
            if space.slot.is_some() {
                self.space(t).truth[t] = value
            }
            let me = self.threads[t].space as usize;
            let others = self.spaces.iter().enumerate().filter(|(n, _)| *n != me);
            if others
                .into_iter()
                .any(|(_, other)| other.lives && other.slot == Some(known.frame))
            {
                return Err(OTHERS);
            }
        } else if space.slot.is_some() && self.frames[known.frame as usize].words != space.truth {
            return Err(OLD);
        }
        Ok(Some(()))
    }
    /// The next operation. Whoever has none ends, and the last thread of a space takes that with it.
    fn next_op(mut self, t: usize, setup: &Setup, killed: bool) -> State {
        let thread = &mut self.threads[t];
        thread.op += 1;
        thread.step = Step::User;
        if !killed && usize::from(thread.op) < setup.threads[t].1.len() {
            return self;
        }
        // It leaves the space, so no flush waits for it any more.
        thread.step = Step::Done;
        thread.known = None;
        let space = thread.space;
        (self.threads.iter_mut()).for_each(|asker| asker.asked &= !(1 << t));
        let mut all = self.threads.iter();
        if all.all(|other| other.space != space || !other.started || other.step == Step::Done) {
            let space = &mut self.spaces[space as usize];
            space.lives = false;
            space.entry = None;
            if let Some(slot) = space.slot.take() {
                self.let_go(slot)
            }
        }
        self
    }
    fn open(mut self, t: usize) -> State {
        let shares = self.threads[t].shares;
        let space = self.space(t);
        if shares {
            space.readers -= 1
        } else {
            space.alone = false
        }
        self.threads[t].shares = false;
        self
    }
    /// All that thread `t` may do next. Nothing if it has to wait.
    fn steps(self, t: usize, setup: &Setup) -> Result<Vec<State>, Bad> {
        let mut s = self;
        let is = |mistake| setup.mistake == Some(mistake);
        let me = s.threads[t];
        let space = *s.space(t);
        let op = setup.threads[t].1.get(me.op as usize).copied();
        let free = !space.alone && space.readers == 0;
        Ok(vec![match me.step {
            Step::Done => return Ok(vec![]),
            Step::User => match op.expect("it isn't done") {
                Op::Write | Op::Read => match s.access(t, op == Some(Op::Write))? {
                    Some(()) => s.next_op(t, setup, false),
                    None => {
                        s.cost.faults = (s.cost.faults + 1).min(9);
                        if !setup.way.tells_everybody && !is(ARefusedCpuKeepsItsEntry) {
                            s.threads[t].known = None
                        }
                        let two = setup.way.fills_together
                            || is(BreaksBesideAnother)
                            || is(BreaksBesideAnotherUnchecked)
                            || is(TrustsItsFirstLook)
                            || is(RaisesBesideOthers);
                        s.go(t, if two { Step::FirstLook } else { Step::Alone })
                    }
                },
                Op::After(other) => {
                    if s.threads[other as usize].step != Step::Done {
                        return Ok(vec![]);
                    }
                    s.next_op(t, setup, false)
                }
                Op::Fork(_) | Op::Unmap | Op::Protect(_) => s.go(t, Step::Alone),
            },
            Step::FirstLook => {
                if space.alone {
                    return Ok(vec![]);
                }
                s.space(t).readers += 1;
                s.threads[t].shares = true;
                s.go(t, Step::Look)
            }
            Step::Alone => {
                if !free {
                    return Ok(vec![]);
                }
                s.space(t).alone = true;
                s.go(
                    t,
                    match op.expect("it isn't done") {
                        Op::Fork(_) => Step::ForkTake,
                        Op::Unmap => Step::TakeOut,
                        Op::Protect(_) => Step::Change,
                        _ if is(TrustsItsFirstLook) => Step::Take,
                        Op::Write | Op::Read | Op::After(_) => Step::Look,
                    },
                )
            }
            Step::Look => {
                let write = op == Some(Op::Write);
                // The program's own mistake. It ends.
                if space.mapped.is_none_or(|may| write && !may) {
                    return Ok(vec![s.open(t).next_op(t, setup, true)]);
                }
                let frame = space.slot.expect("what is mapped has a page");
                let others = s.frames[frame as usize].count > 1 && !is(NobodyCounts);
                let may_write = space.mapped == Some(true) && !others;
                match space.entry {
                    // Somebody else has done it.
                    Some(entry) if entry.write || !write => s.go(t, Step::Open),
                    None if may_write || !write => {
                        s.space(t).entry = Some(Entry {
                            frame,
                            write: may_write,
                        });
                        s.go(t, Step::Open)
                    }
                    _ if me.shares && setup.way.fills_together => s.open(t).go(t, Step::Alone),
                    Some(_) if !others => {
                        s.space(t).entry = Some(Entry { frame, write: true });
                        if setup.way.tells_everybody && !is(RaisedRightDoesntFlush) {
                            s.flush(t, Next::Open)
                        } else {
                            s.go(t, Step::Open)
                        }
                    }
                    _ if me.shares && (is(TrustsItsFirstLook) || is(RaisesBesideOthers)) => {
                        s.threads[t].old = frame;
                        s.open(t).go(t, Step::Alone)
                    }
                    _ => s.go(t, Step::Take),
                }
            }
            Step::Take => {
                let fails = setup
                    .memory_may_run_out
                    .then(|| s.open(t).next_op(t, setup, true));
                s.threads[t].new = s.take();
                if !is(TrustsItsFirstLook) {
                    s.threads[t].old = space.slot.expect("what is mapped has a page")
                }
                let next = if setup.way.copies_first {
                    Step::Copy(0)
                } else {
                    Step::Out
                };
                return Ok([Some(s.go(t, next)), fails].into_iter().flatten().collect());
            }
            Step::Copy(word) => {
                if word == 0 {
                    s.cost.copies = (s.cost.copies + 1).min(9)
                }
                let from = s.frames[me.old as usize];
                if from.count == 0 {
                    return Err(FREE);
                }
                s.frames[me.new as usize].words[word as usize] = from.words[word as usize];
                // The words of threads that aren't there never change.
                let words = setup.threads.len() as u8;
                if word + 1 < words {
                    s.go(t, Step::Copy(word + 1))
                } else {
                    for word in usize::from(words)..THREADS {
                        s.frames[me.new as usize].words[word] = from.words[word]
                    }
                    s.go(
                        t,
                        if setup.way.copies_first {
                            Step::Out
                        } else {
                            Step::Swap
                        },
                    )
                }
            }
            Step::Out => {
                let was = s.space(t).entry.take();
                let next = if setup.way.copies_first {
                    Next::Swap
                } else {
                    Next::Copy
                };
                if is(CountGoesBeforeTheFlush) {
                    // Its own count goes, but the slot stays as it is until the new page is there.
                    let slot = s.space(t).slot.replace(me.new);
                    s.let_go(slot.expect("what is mapped has a page"));
                }
                if is(GoesStraightOver) {
                    s.space(t).entry = Some(Entry {
                        frame: me.new,
                        write: true,
                    })
                }
                if setup.way.swaps_at_once && !is(CountGoesBeforeTheFlush) {
                    let slot = s.space(t).slot.replace(me.new);
                    s.threads[t].old = slot.expect("what is mapped has a page");
                }
                // An empty entry was empty for every CPU.
                if was.is_none() || is(BreakDoesntFlush) {
                    s.after(t, next)
                } else {
                    s.flush(t, next)
                }
            }
            Step::Swap => {
                if setup.way.swaps_at_once && !is(CountGoesBeforeTheFlush) {
                    s.let_go(me.old)
                } else if !is(CountGoesBeforeTheFlush) {
                    let old = s.space(t).slot.replace(me.new);
                    s.let_go(old.expect("what is mapped has a page"));
                }
                s.go(t, Step::Fill)
            }
            Step::Fill => {
                if !is(GoesStraightOver) {
                    if space.entry.is_some() && !is(BreaksBesideAnotherUnchecked) {
                        return Err(STRAIGHT);
                    }
                    s.space(t).entry = Some(Entry {
                        frame: me.new,
                        write: true,
                    });
                }
                s.go(t, Step::Open)
            }
            // All the memory that the child needs comes before anything changes.
            Step::ForkTake => {
                let fails = setup
                    .memory_may_run_out
                    .then(|| s.open(t).next_op(t, setup, false));
                let next = if is(SharesBeforeTheFlush) {
                    Step::Share
                } else {
                    Step::Lower
                };
                return Ok([Some(s.go(t, next)), fails].into_iter().flatten().collect());
            }
            Step::Lower => {
                let next = if is(SharesBeforeTheFlush) {
                    Next::Open
                } else {
                    Next::Share
                };
                match space.entry {
                    Some(entry) if entry.write && !is(ForkLowersNothing) => {
                        s.space(t).entry = Some(Entry {
                            write: false,
                            ..entry
                        });
                        s.flush(t, next)
                    }
                    _ => s.after(t, next),
                }
            }
            Step::Share => {
                let Some(Op::Fork(child)) = op else {
                    unreachable!()
                };
                if let Some(slot) = space.slot {
                    s.frames[slot as usize].count += 1
                }
                s.spaces[child as usize] = Space {
                    lives: true,
                    alone: false,
                    readers: 0,
                    entry: None,
                    ..space
                };
                let its = |thread: &&mut Thread| thread.space == child;
                (s.threads.iter_mut().filter(its)).for_each(|thread| thread.started = true);
                s.go(
                    t,
                    if is(SharesBeforeTheFlush) {
                        Step::Lower
                    } else {
                        Step::Open
                    },
                )
            }
            Step::TakeOut => {
                let Some(slot) = s.space(t).slot.take() else {
                    return Ok(vec![s.go(t, Step::Open)]);
                };
                s.threads[t].old = slot;
                if is(UnmapGivesBackEarly) {
                    s.let_go(slot)
                }
                match s.space(t).entry.take() {
                    Some(_) => s.flush(t, Next::GiveBack),
                    None => s.go(t, Step::GiveBack),
                }
            }
            Step::GiveBack => {
                if !is(UnmapGivesBackEarly) {
                    s.let_go(me.old)
                }
                s.space(t).mapped = None;
                s.go(t, Step::Open)
            }
            Step::Change => {
                let Some(Op::Protect(to)) = op else {
                    unreachable!()
                };
                let others = space
                    .slot
                    .is_some_and(|slot| s.frames[slot as usize].count > 1);
                let write = to && (!others || is(ProtectOpensSharedPages));
                if to {
                    // A new right counts from here on, and one that goes until `protect` returns.
                    s.space(t).mapped = Some(true)
                }
                match space.entry {
                    Some(entry) if entry.write != write => {
                        s.space(t).entry = Some(Entry { write, ..entry });
                        s.flush(t, Next::SetRights)
                    }
                    _ => s.go(t, Step::SetRights),
                }
            }
            Step::SetRights => {
                let Some(Op::Protect(to)) = op else {
                    unreachable!()
                };
                s.space(t).mapped = Some(to);
                s.go(t, Step::Open)
            }
            Step::Wait(next) => {
                if me.asked != 0 {
                    return Ok(vec![]);
                }
                s.after(t, next)
            }
            Step::Open => {
                let s = s.open(t);
                match op.expect("it isn't done") {
                    // Once more.
                    Op::Write | Op::Read => s.go(t, Step::User),
                    Op::Fork(_) | Op::Unmap | Op::Protect(_) | Op::After(_) => {
                        s.next_op(t, setup, false)
                    }
                }
            }
        }])
    }
    fn after(self, t: usize, next: Next) -> State {
        self.go(
            t,
            match next {
                Next::Copy => Step::Copy(0),
                Next::Swap => Step::Swap,
                Next::Share => Step::Share,
                Next::GiveBack => Step::GiveBack,
                Next::SetRights => Step::SetRights,
                Next::Open => Step::Open,
            },
        )
    }
    /// What CPU `t` may do by itself: `true` if it is sure to.
    fn cpu(self, t: usize) -> Vec<(State, bool)> {
        let mut all = vec![];
        let me = self.threads[t];
        if !me.started || me.step == Step::Done {
            return all;
        }
        for asker in 0..THREADS {
            if self.threads[asker].asked >> t & 1 == 1 {
                let mut s = self;
                s.threads[asker].asked &= !(1 << t);
                s.threads[t].known = None;
                all.push((s, true))
            }
        }
        let mut s = self;
        // It looks ahead, or it forgets.
        s.threads[t].known = match me.known {
            None => self.spaces[me.space as usize].entry,
            Some(_) => None,
        };
        all.push((s, false));
        all
    }
}

struct Found {
    states: usize,
    /// What it cost, in each order that ends well.
    costs: BTreeSet<Cost>,
    /// Each thing that goes wrong in some order, and the shortest way there.
    wrong: BTreeMap<Bad, String>,
}
/// Goes through every state that there is, but for what comes after something has gone wrong.
fn explore(setup: &Setup) -> Found {
    let first = State::new(setup);
    let mut known = HashMap::from([(first, 0_usize)]);
    // How each was reached, and from where by a step that is sure to come.
    let mut states = vec![(first, 0, String::new())];
    let mut before: Vec<Vec<usize>> = vec![vec![]];
    let mut todo = VecDeque::from([0]);
    let mut costs = BTreeSet::new();
    let mut wrong = BTreeMap::new();
    let story = |states: &[(State, usize, String)], mut id: usize| {
        let mut story = vec![];
        while id != 0 {
            story.push(states[id].2.clone());
            id = states[id].1
        }
        story.reverse();
        story.join("\n  ")
    };
    while let Some(id) = todo.pop_front() {
        let s = states[id].0;
        if let Err(why) = s.check() {
            wrong.entry(why).or_insert_with(|| story(&states, id));
            continue;
        }
        if s.is_over() {
            costs.insert(s.cost);
        }
        for t in 0..setup.threads.len() {
            let own = if s.threads[t].started {
                s.steps(t, setup)
            } else {
                Ok(vec![])
            };
            let own = own.unwrap_or_else(|why| {
                let last = format!("CPU {t}: {:?}", s.threads[t].step);
                (wrong.entry(why)).or_insert_with(|| format!("{}\n  {last}", story(&states, id)));
                vec![]
            });
            let own = own.into_iter().map(|next| (next, true));
            for (next, sure) in own.chain(s.cpu(t)) {
                let to = *known.entry(next).or_insert_with(|| {
                    let (was, is) = (s.threads[t], next.threads[t]);
                    let what = if (was.step, was.op) == (is.step, is.op) {
                        format!("CPU {t} now remembers {:?}", is.known)
                    } else {
                        format!("CPU {t}: {:?} of operation {}", was.step, was.op)
                    };
                    states.push((next, id, what));
                    before.push(vec![]);
                    todo.push_back(states.len() - 1);
                    states.len() - 1
                });
                if sure {
                    before[to].push(id)
                }
            }
        }
    }
    let mut ends: Vec<bool> = states.iter().map(|s| s.0.is_over()).collect();
    let mut todo: Vec<usize> = (0..ends.len()).filter(|id| ends[*id]).collect();
    while let Some(id) = todo.pop() {
        for from in &before[id] {
            if !ends[*from] {
                ends[*from] = true;
                todo.push(*from)
            }
        }
    }
    // Where something has gone wrong, nobody has looked further.
    if wrong.is_empty()
        && let Some(id) = ends.iter().position(|ends| !ends)
    {
        wrong.insert(STUCK, story(&states, id));
    }
    Found {
        states: states.len(),
        costs,
        wrong,
    }
}

use Op::*;
/// Each thread's space, and what it does.
type Threads = &'static [(u8, &'static [Op])];
const TWO_THREADS: Threads = &[
    (0, &[Fork(1), Write, Read]),
    (0, &[Write, Read]),
    (1, &[Read, Read]),
];
const PARENT_AND_CHILD: Threads = &[(0, &[Fork(1), Write, Read]), (1, &[Write, Read])];
const ALL_THREE: Threads = &[
    (0, &[Fork(1), Write, Read]),
    (0, &[Write, Read]),
    (1, &[Read, Write, Read]),
];
const TWO_IN_THE_CHILD: Threads = &[
    (0, &[Fork(1), Write]),
    (1, &[Write, Read]),
    (1, &[Read, Write]),
];
const BESIDE_UNMAP: Threads = &[
    (0, &[Fork(1), Write, Read]),
    (0, &[Unmap]),
    (1, &[Read, Write, Read]),
];
const BESIDE_RIGHTS: Threads = &[
    (0, &[Fork(1), Write, Read]),
    (0, &[Protect(false), Protect(true), Write]),
    (1, &[Protect(true), Write, Read]),
];
const TWO_FORKS: Threads = &[
    (0, &[Fork(1), Write, Read]),
    (0, &[Write, Fork(2)]),
    (1, &[Read]),
    (2, &[Read]),
];
const GRANDCHILD: Threads = &[
    (0, &[Fork(1), Write]),
    (1, &[Fork(2), Write, Read]),
    (2, &[Write, Read]),
];
const THE_OTHER_ENDS: Threads = &[
    (0, &[Fork(1), Read, Write, Read]),
    (0, &[Read, Write]),
    (1, &[Read]),
];
const TWO_WRITERS: Threads = &[(0, &[Fork(1), Write]), (0, &[Write]), (1, &[After(0)])];
/// One repairs the page, one writes to the new one at once, and one still reads the old one. With two threads that
/// can't happen, because whoever repairs is in the kernel until the flush is over.
const THREE_THREADS: Threads = &[
    (0, &[Fork(1), Write]),
    (0, &[Write]),
    (0, &[Read, Read]),
    (1, &[After(0)]),
];
/// The second thread's CPU may keep an entry from before its page got the right back, through a fork and whatever the
/// others do meanwhile. Only then it reads and writes.
const AN_OLD_ENTRY: Threads = &[
    (0, &[Fork(1), Write, Fork(2)]),
    (0, &[After(0), Read, Write]),
    (0, &[Write]),
    (1, &[Read]),
    (2, &[Read]),
];
const ALL: [(&str, Threads); 10] = [
    ("three threads", THREE_THREADS),
    ("two threads", TWO_THREADS),
    ("parent and child", PARENT_AND_CHILD),
    ("all three", ALL_THREE),
    ("two threads in the child", TWO_IN_THE_CHILD),
    ("beside unmap", BESIDE_UNMAP),
    ("beside a change of rights", BESIDE_RIGHTS),
    ("two forks", TWO_FORKS),
    ("a grandchild", GRANDCHILD),
    ("the other space ends", THE_OTHER_ENDS),
];

/// Every scenario, however the page is copied and whoever holds the lock for a fill. Each frame that is asked for
/// may be refused or not, so the orders in which there is enough are all in here.
#[test]
fn nothing_is_lost_in_any_order() {
    let ways = [(true, true), (true, false), (false, false)];
    let ways = ways.into_iter().flat_map(|way| [(way, false), (way, true)]);
    let ways = ways.flat_map(|way| [(way, false), (way, true)]);
    for (((copies_first, swaps_at_once), fills_together), tells_everybody) in ways {
        let way = Way {
            copies_first,
            swaps_at_once,
            fills_together,
            tells_everybody,
        };
        let mut all = 0;
        for (name, threads) in ALL {
            let setup = Setup {
                threads,
                way,
                mistake: None,
                memory_may_run_out: true,
            };
            let found = explore(&setup);
            assert!(
                found.wrong.is_empty(),
                "{name}, {way:?}: {:#?}",
                found.wrong
            );
            // However they meet, nobody copies a page twice in one space.
            let spaces = 1 + threads.iter().map(|(space, _)| *space).max().unwrap_or(0);
            let most = found.costs.iter().map(|cost| cost.copies).max();
            assert!(most <= Some(spaces), "{name}, {way:?}: {most:?} copies");
            all += found.states
        }
        println!("HOLDS {way:?}: {all} states")
    }
}

/// A CPU that nobody tells of the new right may keep the old entry for as long as it likes. It has a test of its own because it
/// has by far the most orders, and what a lack of memory does is above.
#[test]
fn an_old_entry_does_no_harm() {
    for way in [PLAIN, ON_ARM64] {
        let found = explore(&Setup {
            threads: AN_OLD_ENTRY,
            way,
            mistake: None,
            memory_may_run_out: false,
        });
        assert!(found.wrong.is_empty(), "{way:?}: {:#?}", found.wrong);
        println!("HOLDS {way:?}: {} states", found.states)
    }
}

/// What each mistake does, with the shortest way there.
#[test]
fn every_mistake_shows() {
    for (mistake, threads, want) in [
        (SharesBeforeTheFlush, TWO_THREADS, OTHERS),
        (BreaksBesideAnother, TWO_THREADS, STRAIGHT),
        (BreaksBesideAnotherUnchecked, TWO_WRITERS, LOST),
        (TrustsItsFirstLook, TWO_THREADS, LOST),
        (BreakDoesntFlush, TWO_THREADS, OLD),
        (GoesStraightOver, THREE_THREADS, OLD),
        (CountGoesBeforeTheFlush, ALL_THREE, OLD),
        (RaisedRightDoesntFlush, THE_OTHER_ENDS, STUCK),
        (ARefusedCpuKeepsItsEntry, THE_OTHER_ENDS, STUCK),
        (ProtectOpensSharedPages, BESIDE_RIGHTS, OTHERS),
        (NobodyCounts, PARENT_AND_CHILD, OTHERS),
        (UnmapGivesBackEarly, BESIDE_UNMAP, FREE),
        (ForkLowersNothing, PARENT_AND_CHILD, OTHERS),
    ] {
        let setup = Setup {
            threads,
            way: if mistake == RaisedRightDoesntFlush {
                ON_ARM64
            } else {
                PLAIN
            },
            mistake: Some(mistake),
            memory_may_run_out: false,
        };
        let wrong = explore(&setup).wrong;
        let kinds: Vec<_> = wrong.keys().collect();
        let story = wrong.get(want);
        let story =
            story.unwrap_or_else(|| panic!("{mistake:?} should show as {want:?}: {kinds:?}"));
        println!("SHOWS {mistake:?}: {kinds:?}\n{want}:\n  {story}")
    }
}

fn costs(threads: Threads, way: Way, mistake: Option<Mistake>) -> BTreeSet<Cost> {
    let setup = Setup {
        threads,
        way,
        mistake,
        memory_may_run_out: false,
    };
    let found = explore(&setup);
    assert!(found.wrong.is_empty(), "{:#?}", found.wrong);
    found.costs
}
/// If nobody meets anybody, the costs are the same in every order. They are what the ladder counts for one page,
/// the fork's own flush included.
#[test]
fn what_a_page_costs() {
    let table: [(&str, Threads, [u8; 3]); 9] = [
        (
            "nobody writes, and the child reads",
            &[(0, &[Fork(1), Read]), (1, &[Read])],
            [1, 1, 0],
        ),
        (
            "the parent writes, and the child lives",
            &[(0, &[Fork(1), Write]), (1, &[After(0)])],
            [1, 2, 1],
        ),
        (
            "then the child does too",
            &[(0, &[Fork(1), Write]), (1, &[After(0), Write])],
            [2, 2, 1],
        ),
        (
            "the child writes",
            &[(0, &[Fork(1), After(1)]), (1, &[Write])],
            [1, 1, 1],
        ),
        (
            "the child reads, and then writes",
            &[(0, &[Fork(1), After(1)]), (1, &[Read, Write])],
            [2, 2, 1],
        ),
        (
            "then the parent does too",
            &[(0, &[Fork(1), After(1), Write]), (1, &[Write])],
            [2, 2, 1],
        ),
        (
            "the child ends, and the parent writes",
            &[(0, &[Fork(1), After(1), Write]), (1, &[Read])],
            [2, 2, 0],
        ),
        (
            "two forks, and nobody writes",
            &[(0, &[Fork(1), Fork(2)]), (1, &[After(0)]), (2, &[After(0)])],
            [0, 1, 0],
        ),
        (
            "a write between two forks",
            &[
                (0, &[Fork(1), Write, Fork(2)]),
                (1, &[After(0)]),
                (2, &[After(0)]),
            ],
            [1, 3, 1],
        ),
    ];
    for (what, threads, [faults, flushes, copies]) in table {
        let want = Cost {
            faults,
            flushes,
            copies,
        };
        assert_eq!(
            costs(threads, ON_ARM64, None),
            BTreeSet::from([want]),
            "{what}, on arm64"
        );
        // These two get their own page's right back. Then nobody flushes. But a CPU may look ahead between its fault and the new
        // entry, and find the old one: once more, and never twice.
        let raises = [
            "then the parent does too",
            "the child ends, and the parent writes",
        ];
        let want = if raises.contains(&what) {
            let flushes = flushes - 1;
            [faults, faults + 1].map(|faults| Cost {
                faults,
                flushes,
                copies,
            })
        } else {
            [want; 2]
        };
        assert_eq!(costs(threads, PLAIN, None), BTreeSet::from(want), "{what}")
    }
}
/// Parent and child write at once: each may find two that have the page, and then both copy it. So a test must not
/// count on one copy, unless it keeps the two apart.
#[test]
fn two_that_meet_may_both_copy() {
    let costs = costs(PARENT_AND_CHILD, PLAIN, None);
    let copies: BTreeSet<u8> = costs.iter().map(|cost| cost.copies).collect();
    assert_eq!(copies, BTreeSet::from([1, 2]))
}
/// A right that comes back needs the lock alone too. Otherwise whoever faults meanwhile is told to go on, and faults
/// again, until the flush is over.
#[test]
fn a_right_raised_beside_others_costs_faults() {
    let most = |mistake| {
        costs(THE_OTHER_ENDS, ON_ARM64, mistake)
            .iter()
            .map(|cost| cost.faults)
            .max()
    };
    let (alone, beside) = (most(None), most(Some(RaisesBesideOthers)));
    println!("at most {alone:?} faults alone, and {beside:?} beside others");
    assert!(beside > alone)
}
