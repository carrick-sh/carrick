//! A file that is a pipe with a name: who makes its pipe, and who takes it away (#5819, 6.7).
//!
//! **It runs the library's own `fifo.rs` and `at_file.rs`,** compiled in here by their paths, with the kernel's own pipe. That two who wait for each other's end find each
//! other in every order is the kernel's to show: `model/named_pipes.rs` there.
use super::{
    at_file::AtAFile,
    fifo::{Ends, Fifo, Fifos, NewPipe, OpenEnd, Opened, OpensTo},
    machine::{beside, join_all, nothing_is_left, runs, start_with},
    platform::{Loom, World, top, whole},
};
use carrick_arch::Pages;
use carrick_kernel::{
    drain_here, finishes,
    pipe::{Others, Pipes},
};
use carrick_mem::{Pool, Ref, Tally};
use carrick_sync::{Ended, Until};
use std::{boxed::Box, cell::Cell, rc::Rc};

carrick_kernel::scenarios! {
    one_after_the_other = one_after_the_other::<SHIPS>, None;
    a_third_one_behind_two_at_once = a_third_one_behind_two_at_once::<SHIPS>, Some(2);
    two_open_at_once = two_open_at_once::<SHIPS>, Some(2);
    one_goes_as_another_comes = one_goes_as_another_comes::<SHIPS>, Some(3);
    one_who_waits_is_killed = one_who_waits_is_killed::<SHIPS>, Some(2);
}

/// A file, and a thread for each CPU.
struct File<const SHIPS: bool> {
    note: Ref<AtAFile<Loom<SHIPS>>>,
    from: &'static Fifos<Loom<SHIPS>>,
    pipes: &'static Pipes<Loom<SHIPS>>,
    by: Ref<Tally<Loom<SHIPS>>>,
    world: &'static World<SHIPS>,
}
impl<const SHIPS: bool> Clone for File<SHIPS> {
    fn clone(&self) -> Self {
        File {
            note: self.note.clone(),
            from: self.from,
            pipes: self.pipes,
            by: self.by.clone(),
            world: self.world,
        }
    }
}
type Got<const SHIPS: bool> = Result<Opened<Loom<SHIPS>>, OpenEnd>;
const MAIN: usize = 0;
impl<const SHIPS: bool> File<SHIPS> {
    fn new() -> Self {
        start_with::<SHIPS>(1024, |_, _| Ok(()));
        // They stay until the next order has begun, as the machine does.
        let world: &'static World<SHIPS> = Box::leak(Box::new(World::new()));
        runs(world.me(MAIN));
        let notes: &'static Pool<_> = Box::leak(Box::new(Pool::new::<Loom<SHIPS>>()));
        File {
            note: Ref::new(&mut top(), notes, AtAFile::new()).expect("there is memory"),
            from: Box::leak(Box::default()),
            pipes: Box::leak(Box::default()),
            by: Tally::new(&mut top()).expect("there is memory"),
            world,
        }
    }
    /// The first who asks makes it.
    fn pipe(&self) -> Ref<Fifo<Loom<SHIPS>>> {
        (self.note.pipe(&mut top(), self.from)).expect("there is memory")
    }
    fn open(&self, who: usize, to: OpensTo, until: Option<Until>) -> Got<SHIPS> {
        let new = NewPipe {
            from: self.pipes,
            room: Pages(1),
            by: &self.by,
        };
        let me = self.world.me(who);
        Fifo::opens(&self.pipe(), &mut top(), &me, to, &new, until)
    }
    /// It may wait for the other end.
    fn waits(&self, who: usize, to: OpensTo) -> Got<SHIPS> {
        self.open(who, to, Some(Until::default()))
    }
    /// `O_NONBLOCK`.
    fn at_once(&self, who: usize, to: OpensTo) -> Got<SHIPS> {
        self.open(who, to, None)
    }
    /// The next CPU does this.
    fn beside(&self, who: usize, f: impl FnOnce(&Self) + 'static) {
        let it = self.clone();
        beside::<SHIPS>(move || {
            runs(it.world.me(who));
            f(&it);
            drop(it);
            goes_back::<SHIPS>()
        })
    }
    #[track_caller]
    fn is_unused(&self) {
        let unused = self.pipe().is_unused(&mut top());
        assert!(unused, "nobody has it open, and its pipe is still there")
    }
    fn ends(self) {
        goes_back::<SHIPS>();
        join_all::<SHIPS>();
        self.is_unused();
        drop(self);
        drain_here::<Loom<SHIPS>>(&mut top().lend());
        nothing_is_left::<SHIPS>()
    }
}
/// Its call is over.
fn goes_back<const SHIPS: bool>() {
    finishes::<Loom<SHIPS>>(&mut top().lend());
    drain_here::<Loom<SHIPS>>(&mut top().lend())
}
/// As its open file does at its end.
fn closes<const SHIPS: bool>(opened: Opened<Loom<SHIPS>>) {
    opened.close(&mut top().lend());
    drop(opened);
    drain_here::<Loom<SHIPS>>(&mut top().lend())
}
/// Whom its reading end sees.
#[track_caller]
fn sees<const SHIPS: bool>(opened: &Opened<Loom<SHIPS>>) -> Others {
    match opened.ends() {
        Ends::Reads(end) | Ends::Both(end, _) => end.look(&mut top()).others,
        Ends::Writes(_) => panic!("it only writes"),
    }
}

/// One CPU. Linux says the same: `named_pipes` in the ladder has asked.
fn one_after_the_other<const SHIPS: bool>() {
    let it = File::<SHIPS>::new();
    let refused = it.at_once(MAIN, OpensTo::Write);
    assert!(matches!(refused, Err(OpenEnd::NobodyReads)), "nobody reads");
    it.is_unused();
    let reader = it.at_once(MAIN, OpensTo::Read).expect("it doesn't wait");
    assert_eq!(sees(&reader), Others::NotYet, "nobody has come");
    let writer = it.at_once(MAIN, OpensTo::Write).expect("somebody reads");
    assert_eq!(sees(&reader), Others::There, "both have the same pipe");
    closes(reader);
    closes(writer);
    it.is_unused();
    // A new pipe, and both ends by one open.
    let both = it
        .waits(MAIN, OpensTo::ReadAndWrite)
        .expect("it never waits");
    assert_eq!(sees(&both), Others::There, "it is there itself");
    let reader = it.waits(MAIN, OpensTo::Read).expect("somebody writes");
    closes(both);
    assert_eq!(sees(&reader), Others::Gone, "the only writer has gone");
    let writer = it.waits(MAIN, OpensTo::Write).expect("somebody reads");
    let both = it
        .waits(MAIN, OpensTo::ReadAndWrite)
        .expect("it never waits");
    closes(reader);
    closes(both);
    let Ends::Writes(end) = writer.ends() else {
        panic!("it only writes")
    };
    let sees = end.look(&mut top()).others;
    assert_eq!(sees, Others::Gone, "both readers have gone");
    closes(writer);
    it.ends()
}
/// Two open it at once, and neither waits. Both have the same pipe, and so has whoever comes behind them.
fn a_third_one_behind_two_at_once<const SHIPS: bool>() {
    let it = File::<SHIPS>::new();
    let both = |it: &File<SHIPS>, who| it.at_once(who, OpensTo::ReadAndWrite);
    let other: Rc<Cell<Option<Opened<_>>>> = Rc::default();
    let keeps = other.clone();
    it.beside(1, move |it| keeps.set(both(it, 1).ok()));
    let first = both(&it, MAIN).expect("it never waits");
    join_all::<SHIPS>();
    let second = other.take().expect("it never waits");
    let reader = it.at_once(MAIN, OpensTo::Read).expect("it doesn't wait");
    closes(first);
    assert_eq!(sees(&reader), Others::There, "the second has the same pipe");
    closes(second);
    assert_eq!(sees(&reader), Others::Gone, "nobody writes any more");
    closes(reader);
    it.ends()
}
/// Nobody has it open. One opens it to read and one to write, and each waits for the other.
fn two_open_at_once<const SHIPS: bool>() {
    let it = File::<SHIPS>::new();
    it.beside(1, |it| {
        closes(it.waits(1, OpensTo::Write).expect("somebody reads"))
    });
    closes(it.waits(MAIN, OpensTo::Read).expect("somebody writes"));
    it.ends()
}
/// The only one who has it open closes it, and beside that somebody else opens it twice. Those two find each other, in the old pipe or in a new one.
fn one_goes_as_another_comes<const SHIPS: bool>() {
    let it = File::<SHIPS>::new();
    let first = it.at_once(MAIN, OpensTo::Read).expect("it doesn't wait");
    it.beside(1, |it| {
        let reader = it.at_once(1, OpensTo::Read).expect("it doesn't wait");
        let writer = it.at_once(1, OpensTo::Write).expect("somebody reads");
        assert_eq!(sees(&reader), Others::There, "both have the same pipe");
        closes(writer);
        closes(reader)
    });
    closes(first);
    it.ends()
}
/// One waits for somebody who writes, and is killed. Another one comes beside that and mustn't wait. Neither of them leaves anything at the file.
fn one_who_waits_is_killed<const SHIPS: bool>() {
    let it = File::<SHIPS>::new();
    it.beside(1, |it| match it.waits(1, OpensTo::Read) {
        Ok(opened) => closes(opened),
        Err(why) => assert!(matches!(why, OpenEnd::Ended(Ended::Killed(_))), "{why:?}"),
    });
    it.world.word[1].kill(&mut top());
    match it.at_once(MAIN, OpensTo::Write) {
        Ok(opened) => closes(opened),
        Err(why) => assert!(matches!(why, OpenEnd::NobodyReads), "{why:?}"),
    }
    it.ends()
}
