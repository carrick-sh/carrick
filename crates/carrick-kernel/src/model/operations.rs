//! An operation on a pipe that goes on after its call has returned (#5219). These scenarios came before the code, and
//! run it now.
//!
//! A program asks for bytes of a pipe, or gives some, and its call never waits. What can't be done at once stands in a row, an entry in a
//! [lookout](crate::lookout) waits for the pipe, and one hidden thread for each program goes on with it. The program hears of the end at a place
//! that it has named.
//!
//! **All of it is the kernel's own,** and so is the hidden thread's life in its process, where a scenario has a whole one. A page that comes from far
//! away is a gate here, and a try waits there before it copies.
//!
//! **What this leaves out.** An operation has one piece of memory. Nobody runs out of memory. A program has two threads of its own at most, and the hidden one.
//! A lookout tells one hidden thread, so nothing is ever left for the kernel's thread that does the rests. Loom switches threads by force only as often as
//! the list below says: with the kernel's own pipe and lookout, nobody can try all orders. It's twice with two CPUs, and once with three. Each case still
//! happens: every scenario has a planted mistake that only an order of that case notices.
use super::{
    machine::{
        beside, has_closed, have_pages, join_all, kernel, nothing_is_left, reach, run_all,
        run_the_first, runs, runs_beside, start_with, wait_for,
    },
    pipes::{HERE, Program, has_two_pages, letter},
    plain::{self, exited},
    platform::{Loom, World, top, whole},
};
use crate::{
    Add, Cx, Kill, drain_here, finishes,
    operations::{
        AllOperations, By, Here, HowItEnds, NewOperation, NotBegun, Operations, Pieces, Side, Why,
    },
    pipe::{Begins, End, Moved, Pipes, Reader, Writer},
    shown::Rests,
};
use carrick_arch::{PAGE, Pages};
use carrick_mem::{Pool, Pooled, Ref, Space, Tally, UserRange, as_dyn};
use carrick_sync::{At, Drain, Gate, ObjectL, Top, Until};
pub use parts::{Its as OpNr, NeedsPage, waits_for};
use parts::{Page, Place, Tells, Told};
use std::{any::Any, boxed::Box, cell::RefCell, rc::Rc, sync::Arc, vec, vec::Vec};

mod parts;

crate::scenarios! {
    news_before_the_entry = news_before_the_entry::<SHIPS>, Some(1);
    a_read_of_nothing = a_read_of_nothing::<SHIPS>, Some(1);
    a_cancel_beside_the_try = a_cancel_beside_the_try::<SHIPS>, Some(2);
    a_cancel_at_a_drain = a_cancel_at_a_drain::<SHIPS>, Some(2);
    a_cancel_at_a_drain_beside_the_way_out = a_cancel_at_a_drain_beside_the_way_out::<SHIPS>, Some(2);
    a_cancel_of_half_a_write = a_cancel_of_half_a_write::<SHIPS>, Some(2);
    two_reads_and_bytes_for_one = two_reads_and_bytes_for_one::<SHIPS>, Some(2);
    a_second_one_beside_the_first_try = a_second_one_beside_the_first_try::<SHIPS>, Some(1);
    the_last_handle_beside_the_try = the_last_handle_beside_the_try::<SHIPS>, Some(2);
    the_last_handle_beside_the_try_once = the_last_handle_beside_the_try::<SHIPS>, Some(1);
    a_call_behind_the_last_handle = a_call_behind_the_last_handle::<SHIPS>, Some(2);
    a_call_behind_the_last_handle_once = a_call_behind_the_last_handle::<SHIPS>, Some(1);
    two_wait_as_the_last_handle_goes = two_wait_as_the_last_handle_goes::<SHIPS>, Some(1);
    one_side_in_two_programs = one_side_in_two_programs::<SHIPS>, Some(1);
    the_program_ends_beside_the_copy = the_program_ends_beside_the_copy::<SHIPS>, Some(2);
    the_program_ends_as_a_page_is_awaited = the_program_ends_as_a_page_is_awaited::<SHIPS>, Some(2);
    the_place_goes_first = the_place_goes_first::<SHIPS>, Some(2);
    the_place_goes_first_once = the_place_goes_first::<SHIPS>, Some(1);
    two_first_ones_at_once = two_first_ones_at_once::<SHIPS>, Some(1);
    a_blocked_writer_and_a_second_pipe = a_blocked_writer_and_a_second_pipe::<SHIPS>, Some(1);
    a_long_write_and_another_one = a_long_write_and_another_one::<SHIPS>, Some(1);
    the_last_thread_goes_as_it_sleeps = the_last_thread_goes::<false, SHIPS>, Some(2);
    the_last_thread_goes_and_a_kill_comes = the_last_thread_goes::<true, SHIPS>, Some(1);
    an_exec_and_a_new_first_one = an_exec_and_a_new_first_one::<SHIPS>, Some(1);
    a_call_beside_the_way_out = a_call_beside_the_way_out::<SHIPS>, Some(2);
    the_program_ends_beside_a_first_try = the_program_ends_beside_a_first_try::<SHIPS>, Some(1);
    two_first_reads_at_one_side = two_first_reads_at_one_side::<SHIPS>, Some(1);
    a_call_tries_and_the_thread_comes = a_call_tries_and_the_thread_comes::<SHIPS>, Some(1);
    a_blocked_reader_at_the_same_pipe = a_blocked_reader_at_the_same_pipe::<SHIPS>, Some(1);
}

type S<const SHIPS: bool> = Loom<SHIPS>;
type Its<const SHIPS: bool> = Ref<Operations<S<SHIPS>>>;

/// The machine of one order. This CPU has the first program, whose threads are 0 and 1, or another program's thread is 1. What stays until the next
/// order is leaked, as the machine does.
struct Stage<const SHIPS: bool> {
    world: &'static World<SHIPS>,
    from: &'static AllOperations<S<SHIPS>>,
    places: &'static Pool<Place<S<SHIPS>>>,
    tells: &'static Pool<Tells<S<SHIPS>>>,
    pipes: &'static Pipes<S<SHIPS>>,
    by: Ref<Tally<S<SHIPS>>>,
}
impl<const SHIPS: bool> Stage<SHIPS> {
    /// Another thread of the same program.
    fn sibling(&self, n: usize, of: &Program<SHIPS>) -> Program<SHIPS> {
        let (me, space) = (self.world.me(n), of.space.clone());
        Program { me, space }
    }
    /// Nobody launches a program there.
    fn new() -> Self {
        Self::with(|_, _| Ok(()))
    }
    fn with(kinds: Add<S<SHIPS>>) -> Self {
        start_with::<SHIPS>(1024, kinds);
        have_pages();
        let world: &'static World<SHIPS> = Box::leak(Box::new(World::new()));
        runs(world.me(0));
        let rests: &'static Rests<S<SHIPS>> = Box::leak(Box::default());
        let from = AllOperations::new(&mut top(), rests, 100).expect("memory");
        Stage {
            world,
            from: Box::leak(Box::new(from)),
            places: Box::leak(Box::new(Pool::new::<S<SHIPS>>())),
            tells: Box::leak(Box::new(Pool::new::<S<SHIPS>>())),
            pipes: Box::leak(Box::default()),
            by: Tally::new(&mut top()).expect("there is memory"),
        }
    }
    fn program(&self, n: usize) -> Program<SHIPS> {
        Program::new(self.world, n)
    }
    /// Room for one page.
    fn pipe(&self) -> (Arc<Reader<S<SHIPS>>>, Arc<Writer<S<SHIPS>>>) {
        let ends = self.pipes.open(&mut top(), Pages(1), &self.by);
        let (reader, writer) = ends.expect("there is memory");
        (Arc::new(reader), Arc::new(writer))
    }
    fn reads(&self, end: &Arc<Reader<S<SHIPS>>>) -> Ref<Side<S<SHIPS>>> {
        Side::reads(&mut top(), self.from, end).expect("there is memory")
    }
    fn writes(&self, end: &Arc<Writer<S<SHIPS>>>) -> Ref<Side<S<SHIPS>>> {
        Side::writes(&mut top(), self.from, end).expect("there is memory")
    }
    fn operations(&self, of: &Program<SHIPS>) -> Its<SHIPS> {
        let its = Operations::new(&mut top(), &of.me, self.from, self.by.clone());
        drains::<SHIPS>();
        its.expect("there is memory")
    }
    /// An operation that tells this place of its end, with that number.
    fn op(
        &self,
        its: &Its<SHIPS>,
        nr: u8,
        memory: UserRange,
        place: &Ref<Place<S<SHIPS>>>,
    ) -> NewOperation<S<SHIPS>> {
        let (nr, place) = (OpNr(nr), place.clone());
        let tells = Ref::new(&mut top(), self.tells, Tells { nr, place }).expect("memory");
        let memory = Pieces::one(&mut top(), memory).expect("there is memory");
        let ends = as_dyn!(tells, dyn crate::operations::Ends<S<SHIPS>>);
        its.operation(&mut top(), memory, ends)
            .expect("there is memory")
    }
    fn place(&self) -> Ref<Place<S<SHIPS>>> {
        let place = Place {
            told: Gate::new(Told::default()),
            last: Arc::default(),
        };
        Ref::new(&mut top(), self.places, place).expect("there is memory")
    }
    /// Its hidden thread, on a CPU of its own. It's the thread with this number, and lives until somebody kills it.
    fn has_a_thread(&self, n: usize, operations: &Its<SHIPS>, of: &Program<SHIPS>) {
        let (world, its, space) = (self.world, operations.clone(), of.space.clone());
        beside::<SHIPS>(move || {
            let me = world.me(n);
            runs(world.me(n));
            its.goes_round(&mut Here {
                at: &mut top(),
                me: &me,
                space: &space,
            });
            its.lets_go(&mut top());
            drop((its, space));
            drains::<SHIPS>()
        })
    }
    /// The hidden thread goes, and nothing is left of all this.
    fn over(self, n: usize, operations: Its<SHIPS>, rest: impl Sized) {
        self.world.word[n].kill(&mut top());
        join_all::<SHIPS>();
        self.ends_with([operations], rest)
    }
    fn ends_with(self, operations: impl Into<Vec<Its<SHIPS>>>, rest: impl Sized) {
        let operations = operations.into();
        for its in &operations {
            assert!(
                its.is_empty(&mut top()),
                "an operation stays, and its program has gone"
            )
        }
        drop((operations, rest, self.by));
        drains::<SHIPS>();
        nothing_is_left::<SHIPS>()
    }
}
fn drains<const SHIPS: bool>() {
    drain_here::<S<SHIPS>>(&mut top().lend())
}
/// So many bytes of the program's own memory, from there.
#[expect(
    clippy::disallowed_methods,
    reason = "a test says itself where its bytes are"
)]
fn bytes(from: usize, len: usize) -> UserRange {
    UserRange::new(HERE + from as u64, len).expect("a program's address")
}
const GOES_ON: &str = "nobody ends the program, and it has a handle";
type Ends = Vec<(OpNr, HowItEnds)>;
impl<const SHIPS: bool> Program<SHIPS> {
    fn begins(
        &self,
        its: &Its<SHIPS>,
        side: &Ref<Side<S<SHIPS>>>,
        op: NewOperation<S<SHIPS>>,
    ) -> Result<(), NotBegun> {
        let begun = its.begins(&mut self.here(&mut top()), side, op);
        drains::<SHIPS>();
        begun
    }
    fn here<'a, 't>(&'a self, at: &'a mut At<'t, Top>) -> Here<'a, 't, S<SHIPS>> {
        let (me, space) = (&self.me, &*self.space);
        Here { at, me, space }
    }
    fn cancels(&self, its: &Its<SHIPS>, side: &Ref<Side<S<SHIPS>>>, nr: crate::operations::OpNr) {
        let is_here = its.cancels(&mut self.here(&mut top()), side, nr);
        drains::<SHIPS>();
        // The hidden thread may have been faster.
        let _ = is_here;
    }
    /// Sleeps until so many of its operations have ended.
    fn hears(&self, place: &Ref<Place<S<SHIPS>>>, many: usize) -> Ends {
        let ends = place
            .told
            .wait(&mut top(), &self.me, many, Until::default());
        ends.expect("nobody ends it")
    }
    /// What is there now, and it waits for nobody.
    fn looks(&self, from: &Reader<S<SHIPS>>) -> Moved {
        let to = &mut self.memory(PAGE, PAGE);
        from.read(&mut top(), &self.me, to, Begins::New, |_| None)
    }
    fn first_bytes(&self, many: usize) -> Vec<u8> {
        let mut own = vec![0; many];
        self.memory(0, many)
            .get(&mut top(), &self.me, &carrick_wire::Racy::of(&mut own))
            .expect("its own");
        own
    }
}
fn done(nr: u8, bytes: usize) -> (OpNr, HowItEnds) {
    ended(nr, bytes, Why::Done)
}
fn ended(nr: u8, bytes: usize, why: Why) -> (OpNr, HowItEnds) {
    (OpNr(nr), HowItEnds { bytes, why })
}
/// Another program writes a byte.
fn a_byte_comes<const SHIPS: bool>(writer: &Program<SHIPS>, to: &Writer<S<SHIPS>>) {
    let wrote = writer.writes(to, 1);
    assert!(matches!(wrote, End::Done), "{wrote:?}");
    drains::<SHIPS>()
}

/// A thread, and nothing else, on a CPU of its own.
fn beside_as<const SHIPS: bool>(
    world: &'static World<SHIPS>,
    n: usize,
    does: impl FnOnce() + 'static,
) {
    beside::<SHIPS>(move || {
        runs(world.me(n));
        does();
        drains::<SHIPS>()
    })
}

/// A byte comes as a program asks for one. Wherever that is between the call's own look and the entry, the program hears of it.
fn news_before_the_entry<const SHIPS: bool>() {
    let stage = Stage::<SHIPS>::new();
    let [first, second] = [0, 2].map(|n| stage.program(n));
    let (reader, writer) = stage.pipe();
    let (side, its, place) = (
        stage.reads(&reader),
        stage.operations(&first),
        stage.place(),
    );
    stage.has_a_thread(1, &its, &first);
    beside_as::<SHIPS>(stage.world, 2, move || a_byte_comes(&second, &writer));
    let op = stage.op(&its, 1, bytes(0, 1), &place);
    first.begins(&its, &side, op).expect(GOES_ON);
    assert_eq!(first.hears(&place, 1), [done(1, 1)], "how it ended");
    assert_eq!(first.first_bytes(1), [letter(2)], "what has come");
    stage.over(1, its, (first, side, place, reader))
}
/// A program asks for no bytes, only to hear when some are there. One comes, wherever that is beside the call. It's over with none, and the byte is
/// still there.
fn a_read_of_nothing<const SHIPS: bool>() {
    let stage = Stage::<SHIPS>::new();
    let [first, second] = [0, 2].map(|n| stage.program(n));
    let (reader, writer) = stage.pipe();
    let (side, its, place) = (
        stage.reads(&reader),
        stage.operations(&first),
        stage.place(),
    );
    stage.has_a_thread(1, &its, &first);
    beside_as::<SHIPS>(stage.world, 2, move || a_byte_comes(&second, &writer));
    let op = stage.op(&its, 1, bytes(0, 0), &place);
    first.begins(&its, &side, op).expect(GOES_ON);
    assert_eq!(first.hears(&place, 1), [done(1, 0)], "how it ended");
    let next = first.looks(&reader).bytes;
    assert_eq!(next, 1, "a read of nothing is over, and nothing is there");
    stage.over(1, its, (first, side, place, reader))
}
/// A byte comes, and the program wants its operation no more. Either the program has the byte, or it's still in the pipe.
fn a_cancel_beside_the_try<const SHIPS: bool>() {
    let stage = Stage::<SHIPS>::new();
    let first = stage.program(0);
    let (reader, writer) = stage.pipe();
    let (side, its, place) = (
        stage.reads(&reader),
        stage.operations(&first),
        stage.place(),
    );
    let op = stage.op(&its, 1, bytes(0, 1), &place);
    let nr = op.nr();
    first.begins(&its, &side, op).expect(GOES_ON);
    stage.has_a_thread(1, &its, &first);
    a_byte_comes(&first, &writer);
    first.cancels(&its, &side, nr);
    let ends = first.hears(&place, 1);
    let has = match ends[..] {
        [one] if one == done(1, 1) => 1,
        [one] if one == ended(1, 0, Why::Cancelled) => 0,
        _ => panic!("how it ended: {ends:?}"),
    };
    let left = first.looks(&reader).bytes;
    assert_eq!(has + left, 1, "a byte is lost, or there twice");
    stage.over(1, its, (first, side, place, reader, writer))
}
/// Something that belongs to another program, and an operation is for it. Its last count goes at a drain point, where nobody may sleep, and calls that off.
struct IsFor<const SHIPS: bool> {
    its: Its<SHIPS>,
    side: Ref<Side<S<SHIPS>>>,
    nr: crate::operations::OpNr,
}
impl<const SHIPS: bool> Pooled for IsFor<SHIPS> {
    fn last(&mut self, at: &mut At<'_, Drain>) {
        // It may be over by now.
        let _ = self.its.calls_off(at, &self.side, self.nr);
    }
}
impl<const SHIPS: bool> IsFor<SHIPS> {
    fn new(its: &Its<SHIPS>, side: &Ref<Side<S<SHIPS>>>, nr: crate::operations::OpNr) -> Ref<Self> {
        let from: &'static Pool<Self> = Box::leak(Box::new(Pool::new::<S<SHIPS>>()));
        let (its, side) = (its.clone(), side.clone());
        Ref::new(&mut top(), from, IsFor { its, side, nr }).expect("there is memory")
    }
}
/// As above, and the cancel comes from a drain point, for a program that isn't this CPU's.
fn a_cancel_at_a_drain<const SHIPS: bool>() {
    let stage = Stage::<SHIPS>::new();
    let first = stage.program(0);
    let (reader, writer) = stage.pipe();
    let (side, its, place) = (
        stage.reads(&reader),
        stage.operations(&first),
        stage.place(),
    );
    let op = stage.op(&its, 1, bytes(0, 1), &place);
    let is_for = IsFor::new(&its, &side, op.nr());
    first.begins(&its, &side, op).expect(GOES_ON);
    stage.has_a_thread(1, &its, &first);
    a_byte_comes(&first, &writer);
    drop(is_for);
    drains::<SHIPS>();
    let ends = first.hears(&place, 1);
    let has = match ends[..] {
        [one] if one == done(1, 1) => 1,
        [one] if one == ended(1, 0, Why::Cancelled) => 0,
        _ => panic!("how it ended: {ends:?}"),
    };
    let left = first.looks(&reader).bytes;
    assert_eq!(has + left, 1, "a byte is lost, or there twice");
    stage.over(1, its, (first, side, place, reader, writer))
}
/// The same as the program ends. Its hidden thread takes all that waits, and the cancel one of them. Each goes once, nobody is told, and nothing stays.
fn a_cancel_at_a_drain_beside_the_way_out<const SHIPS: bool>() {
    let stage = Stage::<SHIPS>::new();
    let first = stage.program(0);
    let (reader, writer) = stage.pipe();
    let (side, its, place) = (
        stage.reads(&reader),
        stage.operations(&first),
        stage.place(),
    );
    let [op, other] = [1, 2].map(|nr| stage.op(&its, nr, bytes(0, 1), &place));
    let is_for = IsFor::new(&its, &side, op.nr());
    for op in [op, other] {
        first.begins(&its, &side, op).expect(GOES_ON)
    }
    stage.has_a_thread(1, &its, &first);
    stage.world.word[1].kill(&mut top());
    drop(is_for);
    drains::<SHIPS>();
    join_all::<SHIPS>();
    let heard = heard(&place);
    assert!(
        heard.is_empty(),
        "a program that has ended hears of an operation: {heard:?}"
    );
    stage.ends_with([its], (first, side, place, reader, writer))
}
/// Half of a long write is in the pipe, and the program wants no more of it. It hears how much is in.
fn a_cancel_of_half_a_write<const SHIPS: bool>() {
    let stage = Stage::<SHIPS>::new();
    let first = stage.program(0);
    let (reader, writer) = stage.pipe();
    let (side, its, place) = (
        stage.writes(&writer),
        stage.operations(&first),
        stage.place(),
    );
    stage.has_a_thread(1, &its, &first);
    let op = stage.op(&its, 1, bytes(0, PAGE + 1), &place);
    let nr = op.nr();
    first.begins(&its, &side, op).expect(GOES_ON);
    first.cancels(&its, &side, nr);
    assert_eq!(
        first.hears(&place, 1),
        [ended(1, PAGE, Why::Cancelled)],
        "how much is in"
    );
    stage.over(1, its, (first, side, place, reader, writer))
}
/// Two reads of one byte each, and one byte comes. The first one has it, and the second one waits on until there is another.
fn two_reads_and_bytes_for_one<const SHIPS: bool>() {
    let stage = Stage::<SHIPS>::new();
    let first = stage.program(0);
    let (reader, writer) = stage.pipe();
    let (side, its, place) = (
        stage.reads(&reader),
        stage.operations(&first),
        stage.place(),
    );
    for nr in [1, 2] {
        let op = stage.op(&its, nr, bytes(nr.into(), 1), &place);
        first.begins(&its, &side, op).expect(GOES_ON)
    }
    stage.has_a_thread(1, &its, &first);
    a_byte_comes(&first, &writer);
    assert_eq!(first.hears(&place, 1), [done(1, 1)], "who has the first");
    a_byte_comes(&first, &writer);
    let both = [done(1, 1), done(2, 1)];
    assert_eq!(first.hears(&place, 2), both, "who has the second");
    stage.over(1, its, (first, side, place, reader, writer))
}
/// A call tries its own operation, and there is a byte for it. Meanwhile another thread's read lines up behind it. That one isn't forgotten, though
/// the hidden thread has never had anything to do.
fn a_second_one_beside_the_first_try<const SHIPS: bool>() {
    let stage = Stage::<SHIPS>::new();
    let first = stage.program(0);
    let (reader, writer) = stage.pipe();
    let (side, its, place) = (
        stage.reads(&reader),
        stage.operations(&first),
        stage.place(),
    );
    a_byte_comes(&first, &writer);
    stage.has_a_thread(1, &its, &first);
    let sibling = stage.sibling(2, &first);
    let op = stage.op(&its, 2, bytes(2, 1), &place);
    let all = (its.clone(), side.clone());
    beside_as::<SHIPS>(stage.world, 2, move || {
        let (its, side) = all;
        sibling.begins(&its, &side, op).expect(GOES_ON)
    });
    let op = stage.op(&its, 1, bytes(1, 1), &place);
    first.begins(&its, &side, op).expect(GOES_ON);
    a_byte_comes(&first, &writer);
    let ends = first.hears(&place, 2);
    let both = [done(1, 1), done(2, 1)];
    assert!(ends == both || ends.iter().rev().eq(&both), "{ends:?}");
    stage.over(1, its, (first, side, place, reader, writer))
}
/// Reads until it hears that nobody writes any more. Bare: a count of bytes.
fn reads_to_the_end<const SHIPS: bool>(program: &Program<SHIPS>, from: &Reader<S<SHIPS>>) -> usize {
    let mut all = 0;
    loop {
        let Moved { bytes, end } = program.reads(from, PAGE);
        all += bytes;
        match end {
            End::Done => {}
            End::NobodyWrites => return all,
            End::Pause | End::WouldWait | End::NobodyReads | End::NoPage | End::Ended(_) => {
                panic!("{end:?}")
            }
        }
    }
}
/// As a call that closes a file does it, with the rests of that.
fn the_last_handle_goes<const SHIPS: bool>(side: &Ref<Side<S<SHIPS>>>) {
    Side::the_last_handle_goes(side.clone(), &mut top().lend());
    finishes::<S<SHIPS>>(&mut top().lend())
}
/// What the hidden thread finds as it begins.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ComesTo {
    AFullPipe,
    /// It has less to do beside the others, so there are fewer orders.
    Room,
}
/// A write waits at a full pipe, and then there is room. This is its stage, with the hidden thread about to try it.
struct ALastWrite<const SHIPS: bool> {
    stage: Stage<SHIPS>,
    first: Program<SHIPS>,
    reader: Arc<Reader<S<SHIPS>>>,
    writer: Arc<Writer<S<SHIPS>>>,
    side: Ref<Side<S<SHIPS>>>,
    its: Its<SHIPS>,
    place: Ref<Place<S<SHIPS>>>,
    page: Arc<Gate<Page, ObjectL, S<SHIPS>>>,
}
impl<const SHIPS: bool> ALastWrite<SHIPS> {
    /// The write needs a page of its program, which isn't there yet.
    fn new(thread: ComesTo) -> Self {
        let stage = Stage::<SHIPS>::new();
        let first = stage.program(0);
        let (reader, writer) = stage.pipe();
        first.writes(&writer, PAGE);
        let (side, its, place) = (
            stage.writes(&writer),
            stage.operations(&first),
            stage.place(),
        );
        let page = Arc::new(Gate::new(Page { is_there: false }));
        let op = stage
            .op(&its, 1, bytes(0, 1), &place)
            .needs((By::TheThread, page.clone()));
        first.begins(&its, &side, op).expect(GOES_ON);
        if thread == ComesTo::AFullPipe {
            stage.has_a_thread(1, &its, &first)
        }
        assert_eq!(first.looks(&reader).bytes, PAGE, "there is room");
        drains::<SHIPS>();
        if thread == ComesTo::Room {
            stage.has_a_thread(1, &its, &first)
        }
        ALastWrite {
            stage,
            first,
            reader,
            writer,
            side,
            its,
            place,
            page,
        }
    }
    fn its_page_comes(&self) {
        self.page.with(&mut top(), |page, _| page.is_there = true);
        drains::<SHIPS>()
    }
    /// It ends once. How many of its bytes are in the pipe.
    fn hears(&self) -> usize {
        match self.first.hears(&self.place, 1)[..] {
            [one] if one == done(1, 1) => 1,
            [one] if one == ended(1, 0, Why::TheLastHandleHasGone) => 0,
            ref ends => panic!("how it ended: {ends:?}"),
        }
    }
    /// The hidden thread has nothing left to do, and goes. The row of that side has gone before it: a thread that ends takes all rows along, so nobody
    /// could tell afterwards.
    fn thread_goes(&self) {
        assert!(
            !self.its.has_a_row(&mut top()),
            "a row stays, and its side has gone"
        );
        self.stage.world.word[1].kill(&mut top());
        join_all::<SHIPS>()
    }
    fn over(self) {
        let rest = (self.first, self.side, self.place);
        let rest = (rest, self.reader, self.writer, self.page);
        self.stage.over(1, self.its, rest)
    }
}
/// A write waits at a full pipe. There is room, its try waits for a page of its program, and the last handle on the writing side goes. The write ends
/// once, and whoever reads hears of the end behind the last byte.
///
/// What the program does behind that is [a scenario of its own](a_call_behind_the_last_handle), or there would be more orders than a test has time for.
///
/// The planted mistakes ask it `once`, with one forced switch: their job builds the kernel unoptimised, and all orders with two take it minutes.
fn the_last_handle_beside_the_try<const SHIPS: bool>() {
    let it = ALastWrite::<SHIPS>::new(ComesTo::AFullPipe);
    the_last_handle_goes(&it.side);
    let has_ended = matches!(it.first.looks(&it.reader).end, End::NobodyWrites);
    it.its_page_comes();
    let all = reads_to_the_end(&it.first, &it.reader);
    let its_bytes = it.hears();
    it.thread_goes();
    let late = it.first.looks(&it.reader).bytes;
    let is_late = late > 0 || has_ended && its_bytes > 0;
    assert!(!is_late, "bytes come after the end");
    assert_eq!(all, its_bytes, "what the reader has");
    it.over()
}
/// The last handle goes beside the try, and the program has heard of its last write. Nobody comes to that side any more, also while the hidden thread is
/// still busy with it.
fn a_call_behind_the_last_handle<const SHIPS: bool>() {
    let it = ALastWrite::<SHIPS>::new(ComesTo::Room);
    the_last_handle_goes(&it.side);
    it.its_page_comes();
    let its_bytes = it.hears();
    let op = it.stage.op(&it.its, 2, bytes(0, 1), &it.place);
    let refused = it.first.begins(&it.its, &it.side, op);
    assert!(refused.is_err(), "the last handle has gone");
    it.thread_goes();
    let all = reads_to_the_end(&it.first, &it.reader);
    assert_eq!(all, its_bytes, "what the reader has");
    it.over()
}
/// Two reads wait, and the last handle goes. Both are over at once, in whatever order they are told. The program has nothing left of that side.
fn two_wait_as_the_last_handle_goes<const SHIPS: bool>() {
    let stage = Stage::<SHIPS>::new();
    let first = stage.program(0);
    let (reader, writer) = stage.pipe();
    let (side, its, place) = (
        stage.reads(&reader),
        stage.operations(&first),
        stage.place(),
    );
    for nr in [1, 2] {
        let op = stage.op(&its, nr, bytes(nr.into(), 1), &place);
        first.begins(&its, &side, op).expect(GOES_ON)
    }
    stage.has_a_thread(1, &its, &first);
    the_last_handle_goes(&side);
    assert!(
        !its.has_a_row(&mut top()),
        "a row stays, and its side has gone"
    );
    let ends = first.hears(&place, 2);
    let both = [1, 2].map(|nr| ended(nr, 0, Why::TheLastHandleHasGone));
    assert!(ends == both || ends.iter().rev().eq(&both), "{ends:?}");
    stage.over(1, its, (first, side, place, reader, writer))
}
/// Two programs have handles on one writing side, as after a fork. Each has a try there that waits for a page of its own, and the last handle goes. One of
/// the two gets its page. The side closes after both.
///
/// They try in their own calls, so there is no hidden thread. It would be the same with two of those.
fn one_side_in_two_programs<const SHIPS: bool>() {
    let stage = Stage::<SHIPS>::new();
    let reads = stage.program(0);
    let (reader, writer) = stage.pipe();
    let (side, place) = (stage.writes(&writer), stage.place());
    let pages = [1, 2].map(|_| Arc::new(Gate::new(Page { is_there: false })));
    let comes = |n: usize| pages[n].with(&mut top(), |page, _| page.is_there = true);
    let both = [1, 2].map(|n| {
        let writes = stage.program(n);
        let its = stage.operations(&writes);
        let op = stage
            .op(&its, n as u8, bytes(0, 1), &place)
            .needs((By::ItsCall, pages[n - 1].clone()));
        let all = (its.clone(), side.clone());
        beside_as::<SHIPS>(stage.world, n, move || {
            let (its, side) = all;
            let _ = writes.begins(&its, &side, op);
            drop((its, side, writes));
            if n == 1 {
                reach::<SHIPS>(1)
            }
        });
        its
    });
    the_last_handle_goes(&side);
    comes(0);
    wait_for::<SHIPS>(1);
    // The first one's byte, if it was in time. Then what is behind it.
    let _ = reads.looks(&reader);
    let has_ended = matches!(reads.looks(&reader).end, End::NobodyWrites);
    comes(1);
    join_all::<SHIPS>();
    let late = reads.looks(&reader).bytes;
    assert!(late == 0 || !has_ended, "bytes come after the end");
    let end = reads.looks(&reader).end;
    assert!(matches!(end, End::NobodyWrites), "{end:?}");
    for its in &both {
        its.lets_go(&mut top())
    }
    stage.ends_with(both, (reads, side, place, reader, writer, pages))
}
/// The end of an operation comes to a place that its program has let go of. The operation has a count on that, so the end arrives, and then the place
/// goes too. A second operation says when the first one is through.
fn the_place_goes_first<const SHIPS: bool>() {
    let stage = Stage::<SHIPS>::new();
    let first = stage.program(0);
    let (reader, writer) = stage.pipe();
    let (side, its, place, another) = (
        stage.reads(&reader),
        stage.operations(&first),
        stage.place(),
        stage.place(),
    );
    stage.has_a_thread(1, &its, &first);
    let op = stage.op(&its, 1, bytes(1, 1), &place);
    first.begins(&its, &side, op).expect(GOES_ON);
    let op = stage.op(&its, 2, bytes(2, 1), &another);
    first.begins(&its, &side, op).expect(GOES_ON);
    a_byte_comes(&first, &writer);
    let last = place.last.clone();
    drop(place);
    a_byte_comes(&first, &writer);
    assert_eq!(first.hears(&another, 1), [done(2, 1)], "the second one");
    stage.over(1, its, (first, side, another, reader, writer));
    let heard = *last.lock().expect("nobody has it");
    assert_eq!(heard, Some(1), "so many ends has the place heard");
}
/// A long write is half in, and another thread of the program writes a byte. The first is whole before the second begins, or the other way round.
fn a_long_write_and_another_one<const SHIPS: bool>() {
    const BYTE: usize = 16;
    let stage = Stage::<SHIPS>::new();
    let [first, reads] = [0, 0].map(|n| stage.program(n));
    let mut byte = [b'y'];
    (first.memory(BYTE, 1))
        .put(&mut top(), &first.me, &carrick_wire::Racy::of(&mut byte))
        .expect("its own");
    let long = first.first_bytes(PAGE + 1);
    let (reader, writer) = stage.pipe();
    let (side, its, place) = (
        stage.writes(&writer),
        stage.operations(&first),
        stage.place(),
    );
    let sibling = stage.sibling(2, &first);
    let op = stage.op(&its, 2, bytes(BYTE, 1), &place);
    let all = (its.clone(), side.clone());
    beside_as::<SHIPS>(stage.world, 2, move || {
        let (its, side) = all;
        sibling.begins(&its, &side, op).expect(GOES_ON);
        drop((its, side));
        reach::<SHIPS>(1)
    });
    let op = stage.op(&its, 1, bytes(0, PAGE + 1), &place);
    first.begins(&its, &side, op).expect(GOES_ON);
    wait_for::<SHIPS>(1);
    stage.has_a_thread(1, &its, &first);
    let mut stream = vec![];
    while stream.len() < PAGE + 2 {
        let Moved { bytes, end } = reads.reads(&reader, PAGE);
        assert!(matches!(end, End::Done), "{end:?}");
        stream.extend(reads.first_bytes(bytes))
    }
    let in_order = stream[..PAGE + 1] == long || stream[1..] == long;
    assert!(in_order, "one write is in the middle of another");
    let ends = first.hears(&place, 2);
    let both = [done(1, PAGE + 1), done(2, 1)];
    assert!(ends == both || ends.iter().rev().eq(&both), "{ends:?}");
    stage.over(1, its, (first, reads, side, place, reader, writer))
}
/// The hidden thread has a long write that is half in, and a read at a second pipe. There is room for the first and a byte for the second. But another
/// program may take the room, and then sleeps in that pipe's line. Nobody serves that one, and the read at the second pipe ends all the same.
///
/// The room goes and the line comes between one look of the hidden thread and its try. So these two can't be scenarios of their own. What can be apart is
/// the way out: the other program is over before the hidden thread goes, or there would be more orders than a test has time for.
fn a_blocked_writer_and_a_second_pipe<const SHIPS: bool>() {
    let stage = Stage::<SHIPS>::new();
    let [first, second] = [0, 2].map(|n| stage.program(n));
    let [full, another] = [stage.pipe(), stage.pipe()];
    let sides = [stage.writes(&full.1), stage.reads(&another.0)];
    let (its, place) = (stage.operations(&first), stage.place());
    let long = stage.op(&its, 1, bytes(0, 2 * PAGE), &place);
    first.begins(&its, &sides[0], long).expect(GOES_ON);
    let short = stage.op(&its, 2, bytes(8, 1), &place);
    first.begins(&its, &sides[1], short).expect(GOES_ON);
    assert_eq!(first.looks(&full.0).bytes, PAGE, "there is room");
    a_byte_comes(&first, &another.1);
    let to = full.1.clone();
    beside_as::<SHIPS>(stage.world, 2, move || {
        let end = second.writes(&to, PAGE + 1);
        assert!(matches!(end, End::Ended(_)), "{end:?}");
        drop((to, second));
        reach::<SHIPS>(1)
    });
    stage.has_a_thread(1, &its, &first);
    let mut ends = vec![];
    while !ends.contains(&done(2, 1)) {
        ends = first.hears(&place, ends.len() + 1)
    }
    stage.world.word[2].kill(&mut top());
    wait_for::<SHIPS>(1);
    stage.over(1, its, (first, sides, place, full, another))
}
/// Another program's thread sleeps for bytes of the same pipe, and one byte comes. One of the two has it, and the other one has the next.
fn a_blocked_reader_at_the_same_pipe<const SHIPS: bool>() {
    let stage = Stage::<SHIPS>::new();
    let [first, second] = [0, 2].map(|n| stage.program(n));
    let (reader, writer) = stage.pipe();
    let (side, its, place) = (
        stage.reads(&reader),
        stage.operations(&first),
        stage.place(),
    );
    let op = stage.op(&its, 1, bytes(1, 1), &place);
    first.begins(&its, &side, op).expect(GOES_ON);
    stage.has_a_thread(1, &its, &first);
    let from = reader.clone();
    beside_as::<SHIPS>(stage.world, 2, move || {
        let Moved { bytes, end } = second.reads(&from, 1);
        assert!(bytes == 1 && matches!(end, End::Done), "{bytes}: {end:?}");
    });
    a_byte_comes(&first, &writer);
    a_byte_comes(&first, &writer);
    assert_eq!(first.hears(&place, 1), [done(1, 1)], "how it ended");
    stage.over(1, its, (first, side, place, reader, writer))
}
/// The program goes, and tells its hidden thread before the sibling that is in the middle of a call. That call brings an operation after the thread has
/// let go of all. Nobody would ever take it out.
fn a_call_beside_the_way_out<const SHIPS: bool>() {
    let stage = Stage::<SHIPS>::new();
    let first = stage.program(0);
    let (reader, writer) = stage.pipe();
    let (side, its, place) = (
        stage.reads(&reader),
        stage.operations(&first),
        stage.place(),
    );
    stage.has_a_thread(1, &its, &first);
    stage.world.word[1].kill(&mut top());
    let _ = first.begins(&its, &side, stage.op(&its, 1, bytes(0, 1), &place));
    join_all::<SHIPS>();
    stage.ends_with([its], (first, side, place, reader, writer))
}
/// The program is killed while a call has its first try, and waits for a page there. The hidden thread lets go of everything, and leaves that one alone:
/// it goes with its try. It goes once, and nobody is told.
fn the_program_ends_beside_a_first_try<const SHIPS: bool>() {
    let stage = Stage::<SHIPS>::new();
    let first = stage.program(0);
    let (reader, writer) = stage.pipe();
    let (side, its, place) = (
        stage.reads(&reader),
        stage.operations(&first),
        stage.place(),
    );
    a_byte_comes(&first, &writer);
    stage.has_a_thread(1, &its, &first);
    let world = stage.world;
    beside_as::<SHIPS>(world, 2, move || {
        world.word[1].kill(&mut top());
        world.word[0].kill(&mut top())
    });
    let page = Arc::new(Gate::new(Page { is_there: false }));
    let op = stage
        .op(&its, 1, bytes(0, 1), &place)
        .needs((By::ItsCall, page.clone()));
    let _ = first.begins(&its, &side, op);
    join_all::<SHIPS>();
    let heard = heard(&place);
    assert!(
        heard.is_empty(),
        "a program that has ended hears of an operation: {heard:?}"
    );
    stage.ends_with([its], (first, side, place, reader, writer, page))
}
/// Two threads each read at a side that is new to their program. Whoever makes its row and its entry, both reads are asked for.
fn two_first_reads_at_one_side<const SHIPS: bool>() {
    let stage = Stage::<SHIPS>::new();
    let first = stage.program(0);
    let (reader, writer) = stage.pipe();
    let (side, its, place) = (
        stage.reads(&reader),
        stage.operations(&first),
        stage.place(),
    );
    let sibling = stage.sibling(2, &first);
    let op = stage.op(&its, 2, bytes(2, 1), &place);
    let all = (its.clone(), side.clone());
    beside_as::<SHIPS>(stage.world, 2, move || {
        let (its, side) = all;
        sibling.begins(&its, &side, op).expect(GOES_ON);
        drop((its, side));
        reach::<SHIPS>(1)
    });
    let op = stage.op(&its, 1, bytes(1, 1), &place);
    first.begins(&its, &side, op).expect(GOES_ON);
    wait_for::<SHIPS>(1);
    first.writes(&writer, 2);
    drains::<SHIPS>();
    stage.has_a_thread(1, &its, &first);
    let ends = first.hears(&place, 2);
    let both = [done(1, 1), done(2, 1)];
    assert!(ends == both || ends.iter().rev().eq(&both), "{ends:?}");
    stage.over(1, its, (first, side, place, reader, writer))
}
/// The entry of a cancelled read is still asked for. Then a call tries another one, a byte comes, and the thread takes the entry. It leaves the call's
/// alone.
fn a_call_tries_and_the_thread_comes<const SHIPS: bool>() {
    let stage = Stage::<SHIPS>::new();
    let [first, second] = [0, 2].map(|n| stage.program(n));
    let (reader, writer) = stage.pipe();
    let (side, its, place) = (
        stage.reads(&reader),
        stage.operations(&first),
        stage.place(),
    );
    let op = stage.op(&its, 1, bytes(1, 1), &place);
    let nr = op.nr();
    first.begins(&its, &side, op).expect(GOES_ON);
    first.cancels(&its, &side, nr);
    stage.has_a_thread(1, &its, &first);
    beside_as::<SHIPS>(stage.world, 2, move || a_byte_comes(&second, &writer));
    let op = stage.op(&its, 2, bytes(2, 1), &place);
    first.begins(&its, &side, op).expect(GOES_ON);
    let ends = first.hears(&place, 2);
    let both = [ended(1, 0, Why::Cancelled), done(2, 1)];
    assert!(ends == both || ends.iter().rev().eq(&both), "{ends:?}");
    stage.over(1, its, (first, side, place, reader))
}

// ---- the hidden thread, in its process ----------------------------------------------------------

type Cpu<'a, 'b, const SHIPS: bool> = &'a mut Cx<'b, S<SHIPS>>;
type Plain<const SHIPS: bool> = plain::Its<S<SHIPS>>;
/// One order with a whole process, whose threads are the kernel's own. There is one pipe.
struct Scene<const SHIPS: bool> {
    stage: Stage<SHIPS>,
    /// Those of each hidden thread that has begun in this order.
    all: RefCell<Vec<Its<SHIPS>>>,
    reader: Arc<Reader<S<SHIPS>>>,
    writer: Arc<Writer<S<SHIPS>>>,
    side: Ref<Side<S<SHIPS>>>,
    /// The process is one program after the other, and each has its own.
    places: [Ref<Place<S<SHIPS>>>; 2],
    /// It never comes.
    page: Arc<Gate<Page, ObjectL, S<SHIPS>>>,
    /// It writes, and is no part of the process.
    another: Program<SHIPS>,
}
std::thread_local! {
    /// The [`Scene`]. A program of the plain personality is a function, so it finds that here. Loom runs all its threads on one, so this is
    /// the whole machine's.
    static SCENE: RefCell<Option<Rc<dyn Any>>> = const { RefCell::new(None) };
}
fn scene<const SHIPS: bool>() -> Rc<Scene<SHIPS>> {
    let scene = SCENE.with_borrow(Clone::clone).expect("it has begun");
    scene.downcast().expect("one machine has one scene")
}
/// The process runs this program. Its last thread exits with 3, and by then nobody has anything of it.
fn plays<const SHIPS: bool>(
    program: plain::Program<S<SHIPS>>,
    has_ended: impl FnOnce(&Scene<SHIPS>),
) {
    let stage = Stage::<SHIPS>::with(plain::add);
    let (reader, writer) = stage.pipe();
    let scene = Rc::new(Scene {
        all: RefCell::default(),
        side: stage.reads(&reader),
        places: [stage.place(), stage.place()],
        page: Arc::new(Gate::new(Page { is_there: false })),
        another: stage.program(0),
        stage,
        reader,
        writer,
    });
    SCENE.set(Some(scene.clone()));
    let process = plain::launch(kernel::<SHIPS>(), program);
    run_the_first::<SHIPS>();
    run_all::<SHIPS>();
    join_all::<SHIPS>();
    let end = has_closed(&process);
    assert_eq!(end, Some(exited(3)), "how the process ended");
    drop((process, SCENE.take()));
    has_ended(&scene);
    let scene = Rc::into_inner(scene).expect("every thread has gone");
    let Scene { stage, all, .. } = scene;
    let rest = (
        scene.reader,
        scene.writer,
        scene.side,
        scene.places,
        scene.page,
        scene.another,
    );
    stage.ends_with(all.into_inner(), rest)
}
impl<const SHIPS: bool> Scene<SHIPS> {
    /// The program's operations, for a call. If it has none yet, they begin here, with the hidden thread on a CPU of its own.
    fn operations_of(&self, cx: Cpu<'_, '_, SHIPS>) -> Its<SHIPS> {
        self.operations_and(cx, runs_beside::<SHIPS>)
    }
    /// The same, and `runs` finds a CPU for a new hidden thread.
    fn operations_and(&self, cx: Cpu<'_, '_, SHIPS>, runs: impl FnOnce()) -> Its<SHIPS> {
        let its = cx.operations(self.stage.from).expect("nobody ends it");
        let is_known = |one: &Its<SHIPS>| core::ptr::eq(&raw const **one, &raw const *its);
        let is_new = !self.all.borrow().iter().any(is_known);
        if is_new {
            self.all.borrow_mut().push(its.clone());
            runs()
        }
        drains::<SHIPS>();
        its
    }
    fn begins(&self, cx: Cpu<'_, '_, SHIPS>, its: &Its<SHIPS>, op: NewOperation<S<SHIPS>>) {
        its.begins(&mut cx.here(), &self.side, op).expect(GOES_ON);
        drains::<SHIPS>()
    }
    /// Bare: a count of hidden threads that have begun.
    fn threads(&self) -> usize {
        self.all.borrow().len()
    }
}
/// The last word of whichever thread is the last. If another one goes after it, that one's counts.
fn goes<const SHIPS: bool>(cx: Cpu<'_, '_, SHIPS>) {
    cx.end_thread(exited(3))
}
/// What this place has heard of by now.
fn heard<const SHIPS: bool>(place: &Ref<Place<S<SHIPS>>>) -> Ends {
    (place.told.try_now(&mut top(), &0)).expect("it wants nothing")
}
/// So many of the program's operations have ended.
fn hears<const SHIPS: bool>(
    cx: Cpu<'_, '_, SHIPS>,
    place: &Ref<Place<S<SHIPS>>>,
    many: usize,
) -> Ends {
    let ends = place.told.wait(&mut cx.at, &cx.me, many, Until::default());
    ends.expect("nobody ends it")
}

/// The program's only thread goes, just as a byte comes and the hidden one copies it. Two reads were there. The first may have ended before, and nobody
/// hears of the second. The memory goes after both threads.
fn the_program_ends_beside_the_copy<const SHIPS: bool>() {
    plays::<SHIPS>(
        |cx, _| {
            let scene = scene();
            has_two_pages(&cx.space, &cx.me);
            let its = scene.operations_of(cx);
            for nr in [1, 2] {
                let op = scene
                    .stage
                    .op(&its, nr, bytes(nr.into(), 1), &scene.places[0]);
                scene.begins(cx, &its, op)
            }
            a_byte_comes(&scene.another, &scene.writer);
            goes(cx)
        },
        |scene| {
            let heard = heard(&scene.places[0]);
            assert!(
                heard.is_empty() || heard == [done(1, 1)],
                "a program that has ended hears of an operation: {heard:?}"
            )
        },
    )
}
/// The same, and the hidden thread waits for a page of the program, which never comes.
fn the_program_ends_as_a_page_is_awaited<const SHIPS: bool>() {
    plays::<SHIPS>(
        |cx, _| {
            let scene = scene();
            has_two_pages(&cx.space, &cx.me);
            let its = scene.operations_of(cx);
            let op = scene.stage.op(&its, 1, bytes(1, 1), &scene.places[0]);
            scene.begins(cx, &its, op.needs((By::TheThread, scene.page.clone())));
            a_byte_comes(&scene.another, &scene.writer);
            goes(cx)
        },
        |scene| {
            let heard = heard(&scene.places[0]);
            assert!(
                heard.is_empty(),
                "a program that has ended hears of an operation: {heard:?}"
            )
        },
    )
}
/// Two threads each have the program's first operation. There is one hidden thread, and both use it. The bytes are there, so nobody waits for it.
fn two_first_ones_at_once<const SHIPS: bool>() {
    fn begins<const NR: u8, const SHIPS: bool>(cx: Cpu<'_, '_, SHIPS>) {
        let scene = scene();
        let its = scene.operations_of(cx);
        let op = scene
            .stage
            .op(&its, NR, bytes(NR.into(), 1), &scene.places[0]);
        scene.begins(cx, &its, op)
    }
    plays::<SHIPS>(
        |cx, its: &Plain<SHIPS>| {
            let scene = scene::<SHIPS>();
            has_two_pages(&cx.space, &cx.me);
            scene.another.writes(&scene.writer, 2);
            its.gets_a_sibling(cx, |cx, _| {
                begins::<2, SHIPS>(cx);
                goes(cx);
                reach::<SHIPS>(1)
            });
            runs_beside::<SHIPS>();
            begins::<1, SHIPS>(cx);
            wait_for::<SHIPS>(1);
            let threads = scene.threads();
            assert_eq!(threads, 1, "so many hidden threads has one program");
            let ends = hears(cx, &scene.places[0], 2);
            let both = [done(1, 1), done(2, 1)];
            assert!(ends == both || ends.iter().rev().eq(&both), "{ends:?}");
            goes(cx)
        },
        |_| {},
    )
}
/// The program's only thread goes while an operation waits, and with `KILL` somebody ends the process right after that. The hidden thread leaves, and
/// the process has ended as its program has said.
fn the_last_thread_goes<const KILL: bool, const SHIPS: bool>() {
    plays::<SHIPS>(
        |cx, _| {
            let scene = scene();
            has_two_pages(&cx.space, &cx.me);
            let its = scene.operations_of(cx);
            let op = scene.stage.op(&its, 1, bytes(1, 1), &scene.places[0]);
            scene.begins(cx, &its, op);
            if KILL {
                let process = cx.process().clone();
                plain::at_the_farewell(|| {
                    beside::<SHIPS>(move || {
                        process.end(&mut top(), Kill::Asked);
                        drop(process);
                        drains::<SHIPS>()
                    })
                })
            }
            goes(cx)
        },
        |scene| {
            let heard = heard(&scene.places[0]);
            assert_eq!(heard, [], "a program that has ended hears of it")
        },
    )
}
/// A program has an operation, and becomes another one. The old operation ends without a word. The new program has its first one at the same pipe, and
/// a new thread for it. The byte is there by then, and the new thread runs only once its program has gone: a third CPU beside the two would take minutes.
fn an_exec_and_a_new_first_one<const SHIPS: bool>() {
    plays::<SHIPS>(
        |cx, _| {
            let scene = scene();
            has_two_pages(&cx.space, &cx.me);
            let old = scene.operations_of(cx);
            let op = scene.stage.op(&old, 1, bytes(1, 1), &scene.places[0]);
            scene.begins(cx, &old, op);
            let new = Space::new(&mut cx.at).expect("there is memory");
            let sole = cx.narrow();
            let sole = sole.expect("it wants to be alone, and nobody ends it");
            assert!(old.is_empty(&mut cx.at), "an old operation is still there");
            let memory = cx.commit_space(&sole, new);
            cx.reopen(sole);
            memory.release(&mut cx.at, &cx.me);
            has_two_pages(&cx.space, &cx.me);
            a_byte_comes(&scene.another, &scene.writer);
            let its = scene.operations_and(cx, || ());
            assert_eq!(scene.threads(), 2, "so many hidden threads were there");
            let op = scene.stage.op(&its, 1, bytes(1, 1), &scene.places[1]);
            scene.begins(cx, &its, op);
            let ends = hears(cx, &scene.places[1], 1);
            assert_eq!(ends, [done(1, 1)], "how it ended");
            goes(cx)
        },
        |scene| {
            let heard = heard(&scene.places[0]);
            assert_eq!(heard, [], "somebody tells of the old one")
        },
    )
}
