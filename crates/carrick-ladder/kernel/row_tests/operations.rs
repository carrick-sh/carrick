//! The rows of operations that go on after their call has returned, in the personality of `exec.rs`. As in the files beside this one, the
//! machine's first thread runs each.
//!
//! A program does all it does in its first call. What has to meet does meet: a thread of the program [keeps the turn at a
//! pipe](Does::KeepsThePipe), so whoever writes there stands still in the middle of its try. Or the one who tells an end [takes its time](Slow),
//! and the hidden thread is busy with that. A page of the program that doesn't come is only in `model/operations.rs`.
use super::*;
use carrick_arch::{Pages, Rights, UserVa, VaRange};
use carrick_kernel::{
    finishes,
    operations::{
        AllOperations, Ends, Here, HowItEnds, NotBegun, OpNr, Operations, Pieces, Side, Why,
    },
    pipe::{self, Begins, Moved, Pipes, Reader, Writer},
};
use carrick_ladder::{
    hoard::{ENOUGH, Free, Hoard, SIZES},
    toy::{EXIT, PASS, ToyRegs, map_pages},
};
use carrick_mem::{Goes, Space, Transfer, UserRange};
use carrick_sync::{FamilyL, Killed, StreamL};
use carrick_wire::Racy;

/// Runs the row, if it's one of these.
pub(super) fn row(row: &mut Row<'_, '_, '_>, test: &str) -> bool {
    let (does, end) = match test {
        "an_operation_goes_on_after_its_call" => (Does::Reads, WELL),
        "a_read_of_nothing_waits_for_a_byte" => (Does::ReadsNothing, WELL),
        "a_cancel_beside_the_try" => (Does::Cancels, WELL),
        "the_last_handle_beside_the_try" => (Does::ClosesBesideTheThread, WELL),
        "the_last_handle_beside_a_first_try" => (Does::ClosesBesideACall, WELL),
        "the_program_ends_beside_the_copy" => (Does::DiesBesideTheThread, KILLED),
        "the_program_ends_beside_a_first_try" => (Does::DiesBesideACall, KILLED),
        "a_long_write_and_another_one" => (Does::WritesMuch, WELL),
        "somebody_else_is_faster" => (Does::IsFaster, WELL),
        "two_wait_as_the_last_handle_goes" => (Does::ClosesWhatWaits, WELL),
        "two_programs_at_one_side" => (Does::SharesASide, WELL),
        "two_first_ones_at_once" => (Does::BeginsWithAnother, WELL),
        "an_exec_ends_all_operations" => (Does::Execs, WELL),
        "a_program_goes_with_its_operations" => (Does::GoesWithAll, WELL),
        "a_call_beside_the_way_out" => (Does::ComesTooLate, KILLED),
        "a_first_operation_without_memory_never_was" => (Does::HasNoMemory, WELL),
        "operations_come_and_go_2000_times" => (Does::OpensAndCloses, WELL),
        _ => return false,
    };
    // Those two do their rounds themselves, in one program.
    let is_one = matches!(does, Does::HasNoMemory | Does::OpensAndCloses);
    // A pipe that ends leaves some of those who wait there to this thread.
    row.kernel.has_the_rests(row.at);
    for _ in 0..if is_one { 1 } else { rounds() } {
        IS_OVER.store(false, Release);
        let new = row.try_to_launch(exec::EXEC, bytes_of(&[does as u32]));
        let process = new.unwrap_or_else(|why| panic!("no {does:?}: {why:?}"));
        assert_eq!(row.end_of(&process), end, "how the program ended");
        let told = AFTER_THE_END.load(Acquire);
        assert_eq!(told, 0, "a program that has ended hears of an operation");
        IS_KEPT.store(false, Relaxed);
        IS_TELLING.store(false, Relaxed);
        row.give_turn_to(NOBODYS);
        if does != Does::OpensAndCloses {
            round_done()
        }
    }
    row.kernel.ends_the_rests(row.at, row.me);
    true
}

/// Whose turn it is when somebody else may have the pipe again, and when the slow one has told its end.
const KEEPER: u32 = NOBODYS + 3;
const TELLER: u32 = NOBODYS + 4;
/// Somebody keeps the turn at a pipe.
static IS_KEPT: AtomicBool = AtomicBool::new(false);
/// The slow one is being told.
static IS_TELLING: AtomicBool = AtomicBool::new(false);
/// Whoever is told anything while this says so has gone by then.
static IS_OVER: AtomicBool = AtomicBool::new(false);
static AFTER_THE_END: AtomicU32 = AtomicU32::new(0);

/// What a program of these rows does, or one of its threads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
enum Does {
    /// The numbers below are for the rows of `exec.rs` and `members.rs`.
    Reads = 200,
    ReadsNothing,
    Cancels,
    ClosesBesideTheThread,
    ClosesBesideACall,
    DiesBesideTheThread,
    DiesBesideACall,
    WritesMuch,
    IsFaster,
    ClosesWhatWaits,
    SharesASide,
    BeginsWithAnother,
    Execs,
    GoesWithAll,
    ComesTooLate,
    HasNoMemory,
    OpensAndCloses,
    /// These are never the first of a launch. This one reads at an empty pipe, and keeps the turn there until it's its own.
    KeepsThePipe,
    /// The same, and it fills the pipe first.
    KeepsThePipeFull,
    /// Begins to write a byte.
    WritesAByte,
    IsTheOtherOne,
    IsTheChild,
}
const FIRST_ONES: [Does; 17] = [
    Does::Reads,
    Does::ReadsNothing,
    Does::Cancels,
    Does::ClosesBesideTheThread,
    Does::ClosesBesideACall,
    Does::DiesBesideTheThread,
    Does::DiesBesideACall,
    Does::WritesMuch,
    Does::IsFaster,
    Does::ClosesWhatWaits,
    Does::SharesASide,
    Does::BeginsWithAnother,
    Does::Execs,
    Does::GoesWithAll,
    Does::ComesTooLate,
    Does::HasNoMemory,
    Does::OpensAndCloses,
];

/// The part of the personality that these rows need.
pub(super) struct Plumber {
    all: AllOperations<Machine>,
    pipes: Pipes<Machine>,
    scenes: Pool<Scene>,
    tells: Pool<Tells>,
    threads: Pool<Works>,
    processes: Pool<OfOperations>,
    family: Locked<Family, FamilyL, Machine>,
}
/// Whoever comes is there before anybody else gets this lock.
struct Family;
impl Law for Family {
    /// Nobody waits for it.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl Plumber {
    pub(super) fn new(kinds: &Kinds<Machine>, at: &mut At<'_, Top>) -> Result<Plumber, TakeError> {
        /// More than any row has.
        const MOST_SIDES: usize = 100;
        Ok(Plumber {
            all: AllOperations::new(at, kinds.rests(), MOST_SIDES)?,
            pipes: Pipes::default(),
            scenes: Pool::new::<Machine>(),
            tells: Pool::new::<Machine>(),
            threads: Pool::new::<Machine>(),
            processes: Pool::new::<Machine>(),
            family: Locked::new(Family),
        })
    }
    pub(super) fn audit(&self, idle: &mut AllIdle<'_, Machine>) -> Result<(), Finding> {
        self.all.audit(idle)
    }
    /// `None` if it's a payload for somebody else.
    pub(super) fn admit(
        &'static self,
        at: &mut At<'_, Top>,
        payload: &[u8],
    ) -> Option<Result<Roles<Machine>, TakeError>> {
        let what = Cursor::new(payload).take::<u32>();
        let one = |one: &Does| Some(*one as u32) == what;
        let does = FIRST_ONES.into_iter().find(one)?;
        Some(self.roles(at, does, None))
    }
    fn roles(
        &'static self,
        at: &mut At<'_, Top>,
        does: Does,
        scene: Option<Ref<Scene>>,
    ) -> Result<Roles<Machine>, TakeError> {
        let process = Ref::new(at, &self.processes, OfOperations)?;
        Ok(Roles {
            process: as_dyn!(process, dyn ProcessRole<Machine>),
            thread: self.thread(at, does, scene)?,
        })
    }
    fn thread(
        &'static self,
        at: &mut At<'_, Top>,
        does: Does,
        scene: Option<Ref<Scene>>,
    ) -> Result<Ref<dyn ThreadRole<Machine>>, TakeError> {
        let plumber = self;
        let thread = Works {
            plumber,
            does,
            scene,
        };
        let thread = Ref::new(at, &self.threads, thread)?;
        Ok(as_dyn!(thread, dyn ThreadRole<Machine>))
    }
}

/// A pipe with room for one page, a handle on each of its sides, and where the ends of operations are told.
struct Scene {
    reader: Reader<Machine>,
    writer: Writer<Machine>,
    reads: Ref<Side<Machine>>,
    writes: Ref<Side<Machine>>,
    reads_is_open: AtomicBool,
    writes_is_open: AtomicBool,
    port: Gate<Port, ObjectL, Machine>,
}
impl Scene {
    /// The program's only handle on that side goes.
    fn closes_reads(&self, at: &mut At<'_, Drain>) {
        if self.reads_is_open.swap(false, Relaxed) {
            Side::the_last_handle_goes(self.reads.clone(), at)
        }
    }
    fn closes_writes(&self, at: &mut At<'_, Drain>) {
        if self.writes_is_open.swap(false, Relaxed) {
            Side::the_last_handle_goes(self.writes.clone(), at)
        }
    }
}
impl Pooled for Scene {
    /// Its programs have gone, and so have their handles.
    fn last(&mut self, at: &mut At<'_, Drain>) {
        self.closes_reads(at);
        self.closes_writes(at)
    }
}
/// What a program has heard, in this order.
#[derive(Default)]
struct Port {
    heard: [Option<(u32, HowItEnds)>; 4],
    many: usize,
}
impl State for Port {
    type Shared = ();
    /// So many ends.
    type Want = usize;
    type Got = ();
    const NAME: &'static str = "a port that hears of operations";
    fn ready(&self, _: &(), many: &usize) -> bool {
        self.many >= *many
    }
    fn take(&mut self, _: &(), _: &usize) {}
}
/// One operation's place at the port.
struct Tells {
    /// The row's own number of it.
    nr: u32,
    scene: Ref<Scene>,
    slow: Slow,
}
/// Whose try is in the middle.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Who {
    ItsCall,
    TheThread,
}
/// Whether the one who tells an end waits with that until it's the [`TELLER`]'s turn.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Slow {
    Yes,
    No,
}
impl Pooled for Tells {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl Ends<Machine> for Tells {
    fn ends(&self, here: &mut Here<'_, '_, Machine>, how: HowItEnds) {
        if IS_OVER.load(Acquire) {
            AFTER_THE_END.fetch_add(1, AcqRel);
        }
        if self.slow == Slow::Yes {
            IS_TELLING.store(true, Release);
            turn().wait_prompt(here.at, here.me, TELLER)
        }
        self.scene.port.with(here.at, |port, _| {
            let place = port.heard.get_mut(port.many);
            *place.expect("no row has so many operations") = Some((self.nr, how));
            port.many += 1
        })
    }
}

/// The program's own pages, behind its code and its stack. It touches the first one before anything else, and the others are for bytes that come
/// late.
const OWN: u64 = 16;
const PAGES: usize = 6;
/// The first page of the program that nobody has touched.
const UNTOUCHED: usize = 2 * PAGE;
#[expect(
    clippy::disallowed_methods,
    reason = "a row says itself where its bytes are"
)]
fn bytes_at(from: usize, len: usize) -> UserRange {
    let start = UserVa::LOWEST.get() + OWN * PAGE as u64 + from as u64;
    UserRange::new(start, len).expect("the program's pages")
}
fn has_its_pages(cx: &mut Cx<'_, Machine>) {
    let start = UserVa::new(UserVa::LOWEST.get() + OWN * PAGE as u64).expect("an address");
    let rights = Rights {
        write: true,
        execute: false,
    };
    let range = VaRange {
        start,
        pages: Pages(PAGES),
    };
    let done = map_pages(&cx.space, &mut cx.at, &cx.me, range, rights);
    assert!(done.is_ok(), "there is memory for a mapping");
    puts(cx, 0, &mut [0])
}
fn puts(cx: &mut Cx<'_, Machine>, from: usize, bytes: &mut [u8]) {
    let mut to = Transfer::new(&cx.space, bytes_at(from, bytes.len()));
    let put = to.put(&mut cx.at, &cx.me, &Racy::of(bytes));
    assert!(put.is_ok(), "the program's own page")
}
fn byte_at(cx: &mut Cx<'_, Machine>, from: usize) -> u8 {
    let mut byte = [0];
    let mut its = Transfer::new(&cx.space, bytes_at(from, 1));
    let got = its.get(&mut cx.at, &cx.me, &Racy::of(&mut byte));
    assert!(got.is_ok(), "the program's own page");
    byte[0]
}

type Its = Ref<Operations<Machine>>;
struct Works {
    plumber: &'static Plumber,
    does: Does,
    /// What its maker has made for both.
    scene: Option<Ref<Scene>>,
}
impl Works {
    fn scene(&self, at: &mut At<'_, Top>) -> Ref<Scene> {
        self.new_scene(at).expect("memory for a pipe")
    }
    fn new_scene(&self, at: &mut At<'_, Top>) -> Result<Ref<Scene>, TakeError> {
        let by = carrick_mem::Tally::new(at)?;
        let (reader, writer) = self.plumber.pipes.open(at, Pages(1), &by)?;
        let from = &self.plumber.all;
        let scene = Scene {
            reads: Side::reads(at, from, &reader)?,
            writes: Side::writes(at, from, &writer)?,
            reader,
            writer,
            reads_is_open: AtomicBool::new(true),
            writes_is_open: AtomicBool::new(true),
            port: Gate::new(Port::default()),
        };
        Ref::new(at, &self.plumber.scenes, scene)
    }
    fn its(&self, cx: &mut Cx<'_, Machine>) -> Its {
        let its = cx.operations(&self.plumber.all);
        its.expect("memory for a program's operations")
    }
    fn begins(
        &self,
        cx: &mut Cx<'_, Machine>,
        all: &Its,
        side: &Ref<Side<Machine>>,
        (nr, scene, slow): (u32, &Ref<Scene>, Slow),
        memory: UserRange,
    ) -> Result<OpNr, NotBegun> {
        let scene = scene.clone();
        let tells = Ref::new(&mut cx.at, &self.plumber.tells, Tells { nr, scene, slow })?;
        let memory = Pieces::one(&mut cx.at, memory)?;
        let new = all.operation(&mut cx.at, memory, as_dyn!(tells, dyn Ends<Machine>))?;
        let nr = new.nr();
        all.begins(&mut cx.here(), side, new)?;
        Ok(nr)
    }
    /// A byte, for that place.
    fn reads(
        &self,
        cx: &mut Cx<'_, Machine>,
        all: &Its,
        scene: &Ref<Scene>,
        nr: u32,
        to: usize,
    ) -> OpNr {
        let what = (nr, scene, Slow::No);
        let begun = self.begins(cx, all, &scene.reads, what, bytes_at(to, 1));
        begun.expect("one operation")
    }
    fn adds(&self, cx: &mut Cx<'_, Machine>, does: Does, scene: &Ref<Scene>) {
        let role = self
            .plumber
            .thread(&mut cx.at, does, Some(scene.clone()))
            .expect("memory for a thread");
        let ready = cx.sibling(role, |_, _| {}).expect("memory for a thread");
        let family = &self.plumber.family;
        let made = family.with(&mut cx.at, |_, at| {
            ready.commit(at, |_| Ok::<_, Killed>(()))
        });
        drop(made.expect("nobody ends it yet"))
    }
    /// From here on, whoever reads or writes there waits.
    fn has_a_keeper(&self, cx: &mut Cx<'_, Machine>, scene: &Ref<Scene>, keeper: Does) {
        self.adds(cx, keeper, scene);
        until(cx, |_| IS_KEPT.load(Acquire))
    }
    fn keeps_the_pipe(&self, cx: &mut Cx<'_, Machine>, scene: &Scene) {
        let to = &mut Transfer::new(&cx.space, bytes_at(PAGE, 1));
        let keeps = |at: &mut At<'_, StreamL>| {
            IS_KEPT.store(true, Release);
            turn().wait_prompt(at, &cx.me, KEEPER);
            None
        };
        let Moved { bytes, end } = (scene.reader).read(&mut cx.at, &cx.me, to, Begins::New, keeps);
        assert!(bytes == 0, "it was empty: {end:?}");
        cx.end_thread(WELL)
    }
    /// It fills the pipe before it keeps the turn, and nobody sees that until it lets go.
    fn keeps_the_pipe_full(&self, cx: &mut Cx<'_, Machine>, scene: &Scene) {
        let from = &mut Transfer::new(&cx.space, bytes_at(0, 2 * PAGE));
        let keeps = |at: &mut At<'_, StreamL>| {
            IS_KEPT.store(true, Release);
            turn().wait_prompt(at, &cx.me, KEEPER);
            None
        };
        let Moved { bytes, end } =
            (scene.writer).write(&mut cx.at, &cx.me, from, Begins::New, keeps);
        assert!(bytes == PAGE, "it was empty: {end:?}");
        cx.end_thread(WELL)
    }

    /// Two reads wait, and the first byte is for the first one.
    fn reads_two(&self, cx: &mut Cx<'_, Machine>) {
        let (scene, all) = (self.scene(&mut cx.at), self.its(cx));
        self.reads(cx, &all, &scene, 1, UNTOUCHED);
        self.reads(cx, &all, &scene, 2, UNTOUCHED + 1);
        hears(cx, &scene, &[]);
        writes(cx, &scene, b'a');
        hears(cx, &scene, &[done(1, 1)]);
        assert_eq!(byte_at(cx, UNTOUCHED), b'a');
        writes(cx, &scene, b'b');
        hears(cx, &scene, &[done(1, 1), done(2, 1)]);
        assert_eq!(byte_at(cx, UNTOUCHED + 1), b'b');
        cx.end_thread(WELL)
    }
    /// It only wants to hear of a byte, and takes none. Once nobody writes any more, it ends as any other read.
    fn reads_nothing(&self, cx: &mut Cx<'_, Machine>) {
        let (scene, all) = (self.scene(&mut cx.at), self.its(cx));
        let asks = |cx: &mut Cx<'_, Machine>, nr| {
            let what = (nr, &scene, Slow::No);
            let begun = self.begins(cx, &all, &scene.reads, what, bytes_at(UNTOUCHED, 0));
            begun.expect("one operation");
        };
        asks(cx, 1);
        hears(cx, &scene, &[]);
        writes(cx, &scene, b'a');
        hears(cx, &scene, &[done(1, 0)]);
        // The byte is there, so this one is over at once. And then somebody takes it.
        asks(cx, 2);
        let two = [1, 2].map(|nr| done(nr, 0));
        hears(cx, &scene, &two);
        assert_eq!(takes(cx, &scene, 2), 1, "a read of nothing has taken it");
        asks(cx, 3);
        hears(cx, &scene, &two);
        scene.closes_writes(&mut cx.at.lend());
        finishes::<Machine>(&mut cx.at.lend());
        let [one, two] = two;
        hears(cx, &scene, &[one, two, ends(3, Why::NobodyIsThere)]);
        cx.end_thread(WELL)
    }
    /// The write of a byte, and whoever tries that is in the middle.
    fn has_a_write_in_the_middle(&self, cx: &mut Cx<'_, Machine>, scene: &Ref<Scene>, who: Who) {
        match who {
            Who::ItsCall => {
                self.has_a_keeper(cx, scene, Does::KeepsThePipe);
                self.adds(cx, Does::WritesAByte, scene);
                until(cx, |at| scene.writes.tries_now(at) == 1)
            }
            Who::TheThread => {
                self.has_a_thread_in_the_middle(cx, scene, Does::KeepsThePipe);
            }
        }
    }
    /// The pipe is full, so the call finds no room. Then it's empty, and the hidden thread is busy until somebody keeps the turn there.
    fn has_a_thread_in_the_middle(
        &self,
        cx: &mut Cx<'_, Machine>,
        scene: &Ref<Scene>,
        keeper: Does,
    ) -> OpNr {
        let (all, other) = (self.its(cx), self.scene(&mut cx.at));
        fills(cx, scene);
        let what = (1, scene, Slow::No);
        let begun = self.begins(cx, &all, &scene.writes, what, bytes_at(0, 1));
        self.busies_the_thread(cx, &all, &other);
        assert_eq!(takes(cx, scene, PAGE), PAGE, "it was full");
        self.has_a_keeper(cx, scene, keeper);
        gives_turn(cx, TELLER);
        hears(cx, &other, &[ends(0, Why::Cancelled)]);
        until(cx, |at| scene.writes.tries_now(at) == 1);
        begun.expect("one operation")
    }
    fn writes_a_byte(&self, cx: &mut Cx<'_, Machine>, scene: &Ref<Scene>) {
        let all = self.its(cx);
        let what = (1, scene, Slow::No);
        let begun = self.begins(cx, &all, &scene.writes, what, bytes_at(0, 1));
        begun.expect("one operation");
        cx.end_thread(WELL)
    }
    fn cancels(&self, cx: &mut Cx<'_, Machine>) {
        let (scene, all) = (self.scene(&mut cx.at), self.its(cx));
        let nr = self.has_a_thread_in_the_middle(cx, &scene, Does::KeepsThePipe);
        assert!(all.cancels(&mut cx.here(), &scene.writes, nr), "it's there");
        gives_turn(cx, KEEPER);
        // Its byte is in the pipe.
        hears(cx, &scene, &[done(1, 1)]);
        assert_eq!(takes(cx, &scene, 2), 1, "a byte is lost, or there twice");
        assert!(!all.cancels(&mut cx.here(), &scene.writes, nr), "it's over");
        cx.end_thread(WELL)
    }
    /// The side stays open until the try is over, so nobody hears of the end first.
    fn closes_beside(&self, cx: &mut Cx<'_, Machine>, who: Who) {
        let scene = self.scene(&mut cx.at);
        self.has_a_write_in_the_middle(cx, &scene, who);
        scene.closes_writes(&mut cx.at.lend());
        finishes::<Machine>(&mut cx.at.lend());
        let is_closed = scene.reader.look(&mut cx.at).others == pipe::Others::Gone;
        assert!(!is_closed, "the end comes before the last bytes");
        gives_turn(cx, KEEPER);
        hears(cx, &scene, &[done(1, 1)]);
        let is_closed = scene.reader.look(&mut cx.at).others == pipe::Others::Gone;
        assert!(is_closed, "the last handle has gone, and the side is open");
        assert_eq!(takes(cx, &scene, 2), 1, "the byte came before the end");
        cx.end_thread(WELL)
    }
    /// Whoever is in the middle hears that it has to go, and tells nobody of anything.
    fn dies(&self, cx: &mut Cx<'_, Machine>, who: Who) {
        let (scene, all) = (self.scene(&mut cx.at), self.its(cx));
        self.has_a_write_in_the_middle(cx, &scene, who);
        let what = (2, &scene, Slow::No);
        let begun = self.begins(cx, &all, &scene.writes, what, bytes_at(0, 1));
        begun.expect("one operation");
        IS_OVER.store(true, Release);
        cx.process().end(&mut cx.at, Kill::Asked);
        gives_turn(cx, KEEPER)
    }
    /// A write of a page and a half is half in, and another one comes. All of the first is in the pipe before that.
    fn writes_much(&self, cx: &mut Cx<'_, Machine>) {
        const LONG: usize = PAGE + PAGE / 2;
        let (scene, all) = (self.scene(&mut cx.at), self.its(cx));
        puts(cx, 0, &mut [b'a']);
        puts(cx, LONG - 1, &mut [b'b']);
        puts(cx, 2 * PAGE, &mut [b'c']);
        for (nr, from, len) in [(1, 0, LONG), (2, 2 * PAGE, 1)] {
            let what = (nr, &scene, Slow::No);
            let begun = self.begins(cx, &all, &scene.writes, what, bytes_at(from, len));
            begun.expect("one operation");
        }
        hears(cx, &scene, &[]);
        // They land behind the program's own bytes, one after the other.
        let mut got = 0;
        while got < LONG + 1 {
            got += takes_to(cx, &scene, bytes_at(3 * PAGE + got, PAGE));
        }
        hears(cx, &scene, &[done(1, LONG), done(2, 1)]);
        let ends = [0, LONG - 1, LONG].map(|n| byte_at(cx, 3 * PAGE + n));
        assert_eq!(ends, *b"abc", "one write is in the middle of another");
        cx.end_thread(WELL)
    }
    /// The hidden thread has seen that there is room, and waits for its turn at the pipe. Whoever has that fills the room. So the thread finds none,
    /// and the next room is for its operation all the same.
    fn is_faster(&self, cx: &mut Cx<'_, Machine>) {
        let scene = self.scene(&mut cx.at);
        self.has_a_thread_in_the_middle(cx, &scene, Does::KeepsThePipeFull);
        gives_turn(cx, KEEPER);
        until(cx, |at| scene.writes.tries_now(at) == 0);
        hears(cx, &scene, &[]);
        assert_eq!(takes(cx, &scene, PAGE), PAGE, "somebody else was faster");
        hears(cx, &scene, &[done(1, 1)]);
        cx.end_thread(WELL)
    }
    /// It tells an end at that scene when this returns, and goes on with that until it's the [`TELLER`]'s turn.
    fn busies_the_thread(&self, cx: &mut Cx<'_, Machine>, all: &Its, scene: &Ref<Scene>) {
        let what = (0, scene, Slow::Yes);
        let begun = self.begins(cx, all, &scene.reads, what, bytes_at(UNTOUCHED, 1));
        let nr = begun.expect("one operation");
        assert!(all.cancels(&mut cx.here(), &scene.reads, nr), "it's there");
        until(cx, |_| IS_TELLING.load(Acquire))
    }
    /// Both are over before the hidden thread looks. It tells both, and the program has nothing left of that side.
    fn closes_what_waits(&self, cx: &mut Cx<'_, Machine>) {
        let (scene, all) = (self.scene(&mut cx.at), self.its(cx));
        self.busies_the_thread(cx, &all, &scene);
        for nr in [1, 2] {
            self.reads(cx, &all, &scene, nr, UNTOUCHED);
        }
        scene.closes_reads(&mut cx.at.lend());
        finishes::<Machine>(&mut cx.at.lend());
        assert!(
            !all.has_a_row(&mut cx.at),
            "a row stays, and its side has gone"
        );
        let is_closed = scene.writer.look(&mut cx.at).others == pipe::Others::Gone;
        assert!(is_closed, "an operation keeps the side open");
        let late = (3, &scene, Slow::No);
        let late = self.begins(cx, &all, &scene.reads, late, bytes_at(UNTOUCHED, 1));
        assert!(matches!(late, Err(NotBegun::NobodyHasAHandle)), "{late:?}");
        assert!(!all.has_a_row(&mut cx.at), "one that came too late stays");
        hears(cx, &scene, &[]);
        gives_turn(cx, TELLER);
        let all = [
            ends(0, Why::Cancelled),
            ends(1, Why::TheLastHandleHasGone),
            ends(2, Why::TheLastHandleHasGone),
        ];
        hears(cx, &scene, &all);
        cx.end_thread(WELL)
    }
    /// A child has the same side, and tries there too, behind its parent. Then it's killed, so its try is over first. Its parent's bytes are still
    /// to come, and so is the end.
    fn shares_a_side(&self, cx: &mut Cx<'_, Machine>) {
        let scene = self.scene(&mut cx.at);
        let child = (self.plumber).roles(&mut cx.at, Does::IsTheChild, Some(scene.clone()));
        let child = child.expect("memory for a child");
        let ready = cx.fork(child, |_| Goes::Too, |_| {});
        let ready = ready.expect("memory for a child");
        let family = &self.plumber.family;
        let made = family.with(&mut cx.at, |_, at| {
            ready.commit(at, |_| Ok::<_, Killed>(()))
        });
        let process = made.expect("nobody ends it").process;
        self.has_a_write_in_the_middle(cx, &scene, Who::ItsCall);
        gives_turn(cx, FIRST);
        until(cx, |at| scene.writes.tries_now(at) == 2);
        scene.closes_writes(&mut cx.at.lend());
        finishes::<Machine>(&mut cx.at.lend());
        process.end(&mut cx.at, Kill::Asked);
        let end = process.closed(&mut cx.at, &cx.me, Until::default());
        assert_eq!(end.expect("nobody ends it"), KILLED, "how the child ended");
        let is_closed = scene.reader.look(&mut cx.at).others == pipe::Others::Gone;
        assert!(!is_closed, "the end comes before the last bytes");
        gives_turn(cx, KEEPER);
        hears(cx, &scene, &[done(1, 1)]);
        assert!(
            scene.reader.look(&mut cx.at).others == pipe::Others::Gone,
            "both have gone"
        );
        assert_eq!(takes(cx, &scene, 2), 1, "the byte came before the end");
        cx.end_thread(WELL)
    }
    fn is_the_child(&self, cx: &mut Cx<'_, Machine>, scene: &Ref<Scene>) {
        let mine = turn().wait(&mut cx.at, &cx.me, FIRST, Until::default());
        mine.expect("nobody ends it yet");
        let all = self.its(cx);
        let what = (2, scene, Slow::No);
        let begun = self.begins(cx, &all, &scene.writes, what, bytes_at(0, 1));
        begun.expect("it has begun");
    }
    /// Two threads begin their program's first operation at once, each on a CPU, and at the same side.
    fn begins_with_another(&self, cx: &mut Cx<'_, Machine>, scene: &Ref<Scene>, nr: u32) {
        assert!(come_until(too_late()), "{ONE_WAITS}");
        let all = self.its(cx);
        self.reads(cx, &all, scene, nr, UNTOUCHED + nr as usize);
        writes(cx, scene, b'a');
        waits_for(cx, scene, 2);
        assert_eq!(byte_at(cx, UNTOUCHED + nr as usize), b'a');
        cx.end_thread(WELL)
    }
    /// The next program has none of them, and can begin its own.
    fn execs(&self, cx: &mut Cx<'_, Machine>) {
        let (scene, all) = (self.scene(&mut cx.at), self.its(cx));
        self.reads(cx, &all, &scene, 1, UNTOUCHED);
        let new = Space::new(&mut cx.at).expect("memory for a space");
        let sole = cx.narrow().expect("nobody ends it");
        assert!(!all.has_a_row(&mut cx.at), "the old program's row stays");
        drop(all);
        let old = cx.commit_space(&sole, new);
        match load_code(cx, toy!("toy_keeps")) {
            Ok(()) => {}
            Err(why) => panic!("no program: {why:?}"),
        }
        cx.reopen(sole);
        old.release(&mut cx.at, &cx.me);
        has_its_pages(cx);
        let all = self.its(cx);
        self.reads(cx, &all, &scene, 2, UNTOUCHED);
        writes(cx, &scene, b'a');
        hears(cx, &scene, &[done(2, 1)]);
        cx.end_thread(WELL)
    }
    /// It ends by itself, and operations wait at two pipes.
    fn goes_with_all(&self, cx: &mut Cx<'_, Machine>) {
        let all = self.its(cx);
        for _ in 0..2 {
            let scene = self.scene(&mut cx.at);
            for nr in [1, 2] {
                self.reads(cx, &all, &scene, nr, UNTOUCHED);
            }
        }
        IS_OVER.store(true, Release);
        cx.end_thread(WELL)
    }
    /// The hidden thread has let go of everything. A call that found its row before that comes behind.
    fn comes_too_late(&self, cx: &mut Cx<'_, Machine>) {
        let (scene, all) = (self.scene(&mut cx.at), self.its(cx));
        self.reads(cx, &all, &scene, 1, UNTOUCHED);
        IS_OVER.store(true, Release);
        cx.process().end(&mut cx.at, Kill::Asked);
        spin_until(|| !all.has_a_row(&mut cx.at));
        let late = (2, &scene, Slow::No);
        let late = self.begins(cx, &all, &scene.reads, late, bytes_at(UNTOUCHED, 1));
        let is_refused = matches!(late, Err(NotBegun::TheProgramGoes | NotBegun::Killed(_)));
        assert!(is_refused, "{late:?}")
    }
    /// Whatever is missing, nothing has begun, and the next one finds that there is none yet.
    fn has_no_memory(&self, cx: &mut Cx<'_, Machine>) {
        let mut all = Hoard::<Machine>::new(&mut cx.at, record().ram_len);
        let (mut places, mut frames) = (0_u64, 0);
        all.leave(&mut cx.at, Free::Apart(frames), Some(0), None);
        while self.begins_or_fails(cx).is_some() {
            frames += 1;
            all.leave(&mut cx.at, Free::Apart(frames), Some(0), None)
        }
        for frames in 0..=frames {
            for size in 0..SIZES {
                for few in 0..ENOUGH {
                    all.leave(&mut cx.at, Free::Apart(frames), Some(1), Some((size, few)));
                    let Some(place) = self.begins_or_fails(cx) else {
                        break;
                    };
                    places |= 1 << place.min(63)
                }
            }
        }
        shared().out[1].store(places.count_ones().into(), Relaxed);
        all.give_back(&mut cx.at);
        cx.end_thread(WELL)
    }
    /// A pipe and the program's first operation. All of it goes again. If it fails, says at which place: how much it had got by then.
    fn begins_or_fails(&self, cx: &mut Cx<'_, Machine>) -> Option<u64> {
        let got = || total(Count::PieceOut) + total(Count::FrameOut);
        let before = got();
        // Those that the hoard has are out too.
        let stacks = || left(Count::StackOut, Count::StackBack);
        let stacks_before = stacks();
        let done = self.tries_to_begin(cx);
        let place = got() - before;
        let sole = cx.narrow().expect("nobody ends it");
        cx.reopen(sole);
        // The hidden thread gives its stack back a moment later, and the hoard wants it.
        while stacks() > stacks_before {
            cx.breathe().expect("nobody ends it")
        }
        match done {
            Ok(()) => None,
            Err(NotBegun::NoMemory) => Some(place),
            Err(why) => panic!("something else is missing: {why:?}"),
        }
    }
    fn tries_to_begin(&self, cx: &mut Cx<'_, Machine>) -> Result<(), NotBegun> {
        let scene = self.new_scene(&mut cx.at)?;
        let all = cx.operations(&self.plumber.all)?;
        let what = (1, &scene, Slow::No);
        self.begins(cx, &all, &scene.reads, what, bytes_at(0, 1))?;
        Ok(())
    }
    /// After 2,000 rounds just as much is in use as after 100, and so as after 1,000.
    fn opens_and_closes(&self, cx: &mut Cx<'_, Machine>) {
        let all = self.its(cx);
        let mut earlier = None;
        for n in 1..=rounds() {
            let scene = self.scene(&mut cx.at);
            self.reads(cx, &all, &scene, 1, UNTOUCHED);
            scene.closes_reads(&mut cx.at.lend());
            finishes::<Machine>(&mut cx.at.lend());
            hears(cx, &scene, &[ends(1, Why::TheLastHandleHasGone)]);
            drop(scene);
            round_done();
            if n.is_multiple_of(100) {
                // The hidden thread may still be about to let go of the last one.
                let other = 1 - Cpu::cpu().id.0;
                cx.breathe().expect("nobody ends it");
                spin_until(|| last_event(other) == Event::Idle as u32);
                cx.breathe().expect("nobody ends it");
                let now = [
                    left(Count::FrameOut, Count::FrameBack),
                    left(Count::PieceOut, Count::PieceBack),
                    left(Count::StackOut, Count::StackBack),
                ];
                let before = *earlier.get_or_insert(now);
                assert_eq!(now, before, "frames, pieces and stacks that are out")
            }
        }
        cx.end_thread(WELL)
    }
}
/// It gives way to others meanwhile. If that never happens, the row stops.
#[track_caller]
fn until(cx: &mut Cx<'_, Machine>, mut done: impl FnMut(&mut At<'_, Top>) -> bool) {
    let too_late = too_late();
    while !done(&mut cx.at) {
        assert!(Cpu::now() < too_late, "{ONE_WAITS}");
        cx.breathe().expect("nobody ends it")
    }
}
fn gives_turn(cx: &mut Cx<'_, Machine>, to: u32) {
    turn().with(&mut cx.at, |turn, _| turn.0 = to)
}
fn waits_for(cx: &mut Cx<'_, Machine>, scene: &Scene, many: usize) {
    let done = (scene.port).wait(&mut cx.at, &cx.me, many, Until::default());
    assert!(done.is_ok(), "nobody ends it")
}
fn done(nr: u32, bytes: usize) -> (u32, HowItEnds) {
    let why = Why::Done;
    (nr, HowItEnds { bytes, why })
}
/// Nothing of it has moved.
fn ends(nr: u32, why: Why) -> (u32, HowItEnds) {
    (nr, HowItEnds { bytes: 0, why })
}
/// It waits until there are so many ends, and they are these.
#[track_caller]
fn hears(cx: &mut Cx<'_, Machine>, scene: &Scene, all: &[(u32, HowItEnds)]) {
    waits_for(cx, scene, all.len());
    let (heard, many) = (scene.port).with(&mut cx.at, |port, _| (port.heard, port.many));
    let its = heard.iter().flatten();
    assert!(
        many == all.len() && its.eq(all),
        "the program has heard {heard:?}, and not {all:?}"
    )
}
/// Another byte for whoever reads there, without an operation.
fn writes(cx: &mut Cx<'_, Machine>, scene: &Scene, byte: u8) {
    puts(cx, 0, &mut [byte]);
    let from = &mut Transfer::new(&cx.space, bytes_at(0, 1));
    let writer = &scene.writer;
    let Moved { bytes, end } = writer.write(&mut cx.at, &cx.me, from, Begins::New, |_| None);
    assert!(bytes == 1 && matches!(end, pipe::End::Done), "{end:?}")
}
/// As many as there is room for.
fn fills(cx: &mut Cx<'_, Machine>, scene: &Scene) {
    let from = &mut Transfer::new(&cx.space, bytes_at(0, PAGE));
    let writer = &scene.writer;
    let Moved { bytes, end } = writer.write(&mut cx.at, &cx.me, from, Begins::New, |_| None);
    assert!(bytes == PAGE && matches!(end, pipe::End::Done), "{end:?}")
}
/// Reads at most so many without an operation, and says how many there were.
fn takes(cx: &mut Cx<'_, Machine>, scene: &Scene, most: usize) -> usize {
    takes_to(cx, scene, bytes_at(PAGE, most))
}
/// The same, to that place. It waits until something is there.
fn takes_to(cx: &mut Cx<'_, Machine>, scene: &Scene, to: UserRange) -> usize {
    let to = &mut Transfer::new(&cx.space, to);
    let forever = |_: &mut At<'_, StreamL>| Some(Until::default());
    let reader = &scene.reader;
    let Moved { bytes, end } = reader.read(&mut cx.at, &cx.me, to, Begins::New, forever);
    assert!(matches!(end, pipe::End::Done), "{end:?}");
    bytes
}
impl Pooled for Works {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl ThreadRole<Machine> for Works {
    fn load(&self, cx: &mut Cx<'_, Machine>, _: &Bytes<Machine>) -> Result<(), StartError> {
        load_code(cx, toy!("toy_keeps"))?;
        has_its_pages(cx);
        Ok(())
    }
    fn syscall(&self, cx: &mut Cx<'_, Machine>, _: u16) {
        match cx.regs().call() {
            [PASS, ..] => {}
            [EXIT, ..] => panic!("a program of these rows ends in its first call"),
            call => panic!("no program of these rows calls {call:?}"),
        }
        let with = || self.scene.as_ref().expect("its maker gave it one");
        match self.does {
            Does::Reads => self.reads_two(cx),
            Does::ReadsNothing => self.reads_nothing(cx),
            Does::Cancels => self.cancels(cx),
            Does::ClosesBesideTheThread => self.closes_beside(cx, Who::TheThread),
            Does::ClosesBesideACall => self.closes_beside(cx, Who::ItsCall),
            Does::DiesBesideTheThread => self.dies(cx, Who::TheThread),
            Does::DiesBesideACall => self.dies(cx, Who::ItsCall),
            Does::WritesMuch => self.writes_much(cx),
            Does::IsFaster => self.is_faster(cx),
            Does::ClosesWhatWaits => self.closes_what_waits(cx),
            Does::SharesASide => self.shares_a_side(cx),
            Does::BeginsWithAnother => {
                let scene = self.scene(&mut cx.at);
                self.adds(cx, Does::IsTheOtherOne, &scene);
                self.begins_with_another(cx, &scene, 1)
            }
            Does::Execs => self.execs(cx),
            Does::GoesWithAll => self.goes_with_all(cx),
            Does::ComesTooLate => self.comes_too_late(cx),
            Does::HasNoMemory => self.has_no_memory(cx),
            Does::OpensAndCloses => self.opens_and_closes(cx),
            Does::KeepsThePipe => self.keeps_the_pipe(cx, with()),
            Does::KeepsThePipeFull => self.keeps_the_pipe_full(cx, with()),
            Does::WritesAByte => self.writes_a_byte(cx, with()),
            Does::IsTheOtherOne => self.begins_with_another(cx, with(), 2),
            Does::IsTheChild => self.is_the_child(cx, with()),
        }
    }
    fn trouble(&self, _: &mut Cx<'_, Machine>, trouble: Trouble) {
        panic!("no program of these rows makes a mistake: {trouble:?}")
    }
    fn attention(&self, _: &mut Cx<'_, Machine>, _: Alerts) {
        unreachable!("nobody posts an alert")
    }
    fn ending(&self, _: &mut Exiting<'_, Machine>) {}
}
struct OfOperations;
impl Pooled for OfOperations {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl ProcessRole<Machine> for OfOperations {
    fn ending(&self, _: &mut LastOut<'_, Machine>, _: End) {}
    fn ask(&self, _: &mut At<'_, Top>, _: Ask) {}
    fn oom_weight(&self) -> u8 {
        1
    }
    fn audit(&self, _: &mut AllIdle<'_, Machine>) -> Result<(), Finding> {
        Ok(())
    }
    fn describe(&self, out: &mut StallReport) {
        write!(out, "a process with operations").expect("room for that")
    }
}
