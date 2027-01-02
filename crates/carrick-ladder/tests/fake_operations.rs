//! The core's operations on the fake CPU, without any personality and without a process: their limits, what a hold costs with as many as a
//! program may have, and memory that runs out. The test does the hidden thread's rounds itself, so each comes where the test wants it.
//!
//! Where two CPUs meet, `model/operations.rs` of the kernel tries all orders. `kernel_operations.rs` has them on real CPUs.
use carrick_arch::{PAGE, Pages};
use carrick_kernel::{
    AllIdle, Finding, finishes,
    lookout::{Awaits, Entry, Kind, Sight},
    operations::{
        A_PROGRAM_MAY_HAVE, APart, AllOperations, Ends, Here, HowItEnds, NewOperation, NotBegun,
        OpEnd, OpNr, Operations, Pieces, PipeEnd, Side, Tried, Way, What, Why,
    },
    pipe::{Begins, Moved, Pipes, Reader, Writer},
    shown::Rests,
};
use carrick_ladder::{
    alone::alone,
    fake_cpu::{Fake, Refuse, Setup},
    one_each::{OneEach, Place, own_errands},
};
use carrick_mem::{
    Most, Parts, Pool, Pooled, Purse, Ref, STEPS_IN_ONE_HOLD, Space, Tally, Transfer, UserRange,
    as_dyn,
};
use carrick_sync::{At, Current, Drain, Level, Top};
use carrick_wire::{Count, Racy};
use std::marker::PhantomData;
use std::sync::{LazyLock, Mutex, OnceLock};

/// At so many sides may the programs of a container have operations here.
const MOST_SIDES: usize = 10_001;
/// As many operations as a program may have.
const MOST: usize = A_PROGRAM_MAY_HAVE.things;
/// So many pages has the program. Behind them is a hole.
const PAGES: usize = 4;

/// Where all of them come from. Each test has a process and a machine of its own.
fn from(at: &mut At<'_, Top>) -> &'static AllOperations<Fake> {
    static FROM: OnceLock<AllOperations<Fake>> = OnceLock::new();
    static RESTS: LazyLock<Rests<Fake>> = LazyLock::new(Rests::default);
    FROM.get_or_init(|| AllOperations::new(at, &RESTS, MOST_SIDES).expect("there is memory"))
}
/// All ends that anybody has heard of, in their order.
static HEARD: Mutex<Vec<(u32, HowItEnds)>> = Mutex::new(Vec::new());
/// The one that has the number 0.
fn ends(bytes: usize, why: Why) -> (u32, HowItEnds) {
    (0, HowItEnds { bytes, why })
}
fn heard() -> Vec<(u32, HowItEnds)> {
    std::mem::take(&mut *HEARD.lock().expect("a panic ends the test"))
}
/// The test's own number of an operation.
struct Hears(u32);
impl Pooled for Hears {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl Ends<Fake> for Hears {
    fn ends(&self, _: &mut Here<'_, '_, Fake>, how: HowItEnds) {
        let mut heard = HEARD.lock().expect("a panic ends the test");
        heard.push((self.0, how))
    }
}
/// One side of a pipe, and the end of the other one.
struct Reads {
    side: Ref<Side<Fake>>,
    other: Writer<Fake>,
}
struct Writes {
    side: Ref<Side<Fake>>,
    other: Reader<Fake>,
}
/// The only CPU, with a program on it.
struct Program<'a, 'b> {
    at: &'a mut At<'b, Top>,
    me: &'a Current<'a, Fake>,
    space: &'a Space<Fake>,
    /// Its first page.
    start: u64,
    by: Ref<Tally<Fake>>,
}
impl<'b> Program<'_, 'b> {
    fn here(&mut self) -> Here<'_, 'b, Fake> {
        let Program { at, me, space, .. } = self;
        Here { at, me, space }
    }
    fn drains(&mut self) {
        own_errands(&mut self.at.lend())
    }
    fn operations(&mut self) -> Ref<Operations<Fake>> {
        let from = from(self.at);
        Operations::new(self.at, self.me, from, self.by.clone()).expect("there is memory")
    }
    fn pipe(&mut self) -> (Reader<Fake>, Writer<Fake>) {
        static PIPES: LazyLock<Pipes<Fake>> = LazyLock::new(Pipes::default);
        let ends = PIPES.open(self.at, Pages(1), &self.by);
        ends.expect("there is memory")
    }
    fn reads(&mut self) -> Reads {
        let (reader, other) = self.pipe();
        let from = from(self.at);
        let side = Side::reads(self.at, from, &reader).expect("there is memory");
        Reads { side, other }
    }
    fn writes(&mut self) -> Writes {
        let (other, writer) = self.pipe();
        let from = from(self.at);
        let side = Side::writes(self.at, from, &writer).expect("there is memory");
        Writes { side, other }
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "a test says itself where its bytes are"
    )]
    fn range(&self, from: usize, len: usize) -> UserRange {
        UserRange::new(self.start + from as u64, len).expect("an address")
    }
    fn hears(&mut self, name: u32) -> Ref<dyn Ends<Fake>> {
        static HEARS: Pool<Hears> = Pool::new::<Fake>();
        let hears = Ref::new(self.at, &HEARS, Hears(name)).expect("there is memory");
        as_dyn!(hears, dyn Ends<Fake>)
    }
    /// For the program's first byte.
    fn small(
        &mut self,
        all: &Operations<Fake>,
        name: &Ref<dyn Ends<Fake>>,
    ) -> Result<NewOperation<Fake>, NotBegun> {
        let piece = self.range(0, 1);
        let memory = Pieces::one(self.at, piece)?;
        all.operation(self.at, memory, name.clone())
    }
    fn begins(
        &mut self,
        all: &Operations<Fake>,
        side: &Ref<Side<Fake>>,
        name: &Ref<dyn Ends<Fake>>,
    ) -> Result<OpNr, NotBegun> {
        let new = self.small(all, name)?;
        let nr = new.nr();
        all.begins(&mut self.here(), side, new)?;
        Ok(nr)
    }
    fn puts(&mut self, bytes: &mut [u8]) {
        let mut its = Transfer::new(self.space, self.range(0, bytes.len()));
        let put = its.put(self.at, self.me, &Racy::of(bytes));
        put.expect("there is memory")
    }
    fn goes<E: OpEnd<Fake>>(&mut self, side: Ref<Side<Fake, E>>) {
        Side::the_last_handle_goes(side, &mut self.at.lend());
        finishes::<Fake>(&mut self.at.lend());
        self.drains()
    }
    /// The program ends, or whoever stands for it.
    fn ends<E: OpEnd<Fake>>(&mut self, all: Ref<Operations<Fake, E>>) {
        all.lets_go(self.at);
        drop(all);
        self.drains()
    }
    /// How many frames count for the container beside its memories.
    fn held(&mut self) -> usize {
        self.drains();
        self.by.held().0
    }
}
/// How many pieces are out.
fn out() -> u64 {
    let counts = Fake::counts();
    let [out, back] = [Count::PieceOut, Count::PieceBack].map(|what| counts[what as usize]);
    out - back
}
/// How many somebody has ever asked for.
fn asked_for() -> u64 {
    Fake::counts()[Count::PieceOut as usize]
}
fn once(name: &str, ram: u64, test: impl Fn(&mut Program) + Sync) {
    alone(name, || {
        let setup = Setup {
            cpus: 1,
            ram,
            drain: own_errands,
        };
        Fake::run(setup, |_, at, me| {
            Fake::with_pages(at, me, PAGES, |at, space, start| {
                let by = Tally::new(at).expect("there is memory");
                let start = start.get();
                let program = &mut Program {
                    at,
                    me,
                    space,
                    start,
                    by,
                };
                test(program);
                assert_eq!(
                    program.held(),
                    0,
                    "something still counts for the container"
                )
            })
        });
        assert_eq!(out(), 0, "pieces stayed behind")
    })
}
#[track_caller]
fn is_short(what: &str, steps: u64) {
    println!("{what}: {steps} steps");
    assert!(steps <= STEPS_IN_ONE_HOLD.into(), "{what}: {steps} steps")
}

/// One more is refused before it takes any memory, and nothing has begun. Another program of the same container has its own limit. Once somebody
/// has told the end of one, there is room again. All of them count for the container.
#[test]
fn a_program_has_so_many_operations() {
    once("a_program_has_so_many_operations", 128 << 20, |program| {
        let (all, others) = (program.operations(), program.operations());
        let Reads { side, other } = program.reads();
        let name = program.hears(0);
        let empty = program.held();
        let first = program.begins(&all, &side, &name).expect("the first one");
        for _ in 1..MOST {
            program
                .begins(&all, &side, &name)
                .expect("it may have them");
        }
        let held = program.held() - empty;
        println!("{MOST} operations count {held} frames");
        // Each has a place in a map, a list of one piece, and what holds that.
        let bytes = held * PAGE / MOST;
        assert!((100..=1_000).contains(&bytes), "one counts {bytes} bytes");
        let piece = program.range(0, 1);
        let memory = Pieces::one(program.at, piece).expect("there is memory");
        let before = asked_for();
        let more = all.operation(program.at, memory, name.clone());
        assert!(matches!(more, Err(NotBegun::TooMany)), "one too many");
        assert_eq!(asked_for(), before, "it took memory first");
        let another = program.begins(&others, &side, &name);
        another.expect("another program");
        assert!(all.cancels(&mut program.here(), &side, first));
        let more = program.begins(&all, &side, &name);
        assert!(
            matches!(more, Err(NotBegun::TooMany)),
            "nobody has heard of an end yet"
        );
        assert!(all.a_round(&mut program.here()));
        assert_eq!(heard(), [ends(0, Why::Cancelled)]);
        program
            .begins(&all, &side, &name)
            .expect("there is room again");
        program.goes(side);
        for all in [all, others] {
            program.ends(all)
        }
        assert_eq!(heard(), [], "who goes hears of nothing");
        other.close(&mut program.at.lend());
        drop(name);
    })
}
/// One more is refused, before it takes any memory. A list of as many as there may be is served piece by piece.
#[test]
fn an_operation_has_so_many_pieces() {
    const MANY: usize = Pieces::<Fake>::MOST;
    once("an_operation_has_so_many_pieces", 8 << 20, |program| {
        let all = program.operations();
        let before = asked_for();
        let more = Pieces::<Fake>::with_room_for(program.at, MANY + 1);
        assert!(matches!(more, Err(NotBegun::TooManyPieces)), "one too many");
        assert_eq!(asked_for(), before, "it took memory first");
        let Writes { side, other } = program.writes();
        let mut own: Vec<u8> = (0..MANY).map(|n| (n % 251) as u8).collect();
        program.puts(&mut own);
        // From the last byte to the first.
        let mut memory = Pieces::with_room_for(program.at, MANY).expect("there is memory");
        for n in (0..MANY).rev() {
            memory.adds(program.range(n, 1)).expect("there is room")
        }
        assert!(memory.adds(program.range(0, 1)).is_err(), "it's full");
        let name = program.hears(0);
        let new = all.operation(program.at, memory, name).expect("one");
        let began = all.begins(&mut program.here(), &side, new);
        began.expect("one operation");
        assert_eq!(heard(), [ends(MANY, Why::Done)]);
        own.reverse();
        assert_eq!(reads(program, &other, MANY), own);
        program.goes(side);
        other.close(&mut program.at.lend());
        program.ends(all)
    })
}
/// All of a program's operations together have only so many pieces. One that would bring more is refused before it takes any memory, and leaves nothing
/// behind: one with fewer still fits. Another program of the same container has its own limit. Once somebody has told the end of one, there is room again.
#[test]
fn a_programs_pieces_have_a_limit_too() {
    const MANY: usize = Pieces::<Fake>::MOST;
    const LISTS: usize = A_PROGRAM_MAY_HAVE.parts.0 as usize / MANY;
    once("a_programs_pieces_have_a_limit_too", 32 << 20, |program| {
        let (all, others) = (program.operations(), program.operations());
        let Reads { side, other } = program.reads();
        let name = program.hears(0);
        let of = |program: &mut Program, all: &Operations<Fake>, pieces: usize| {
            let mut memory = Pieces::with_room_for(program.at, pieces).expect("there is memory");
            for n in 0..pieces {
                memory.adds(program.range(n, 1)).expect("there is room")
            }
            let before = asked_for();
            let new = all.operation(program.at, memory, name.clone());
            if new.is_err() {
                assert_eq!(asked_for(), before, "it took memory first")
            }
            new
        };
        let begins = |program: &mut Program, all: &Operations<Fake>, pieces: usize| {
            let new = of(program, all, pieces)?;
            let nr = new.nr();
            all.begins(&mut program.here(), &side, new)?;
            Ok::<_, NotBegun>(nr)
        };
        let first = begins(program, &all, MANY).expect("the first one");
        for _ in 2..LISTS {
            begins(program, &all, MANY).expect("it may have them");
        }
        begins(program, &all, MANY - 1).expect("one piece is left");
        let held = program.held();
        // More often than it may have operations. None of them may count.
        for _ in 0..=MOST {
            match of(program, &all, 2) {
                Err(NotBegun::TooManyPiecesTogether) => {}
                Ok(_) => panic!("one piece too many"),
                Err(why) => panic!("whoever was refused left something behind: {why:?}"),
            }
        }
        assert_eq!(program.held(), held, "whoever was refused counts");
        begins(program, &all, 1).expect("the last piece");
        let more = of(program, &all, 1).err();
        assert!(
            matches!(more, Some(NotBegun::TooManyPiecesTogether)),
            "one piece too many: {more:?}"
        );
        begins(program, &all, 0).expect("one without a piece");
        begins(program, &others, MANY).expect("another program");
        assert!(all.cancels(&mut program.here(), &side, first));
        assert!(
            of(program, &all, 1).is_err(),
            "nobody has heard of an end yet"
        );
        assert!(all.a_round(&mut program.here()));
        assert_eq!(heard(), [ends(0, Why::Cancelled)]);
        begins(program, &all, MANY).expect("there is room again");
        program.goes(side.clone());
        for all in [all, others] {
            program.ends(all)
        }
        other.close(&mut program.at.lend());
    })
}
/// A list counts with the room that it has taken, and not with what is in it: for its program's limit, and for the container. No more goes into it than
/// it counts for. Then all of it is gone.
#[test]
fn a_list_counts_with_all_its_room() {
    const MANY: usize = Pieces::<Fake>::MOST;
    const LISTS: usize = A_PROGRAM_MAY_HAVE.parts.0 as usize / MANY;
    once("a_list_counts_with_all_its_room", 32 << 20, |program| {
        let all = program.operations();
        let name = program.hears(0);
        let with_one = |program: &mut Program, room| {
            let mut memory = Pieces::with_room_for(program.at, room).expect("there is memory");
            memory.adds(program.range(0, 1)).expect("there is room");
            memory
        };
        let mut short = with_one(program, 1);
        let more = short.adds(program.range(1, 1));
        assert!(more.is_err(), "more than it counts for");
        let empty = program.held();
        let mut kept = Vec::new();
        for _ in 0..LISTS {
            let memory = with_one(program, MANY);
            let new = all.operation(program.at, memory, name.clone());
            kept.push(new.expect("it may have them"))
        }
        let (held, list) = (program.held() - empty, MANY * size_of::<UserRange>());
        assert!(
            held * PAGE >= LISTS * list,
            "a list with one piece in it counts less than it takes: {held} frames"
        );
        let more = all.operation(program.at, short, name.clone()).err();
        assert!(
            matches!(more, Some(NotBegun::TooManyPiecesTogether)),
            "a list with one piece in it: {more:?}"
        );
        drop((kept, name));
        program.ends(all)
    })
}
/// An owner has one thing with parts, and as many parts as it may have. One without any still gets its place, and the limit on things is there as before.
#[test]
fn whoever_brings_no_parts_has_no_limit_there() {
    static PURSES: Pool<Purse<Fake>> = Pool::new::<Fake>();
    once(
        "whoever_brings_no_parts_has_no_limit_there",
        8 << 20,
        |program| {
            let purse = Purse::new(program.by.clone());
            let purse = Ref::new(program.at, &PURSES, purse).expect("there is memory");
            let parts = Parts(2);
            let with_parts = Purse::one_more_of(&purse, 1, parts, Most { things: 2, parts });
            let without = Purse::one_more(&purse, 1, 2);
            assert!(without.is_some(), "one without parts is refused");
            assert!(Purse::one_more(&purse, 1, 2).is_none(), "one too many");
            drop((with_parts.expect("the first one"), without));
            assert_eq!(purse.many(), 0, "what has gone still counts")
        },
    )
}
/// Reads into the program's last pages, without an operation, and says what was there.
fn reads(program: &mut Program, reader: &Reader<Fake>, most: usize) -> Vec<u8> {
    let range = program.range(2 * PAGE, most);
    let mut its = Transfer::new(program.space, range);
    let Moved { bytes, .. } = reader.read(program.at, program.me, &mut its, Begins::New, |_| None);
    let mut own = vec![0; bytes];
    let mut its = Transfer::new(program.space, program.range(2 * PAGE, bytes));
    let got = its.get(program.at, program.me, &Racy::of(&mut own));
    got.expect("its own");
    own
}
/// A pipe has room for one page. A write of three pieces, a page and a half long, stops inside of the second one, and goes on from there.
#[test]
fn a_write_goes_on_inside_of_a_piece() {
    once("a_write_goes_on_inside_of_a_piece", 8 << 20, |program| {
        let all = program.operations();
        let Writes { side, other } = program.writes();
        let mut own: Vec<u8> = (0..A_WRITE).map(|n| (n % 251) as u8).collect();
        program.puts(&mut own);
        half_of_it_is_in(program, &all, &side);
        let mut got = reads(program, &other, PAGE);
        assert_eq!(got.len(), PAGE, "the pipe was full");
        program.drains();
        assert!(all.a_round(&mut program.here()));
        assert_eq!(heard(), [ends(A_WRITE, Why::Done)]);
        got.extend(reads(program, &other, PAGE));
        assert!(got == own, "the bytes come in their order");
        program.goes(side);
        other.close(&mut program.at.lend());
        program.ends(all)
    })
}
/// Three pieces, and none ends where a page does.
const LONG: [usize; 3] = [1_000, PAGE - 500, PAGE / 2 - 500];
const A_WRITE: usize = LONG[0] + LONG[1] + LONG[2];
/// A write of all three, at an empty pipe.
fn half_of_it_is_in(program: &mut Program, all: &Operations<Fake>, side: &Ref<Side<Fake>>) -> OpNr {
    let mut memory = Pieces::with_room_for(program.at, 3).expect("there is memory");
    let mut start = 0;
    for len in LONG {
        let piece = program.range(start, len);
        memory.adds(piece).expect("there is room");
        start += len
    }
    let name = program.hears(0);
    let new = all.operation(program.at, memory, name).expect("one");
    let nr = new.nr();
    all.begins(&mut program.here(), side, new).expect("one");
    assert_eq!(heard(), [], "half of it waits");
    nr
}
/// Half of a write is in, and then it's over. Whatever ended it, the program hears that, and how much is in.
#[test]
fn half_a_write_says_what_ended_it() {
    once("half_a_write_says_what_ended_it", 8 << 20, |program| {
        for why in [
            Why::Cancelled,
            Why::TheLastHandleHasGone,
            Why::NobodyIsThere,
        ] {
            let all = program.operations();
            let Writes { side, other } = program.writes();
            let nr = half_of_it_is_in(program, &all, &side);
            match why {
                Why::Cancelled => {
                    assert!(all.cancels(&mut program.here(), &side, nr), "it waits")
                }
                Why::TheLastHandleHasGone => program.goes(side.clone()),
                Why::NobodyIsThere
                | Why::Done
                | Why::Broken
                | Why::ItsOwnSideIsOver
                | Why::Failed(_) => other.close(&mut program.at.lend()),
            }
            program.drains();
            assert!(all.a_round(&mut program.here()));
            assert_eq!(heard(), [ends(PAGE, why)], "what ended half a write");
            if why != Why::TheLastHandleHasGone {
                program.goes(side)
            }
            if why != Why::NobodyIsThere {
                other.close(&mut program.at.lend())
            }
            program.ends(all)
        }
    })
}

/// A program has as many operations as it may. Whatever happens to one of them is about that one, and what happens to all comes in parts with
/// a pause between.
#[test]
fn a_hold_is_short_with_as_many_as_there_may_be() {
    /// So many go in each part.
    const A_PART: usize = 32;
    let name = "a_hold_is_short_with_as_many_as_there_may_be";
    once(name, 128 << 20, |program| {
        let all = program.operations();
        let Reads { side, other } = program.reads();
        let name = program.hears(0);
        let mut nrs = Vec::new();
        let ((), longest) = OneEach::longest_hold(|| {
            for _ in 0..MOST {
                nrs.push(program.begins(&all, &side, &name).expect("one of them"))
            }
        });
        is_short("one begins, in one hold", longest);
        let (_, longest) = OneEach::longest_hold(|| {
            for nr in [0, 1, MOST / 2, MOST - 1] {
                assert!(all.cancels(&mut program.here(), &side, nrs[nr]));
                assert!(all.a_round(&mut program.here()));
                program.begins(&all, &side, &name).expect("one more");
            }
        });
        is_short("a cancel, and its end, in one hold", longest);
        assert_eq!(heard().len(), 4);
        let mut pauses = 0;
        let (((), hold), part) = OneEach::longest_part(|| {
            OneEach::longest_hold(|| pausing(&mut pauses, || program.goes(side.clone())))
        });
        is_short("the last handle goes, in one hold", hold);
        is_short("the last handle goes, from pause to pause", part);
        println!("with {pauses} pauses");
        assert!(pauses >= MOST / A_PART, "only {pauses} pauses");
        // The thread tells some of them, and then the program ends.
        for _ in 0..100 {
            assert!(all.a_round(&mut program.here()));
        }
        assert_eq!(heard(), [ends(0, Why::TheLastHandleHasGone); 100]);
        its_end_is_short(program, all, MOST - 100);
        assert_eq!(heard(), [], "who goes hears of nothing");
        other.close(&mut program.at.lend());
        drop((side, name));

        // None of these has been cancelled.
        let all = program.operations();
        let Reads { side, other } = program.reads();
        let name = program.hears(0);
        for _ in 0..MOST {
            program.begins(&all, &side, &name).expect("one of them");
        }
        its_end_is_short(program, all, MOST);
        program.goes(side);
        other.close(&mut program.at.lend());
        assert_eq!(heard(), [], "who goes hears of nothing");
        drop(name)
    })
}
fn pausing<R>(pauses: &mut usize, body: impl FnOnce() -> R) -> R {
    let count = || {
        *pauses += 1;
        false
    };
    OneEach::during_if(Place::Pauses, count, body)
}
/// So many go with it.
fn its_end_is_short(program: &mut Program, all: Ref<Operations<Fake>>, many: usize) {
    let mut pauses = 0;
    let (((), hold), part) = OneEach::longest_part(|| {
        OneEach::longest_hold(|| pausing(&mut pauses, || program.ends(all)))
    });
    is_short("the program ends, in one hold", hold);
    is_short("the program ends, from pause to pause", part);
    println!("with {pauses} pauses");
    assert!(pauses >= many / 32, "only {pauses} pauses")
}
/// The same with ten thousand sides, and an operation at each. A container may have no more of them here.
#[test]
fn a_hold_is_short_with_many_sides() {
    const MANY: usize = MOST_SIDES - 1;
    once("a_hold_is_short_with_many_sides", 128 << 20, |program| {
        let all = program.operations();
        let name = program.hears(0);
        let mut pipes: Vec<Reads> = (0..MANY).map(|_| program.reads()).collect();
        let ((), longest) = OneEach::longest_hold(|| {
            for Reads { side, .. } in &pipes {
                program.begins(&all, side, &name).expect("one of them");
            }
        });
        is_short("one begins at a new side, in one hold", longest);
        let Reads { side, other } = program.reads();
        let before = program.held();
        let more = program.begins(&all, &side, &name);
        assert!(matches!(more, Err(NotBegun::TooManySides)), "one too many");
        assert_eq!(program.held(), before, "what was refused still counts");
        program.goes(side);
        other.close(&mut program.at.lend());
        let last = pipes.pop().expect("one of them");
        let ((), part) = OneEach::longest_part(|| program.goes(last.side));
        is_short("the last handle of one of them goes", part);
        last.other.close(&mut program.at.lend());
        assert!(all.a_round(&mut program.here()));
        assert_eq!(heard(), [ends(0, Why::TheLastHandleHasGone)]);
        its_end_is_short(program, all, MANY - 1);
        for Reads { side, other } in pipes {
            program.goes(side);
            other.close(&mut program.at.lend())
        }
        assert_eq!(heard(), [], "who goes hears of nothing");
        drop(name)
    })
}
/// There is no memory at one place after the other. Whoever begins hears so, nothing has begun, and nobody hears of an end.
#[test]
fn whoever_begins_may_find_no_memory() {
    once("whoever_begins_may_find_no_memory", 8 << 20, |program| {
        let mut refusals = 0;
        // Only a request for a frame can be refused, and the heap makes none while it has a spare piece. So the spare ones have to run out.
        let mut kept = Vec::new();
        let name = program.hears(0);
        for round in 0..200 {
            for n in 0.. {
                let (counted, before) = (program.held(), out());
                let (made, refused) = Refuse::From(n).during(|| makes_one(program, &name));
                match made {
                    Some(made) => {
                        assert!(!refused, "it has all that it wants");
                        kept.push(made);
                        break;
                    }
                    None => {
                        assert_eq!(program.held(), counted, "{round}, place {n}: it counts");
                        assert_eq!(out(), before, "{round}, place {n}: pieces stayed behind");
                        refusals += 1
                    }
                }
            }
        }
        println!("{refusals} refusals");
        assert!(refusals >= 20, "only {refusals} refusals");
        assert_eq!(heard(), [], "nothing has begun");
        for (all, Reads { side, other }) in kept {
            program.goes(side);
            program.ends(all);
            other.close(&mut program.at.lend())
        }
        drop(name)
    })
}
/// A program's operations with the first one of them, at a pipe of its own. `None` if there is no memory for all of it.
fn makes_one(
    program: &mut Program,
    name: &Ref<dyn Ends<Fake>>,
) -> Option<(Ref<Operations<Fake>>, Reads)> {
    static PIPES: LazyLock<Pipes<Fake>> = LazyLock::new(Pipes::default);
    let from = from(program.at);
    let (reader, other) = PIPES.open(program.at, Pages(1), &program.by).ok()?;
    let Ok(side) = Side::reads(program.at, from, &reader) else {
        reader.close(&mut program.at.lend());
        other.close(&mut program.at.lend());
        return None;
    };
    let its = Operations::new(program.at, program.me, from, program.by.clone());
    if let Ok(all) = its {
        match program.begins(&all, &side, name) {
            Ok(_) => return Some((all, Reads { side, other })),
            Err(why) => assert!(matches!(why, NotBegun::NoMemory), "{why:?}"),
        }
        program.ends(all)
    }
    program.goes(side);
    other.close(&mut program.at.lend());
    None
}

/// What a personality has whose programs have operations at more than pipes: one type for all of them, with a place for each. Here there is only the
/// pipe.
enum AnyEnd {
    OfAPipe(PipeEnd<Fake>),
}
type OfThePipe = <PipeEnd<Fake> as OpEnd<Fake>>::Places;
#[derive(Default)]
struct AnyPlaces {
    /// Whatever another end would have.
    _another: u64,
    pipe: OfThePipe,
}
struct ToThePipe<W>(PhantomData<W>);
impl<K: Kind<Fake>, W: Way<K, Fake, AnyPlaces>> Way<K, Fake, OfThePipe> for ToThePipe<W> {
    fn place(entry: &Entry<K, Fake>) -> &OfThePipe {
        &W::place(entry).pipe
    }
}
impl OpEnd<Fake> for AnyEnd {
    type Places = AnyPlaces;
    type Asks = ();
    fn looks<H: Level>(&self, at: &mut At<'_, H>) -> Sight {
        let AnyEnd::OfAPipe(end) = self;
        end.looks(at)
    }
    fn enrols<H: Level, K: Kind<Fake>, W: Way<K, Fake, AnyPlaces>>(
        &self,
        at: &mut At<'_, H>,
        entry: &Ref<Entry<K, Fake>>,
        awaits: Awaits,
    ) {
        let AnyEnd::OfAPipe(end) = self;
        end.enrols::<_, _, ToThePipe<W>>(at, entry, awaits)
    }
    fn withdraws<H: Level>(&self, at: &mut At<'_, H>, places: &AnyPlaces) {
        let AnyEnd::OfAPipe(end) = self;
        end.withdraws(at, &places.pipe)
    }
    fn audits(&self, idle: &mut AllIdle<'_, Fake>, places: &AnyPlaces) -> Result<(), Finding> {
        let AnyEnd::OfAPipe(end) = self;
        end.audits(idle, &places.pipe)
    }
    fn a_part(&self) -> APart {
        let AnyEnd::OfAPipe(end) = self;
        end.a_part()
    }
    fn tries(&self, here: &mut Here<'_, '_, Fake>, what: What<'_, Fake>) -> Tried {
        let AnyEnd::OfAPipe(end) = self;
        end.tries(here, what)
    }
    fn closes(&self, at: &mut At<'_, Drain>) {
        let AnyEnd::OfAPipe(end) = self;
        end.closes(at)
    }
}
/// A personality can put the pipe into a type of its own, from outside of the kernel's crate. A read waits there, a write at the same kind of side
/// ends it, and a second one hears that nobody writes any more.
#[test]
fn a_pipe_may_be_one_of_several_kinds_of_end() {
    once(
        "a_pipe_may_be_one_of_several_kinds_of_end",
        8 << 20,
        |program| {
            static FROM: OnceLock<AllOperations<Fake, AnyEnd>> = OnceLock::new();
            static RESTS: LazyLock<Rests<Fake>> = LazyLock::new(Rests::default);
            let (reader, writer) = program.pipe();
            let Program { at, me, by, .. } = program;
            let from =
                FROM.get_or_init(|| AllOperations::new(at, &RESTS, 8).expect("there is memory"));
            let all = Operations::new(at, me, from, by.clone()).expect("there is memory");
            let ends = [PipeEnd::reads(&reader), PipeEnd::writes(&writer)];
            let [reads, writes] = ends.map(|end| {
                let side = Side::new(program.at, from, AnyEnd::OfAPipe(end));
                side.expect("there is memory")
            });
            let begins = |program: &mut Program, name, side| {
                let name = program.hears(name);
                let piece = program.range(0, 1);
                let memory = Pieces::one(program.at, piece).expect("there is memory");
                let new = all
                    .operation(program.at, memory, name)
                    .expect("there is room");
                all.begins(&mut program.here(), side, new)
                    .expect("one operation")
            };
            begins(program, 1, &reads);
            begins(program, 2, &reads);
            assert_eq!(heard(), [], "nothing is there");
            begins(program, 3, &writes);
            let done = |bytes, why| HowItEnds { bytes, why };
            assert_eq!(heard(), [(3, done(1, Why::Done))]);
            program.drains();
            assert!(all.a_round(&mut program.here()));
            assert_eq!(heard(), [(1, done(1, Why::Done))]);
            program.goes(writes);
            assert!(all.a_round(&mut program.here()));
            assert_eq!(heard(), [(2, done(0, Why::NobodyIsThere))]);
            program.goes(reads);
            program.ends(all)
        },
    )
}
