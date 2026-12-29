//! One pipe with room for a page, and several programs at its ends (#5219).
//!
//! **It runs the library's own pipe,** `pipe/neutral.rs`, compiled in here by its path, with programs' own memory. A write pauses after each
//! turn, so that others come in between. `pipe/model.rs` takes many more orders and far more programs, but of a sketch. This one shows
//! that the code does what the sketch says where two CPUs meet: as somebody falls asleep, dies, or lets go of its turn.
use super::{
    fewer_in_the_model,
    machine::{beside, have_pages, join_all, nothing_is_left, reach, runs, start_with, wait_for},
    platform::{Loom, World, top, whole},
    wrong,
};
use carrick_arch::{PAGE, Pages, Rights, UserVa, VaRange};
use carrick_kernel::{StreamEnd, drain_here};
use carrick_mem::{MapError, Mapped, Mark, NewMapping, Ref, Space, Tally, Transfer, UserRange};
use carrick_sync::{At, Current, Ended, SizeL, Until};
use carrick_wire::Racy;
use neutral::{Awaits, Begins, End, Moved, Pipes, Reader, There, Writer};
use std::{boxed::Box, sync::Arc, vec, vec::Vec};

#[path = "../../src/pipe/neutral.rs"]
#[expect(dead_code, reason = "nobody asks for its size here")]
mod neutral;

carrick_kernel::scenarios! {
    the_last_writer_goes = the_last_writer_goes::<SHIPS>, Some(2);
    the_last_reader_goes = the_last_reader_goes::<SHIPS>, Some(3);
    // With two switches, each of these takes more than a minute.
    one_in_line_is_killed = one_in_line_is_killed::<SHIPS>, Some(1);
    a_watcher_beside_a_reader = a_watcher_beside_a_reader::<SHIPS>, Some(1);
    a_pause_beside_the_others = a_pause_beside_the_others::<SHIPS>, Some(2);
}

type S<const SHIPS: bool> = Loom<SHIPS>;

/// It waits for the other side, however long that takes.
fn forever(_: &mut At<'_, SizeL>) -> Option<Until> {
    Some(Until::default())
}
/// A thread with two pages of its own, which it has touched. So no copy waits for memory.
struct Program<const SHIPS: bool> {
    me: Current<'static, S<SHIPS>>,
    space: Ref<Space<S<SHIPS>>>,
}
const HERE: u64 = 1 << 21;
/// What this program's pages begin with.
fn letter(n: usize) -> u8 {
    b'a' + n as u8
}
impl<const SHIPS: bool> Program<SHIPS> {
    fn new(world: &'static World<SHIPS>, n: usize) -> Self {
        let me = world.me(n);
        let space = Space::<S<SHIPS>>::new(&mut top()).expect("there is memory");
        let new = NewMapping {
            rights: Some(Rights {
                write: true,
                execute: false,
            }),
            mark: Mark::default(),
            what: Mapped::Private(None),
        };
        let range = VaRange {
            start: UserVa::new(HERE).expect("a program's address"),
            pages: Pages(2),
        };
        let mapped = space.change(&mut top(), &me, |all, at| {
            all.map(at, &me, range, new)?;
            Ok::<_, MapError>(())
        });
        mapped.expect("there is room");
        let program = Program { me, space };
        for page in 0..2 {
            let mut byte = [letter(n)];
            let put = program.memory(page * PAGE, 1);
            { put }
                .put(&mut top(), &program.me, &Racy::of(&mut byte))
                .expect("there is memory")
        }
        program
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "a test says itself where its bytes are"
    )]
    fn memory(&self, from: usize, len: usize) -> Transfer<'_, S<SHIPS>> {
        let range = UserRange::new(HERE + from as u64, len);
        Transfer::new(&self.space, range.expect("a program's address"))
    }
    fn reads(&self, from: &Reader<S<SHIPS>>, most: usize) -> Moved {
        from.read(&mut top(), &self.me, &mut self.memory(0, most), forever)
    }
    /// The first few bytes of its memory: as many as it has just read, and two at most.
    fn has(&self, bytes: usize) -> Vec<u8> {
        let mut own = vec![0; bytes.min(2)];
        self.memory(0, own.len())
            .get(&mut top(), &self.me, &Racy::of(&mut own))
            .expect("its own");
        own
    }
    /// All of it, with as many pauses as it takes. Or why not.
    fn writes(&self, to: &Writer<S<SHIPS>>, len: usize) -> End {
        let (mut done, mut begins) = (0, Begins::New);
        loop {
            let mut from = self.memory(done, len - done);
            let Moved { bytes, end } = to.write(&mut top(), &self.me, &mut from, begins, forever);
            done += bytes;
            match end {
                End::Pause => begins = Begins::GoesOn(Until::default()),
                End::Done => {
                    assert_eq!(done, len, "a write is done, and not all is in the pipe");
                    return end;
                }
                End::WouldWait | End::NobodyReads | End::NoPage | End::Ended(_) => return end,
            }
        }
    }
}
struct Scenario<const SHIPS: bool> {
    programs: [Program<SHIPS>; 3],
    reader: Reader<S<SHIPS>>,
    writer: Writer<S<SHIPS>>,
}
/// Three programs, and a pipe with room for one page. This CPU has the first one.
fn begins<const SHIPS: bool>() -> (&'static World<SHIPS>, Scenario<SHIPS>) {
    start_with::<SHIPS>(1024, |_, _| Ok(()));
    have_pages();
    // They stay until the next order has begun, as the machine does.
    let world: &'static World<SHIPS> = Box::leak(Box::new(World::new()));
    let pipes: &'static Pipes<S<SHIPS>> = Box::leak(Box::default());
    runs(world.me(0));
    let programs = [0, 1, 2].map(|n| Program::new(world, n));
    let by = Tally::new(&mut top()).expect("there is memory");
    let (reader, writer) = (pipes.open(&mut top(), Pages(1), &by)).expect("there is memory");
    drains::<SHIPS>();
    let scenario = Scenario {
        programs,
        reader,
        writer,
    };
    (world, scenario)
}
fn drains<const SHIPS: bool>() {
    drain_here::<S<SHIPS>>(&mut top().lend())
}
fn over<const SHIPS: bool>(all: impl Sized) {
    drop(all);
    drains::<SHIPS>();
    nothing_is_left::<SHIPS>()
}

/// It writes a byte and closes its end, as somebody reads. The byte comes first, and then the end.
fn the_last_writer_goes<const SHIPS: bool>() {
    let (world, all) = begins::<SHIPS>();
    let Scenario {
        programs: [first, second, third],
        reader,
        writer,
    } = all;
    beside::<SHIPS>(move || {
        runs(world.me(1));
        let wrote = second.writes(&writer, 1);
        assert!(matches!(wrote, End::Done), "{wrote:?}");
        writer.close(&mut top().lend());
        drop((second, writer));
        drains::<SHIPS>()
    });
    for (nth, want) in [(1, 1), (2, 0)] {
        let Moved { bytes, end } = first.reads(&reader, PAGE);
        assert!(
            bytes == want && matches!(end, End::Done),
            "read {nth} has {bytes} bytes: {end:?}"
        )
    }
    join_all::<SHIPS>();
    over::<SHIPS>((first, third, reader))
}
/// The pipe is full, and the only reader goes as somebody writes.
fn the_last_reader_goes<const SHIPS: bool>() {
    let (world, all) = begins::<SHIPS>();
    let Scenario {
        programs: [first, second, third],
        reader,
        writer,
    } = all;
    first.writes(&writer, PAGE);
    beside::<SHIPS>(move || {
        runs(world.me(1));
        reader.close(&mut top().lend());
        drop((second, reader));
        drains::<SHIPS>()
    });
    let end = first.writes(&writer, 1);
    assert!(matches!(end, End::NobodyReads), "{end:?}");
    join_all::<SHIPS>();
    over::<SHIPS>((first, third, writer))
}
/// Two write a byte each into a full pipe, and one of them is killed. Somebody reads until the other one's byte is there. It comes, wherever
/// the killed one was: not there yet, first in line, asleep, just woken, or through with its write.
///
/// No mistake: nobody has to pass a wake on, so there is no line that one could take away.
fn one_in_line_is_killed<const SHIPS: bool>() {
    let (world, all) = begins::<SHIPS>();
    let Scenario {
        programs: [first, second, third],
        reader,
        writer,
    } = all;
    first.writes(&writer, PAGE);
    let writer = Arc::new(writer);
    let [its, another] = [writer.clone(), writer.clone()];
    beside::<SHIPS>(move || {
        runs(world.me(1));
        let end = second.writes(&its, 1);
        let is_killed = matches!(end, End::Ended(StreamEnd::Ended(Ended::Killed(_))));
        assert!(is_killed || matches!(end, End::Done), "{end:?}");
        drop((second, its));
        drains::<SHIPS>()
    });
    beside::<SHIPS>(move || {
        runs(world.me(2));
        let end = third.writes(&another, 1);
        assert!(matches!(end, End::Done), "{end:?}");
        drop((third, another));
        drains::<SHIPS>()
    });
    world.word[1].kill(&mut top());
    loop {
        let Moved { bytes, end } = first.reads(&reader, PAGE);
        assert!(bytes > 0 && matches!(end, End::Done), "{bytes}: {end:?}");
        if first.has(bytes).contains(&letter(2)) {
            break;
        }
    }
    join_all::<SHIPS>();
    over::<SHIPS>((first, reader, writer))
}
/// Somebody only watches, and somebody reads one of two bytes. Whoever watches is in nobody's way, and hears of what is there.
fn a_watcher_beside_a_reader<const SHIPS: bool>() {
    let (world, all) = begins::<SHIPS>();
    let Scenario {
        programs: [first, second, third],
        reader,
        writer,
    } = all;
    let reader = Arc::new(reader);
    let [its, another] = [reader.clone(), reader.clone()];
    beside::<SHIPS>(move || {
        runs(world.me(1));
        let seen = its.watches(&mut top(), &second.me, Awaits::TheEnd, Until::default());
        let seen = seen.expect("nobody ends it");
        assert!(seen.others_gone, "it wakes for a byte");
        assert!(seen.there == There::Something, "a byte is left");
        drop((second, its));
        drains::<SHIPS>()
    });
    beside::<SHIPS>(move || {
        runs(world.me(2));
        let Moved { bytes, end } = third.reads(&another, 1);
        assert!(bytes == 1 && matches!(end, End::Done), "{bytes}: {end:?}");
        reach::<SHIPS>(1);
        drop((third, another));
        drains::<SHIPS>()
    });
    first.writes(&writer, 2);
    wait_for::<SHIPS>(1);
    writer.close(&mut top().lend());
    join_all::<SHIPS>();
    over::<SHIPS>((first, reader, writer))
}
/// A long write pauses after its first page. Meanwhile it has neither the turn nor a place in the line: somebody else reads that page, and writes
/// a byte. Then the long one goes on, beside a reader.
///
/// No mistake: both go back as the call ends, and nothing else can end it.
fn a_pause_beside_the_others<const SHIPS: bool>() {
    let (world, all) = begins::<SHIPS>();
    let Scenario {
        programs: [first, second, third],
        reader,
        writer,
    } = all;
    let writer = Arc::new(writer);
    let its = writer.clone();
    beside::<SHIPS>(move || {
        runs(world.me(1));
        let to = &mut second.memory(0, PAGE + 1);
        let Moved { bytes, end } = its.write(&mut top(), &second.me, to, Begins::New, forever);
        assert!(
            bytes == PAGE && matches!(end, End::Pause),
            "{bytes}: {end:?}"
        );
        reach::<SHIPS>(1);
        wait_for::<SHIPS>(2);
        let (to, begins) = (
            &mut second.memory(PAGE, 1),
            Begins::GoesOn(Until::default()),
        );
        let Moved { bytes, end } = its.write(&mut top(), &second.me, to, begins, forever);
        assert!(bytes == 1 && matches!(end, End::Done), "{bytes}: {end:?}");
        drop((second, its));
        drains::<SHIPS>()
    });
    wait_for::<SHIPS>(1);
    assert_eq!(first.reads(&reader, PAGE).bytes, PAGE, "its first page");
    // From its second page, which nobody's bytes have come to.
    let mut from = first.memory(PAGE, 1);
    let wrote = writer.write(&mut top(), &first.me, &mut from, Begins::New, forever);
    assert!(matches!(wrote.end, End::Done), "{wrote:?}");
    reach::<SHIPS>(2);
    for who in [0, 1] {
        assert_eq!(first.reads(&reader, PAGE).bytes, 1, "a byte of each");
        assert_eq!(first.has(1), [letter(who)], "whose byte comes now")
    }
    join_all::<SHIPS>();
    over::<SHIPS>((first, third, reader, writer))
}
