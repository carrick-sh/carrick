//! One pipe with room for a page, and several programs at its ends (#5219).
//!
//! **It runs the kernel's own pipe,** `pipe.rs`, with programs' own memory. A write pauses after each turn, so that others come in between. `pipe/model.rs` takes many more orders and far more programs, but of a sketch. This one shows
//! that the code does what the sketch says where two CPUs meet: as somebody falls asleep, dies, or lets go of its turn.
use super::{
    machine::{beside, have_pages, join_all, nothing_is_left, reach, runs, start_with, wait_for},
    platform::{Loom, World, top, whole},
};
use crate::{
    StreamEnd, drain_here, lookout,
    pipe::{Awaits, Begins, Counts, End, Moved, Others, Pipes, Reader, Stay, There, Writer},
};
use carrick_arch::{PAGE, Pages, Rights, UserVa, VaRange};
use carrick_mem::{MapError, Mapped, Mark, NewMapping, Ref, Space, Tally, Transfer, UserRange};
use carrick_sync::{At, Current, Ended, StreamL, Until, Watched, wait_any};
use carrick_wire::Racy;
use std::{
    boxed::Box,
    pin::{Pin, pin},
    sync::Arc,
    vec,
    vec::Vec,
};

crate::scenarios! {
    the_last_writer_goes = the_last_writer_goes::<SHIPS>, Some(2);
    the_last_reader_goes = the_last_reader_goes::<SHIPS>, Some(3);
    // With two switches, each of these takes more than a minute.
    one_in_line_is_killed = one_in_line_is_killed::<SHIPS>, Some(1);
    a_watcher_beside_a_reader = a_watcher_beside_a_reader::<SHIPS>, Some(1);
    a_poller_beside_a_reader = a_poller_beside_a_reader::<SHIPS>, Some(1);
    one_thread_at_two_pipes = one_thread_at_two_pipes::<SHIPS>, Some(1);
    a_newer_turn_beside_two_rests = a_newer_turn_beside_two_rests::<SHIPS>, Some(1);
    a_pause_beside_the_others = a_pause_beside_the_others::<SHIPS>, Some(2);
    two_splices_cross = two_splices_cross::<SHIPS>, Some(1);
    a_splice_beside_both_ends = a_splice_beside_both_ends::<SHIPS>, Some(1);
    a_reader_is_faster_than_a_splice = a_reader_is_faster_than_a_splice::<SHIPS>, Some(1);
    a_splice_sleeps_at_a_full_pipe = a_splice_sleeps_at_a_full_pipe::<SHIPS>, Some(1);
}

type S<const SHIPS: bool> = Loom<SHIPS>;

/// It waits for the other side, however long that takes.
fn forever(_: &mut At<'_, StreamL>) -> Option<Until> {
    Some(Until::default())
}
/// A thread with two pages of its own, which it has touched. So no copy waits for memory.
pub(super) struct Program<const SHIPS: bool> {
    pub me: Current<'static, S<SHIPS>>,
    pub space: Ref<Space<S<SHIPS>>>,
}
pub(super) const HERE: u64 = 1 << 21;
/// What this program's pages begin with.
pub(super) fn letter(n: usize) -> u8 {
    b'a' + n as u8
}
/// Room at [`HERE`] for two pages, which nobody has touched yet.
pub(super) fn has_two_pages<const SHIPS: bool>(
    space: &Space<S<SHIPS>>,
    me: &Current<'_, S<SHIPS>>,
) {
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
    let mapped = space.change(&mut top(), me, |all, at| {
        all.map(at, me, range, new)?;
        Ok::<_, MapError>(())
    });
    mapped.expect("there is room");
}
impl<const SHIPS: bool> Program<SHIPS> {
    pub fn new(world: &'static World<SHIPS>, n: usize) -> Self {
        let me = world.me(n);
        let space = Space::<S<SHIPS>>::new(&mut top()).expect("there is memory");
        has_two_pages(&space, &me);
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
    pub fn memory(&self, from: usize, len: usize) -> Transfer<'_, S<SHIPS>> {
        let range = UserRange::new(HERE + from as u64, len);
        Transfer::new(&self.space, range.expect("a program's address"))
    }
    pub fn reads(&self, from: &Reader<S<SHIPS>>, most: usize) -> Moved {
        let to = &mut self.memory(0, most);
        from.read(&mut top(), &self.me, to, Begins::New, forever)
    }
    /// All that there is goes from one pipe into another.
    fn moves(&self, from: &Reader<S<SHIPS>>, to: &Writer<S<SHIPS>>) -> Moved {
        let what = (to, PAGE, Stay::Gone);
        from.goes_into(&mut top(), &self.me, what, Some(Until::default()))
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
    pub fn writes(&self, to: &Writer<S<SHIPS>>, len: usize) -> End {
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
                End::WouldWait
                | End::NobodyReads
                | End::NobodyWrites
                | End::NoPage
                | End::Ended(_) => return end,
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
    let (world, first, _) = begins_with_two::<SHIPS>(1);
    (world, first)
}
type Ends<const SHIPS: bool> = (Reader<S<SHIPS>>, Writer<S<SHIPS>>);
/// The same, and with 2 there is another pipe.
fn begins_with_two<const SHIPS: bool>(
    pipes_in_all: usize,
) -> (&'static World<SHIPS>, Scenario<SHIPS>, Option<Ends<SHIPS>>) {
    start_with::<SHIPS>(1024, |_, _| Ok(()));
    have_pages();
    // They stay until the next order has begun, as the machine does.
    let world: &'static World<SHIPS> = Box::leak(Box::new(World::new()));
    let pipes: &'static Pipes<S<SHIPS>> = Box::leak(Box::default());
    runs(world.me(0));
    let programs = [0, 1, 2].map(|n| Program::new(world, n));
    let by = Tally::new(&mut top()).expect("there is memory");
    let opens = || (pipes.open(&mut top(), Pages(1), &by)).expect("there is memory");
    let (reader, writer) = opens();
    let another = (pipes_in_all == 2).then(opens);
    drains::<SHIPS>();
    let scenario = Scenario {
        programs,
        reader,
        writer,
    };
    (world, scenario, another)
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
    let Moved { bytes, end } = first.reads(&reader, PAGE);
    let has_it = bytes == 1 && matches!(end, End::Done);
    assert!(has_it, "read 1 has {bytes} bytes: {end:?}");
    let Moved { bytes, end } = first.reads(&reader, PAGE);
    let is_the_end = bytes == 0 && matches!(end, End::NobodyWrites);
    assert!(is_the_end, "read 2 has {bytes} bytes: {end:?}");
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
        let watch = pin!(its.watch(
            &second.me,
            Awaits::new(Counts::TheEnd, lookout::Awaits::Something)
        ));
        let set = [watch.as_ref() as Pin<&dyn Watched<_>>];
        let came = wait_any(&mut top(), &second.me, &set, Until::default());
        assert_eq!(came.expect("nobody ends it"), 0);
        let seen = its.look(&mut top());
        assert!(seen.others == Others::Gone, "it wakes for a byte");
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
/// One waits for bytes as `poll` does, and one reads. They may sleep in any order, and a byte comes. The reader gets it, also if the other one is
/// in front. That one may find it gone, and then it hears of the next.
fn a_poller_beside_a_reader<const SHIPS: bool>() {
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
        while its.look(&mut top()).there != There::Something {
            let any = Awaits::new(Counts::All, lookout::Awaits::Something);
            let watch = pin!(its.watch(&second.me, any));
            let set = [watch.as_ref() as Pin<&dyn Watched<_>>];
            let came = wait_any(&mut top(), &second.me, &set, Until::default());
            assert_eq!(came.expect("nobody ends it"), 0)
        }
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
    first.writes(&writer, 1);
    wait_for::<SHIPS>(1);
    first.writes(&writer, 1);
    join_all::<SHIPS>();
    over::<SHIPS>((first, reader, writer))
}
/// One thread waits for bytes of one pipe and for room in another, as `poll` does: each wake says only that it has to look again. One program makes
/// room, and another one brings a byte once the thread has heard of the room. So it hears of both, and not only of the first in its list.
fn one_thread_at_two_pipes<const SHIPS: bool>() {
    let (world, all, another) = begins_with_two::<SHIPS>(2);
    let Scenario {
        programs: [first, second, third],
        reader,
        writer,
    } = all;
    let (drained, full) = another.expect("there are two");
    first.writes(&full, PAGE);
    beside::<SHIPS>(move || {
        runs(world.me(1));
        wait_for::<SHIPS>(1);
        let wrote = second.writes(&writer, 1);
        assert!(matches!(wrote, End::Done), "{wrote:?}");
        drop((second, writer));
        drains::<SHIPS>()
    });
    beside::<SHIPS>(move || {
        runs(world.me(2));
        assert_eq!(third.reads(&drained, PAGE).bytes, PAGE);
        // Without a reader there would be another reason to go on.
        wait_for::<SHIPS>(2);
        drop((third, drained));
        drains::<SHIPS>()
    });
    let looks = || {
        let seen = [reader.look(&mut top()), full.look(&mut top())];
        seen.map(|seen| seen.there == There::Something)
    };
    let mut before = looks();
    if before == [false, true] {
        reach::<SHIPS>(1)
    }
    while before != [true; 2] {
        let bytes = pin!(reader.watch(
            &first.me,
            Awaits::new(Counts::All, lookout::Awaits::Something)
        ));
        let room = pin!(full.watch(
            &first.me,
            Awaits::new(Counts::All, lookout::Awaits::Something)
        ));
        let both = [
            bytes.as_ref() as Pin<&dyn Watched<_>>,
            room.as_ref() as Pin<&dyn Watched<_>>,
        ];
        // Only at what isn't there yet.
        let set = match before {
            [false, false] => &both[..],
            [true, _] => &both[1..],
            [false, true] => &both[..1],
        };
        let came = wait_any(&mut top(), &first.me, set, Until::default());
        assert!(came.is_ok(), "nobody ends it");
        let now = looks();
        assert_ne!(now, before, "a wake, and a look finds nothing new");
        before = now;
        reach::<SHIPS>(1)
    }
    reach::<SHIPS>(2);
    join_all::<SHIPS>();
    over::<SHIPS>((first, reader, full))
}
/// Two programs move a byte between two pipes, one there and one back. Each needs both turns, and names them in another order. It ends where it began.
fn two_splices_cross<const SHIPS: bool>() {
    let (world, all, another) = begins_with_two::<SHIPS>(2);
    let Scenario {
        programs: [first, second, third],
        reader,
        writer,
    } = all;
    let (its_reader, its_writer) = another.expect("there are two");
    first.writes(&writer, 1);
    let (reader, writer) = (Arc::new(reader), Arc::new(writer));
    let (its_reader, its_writer) = (Arc::new(its_reader), Arc::new(its_writer));
    let there = (reader.clone(), its_writer.clone());
    beside::<SHIPS>(move || {
        runs(world.me(1));
        let Moved { bytes, end } = second.moves(&there.0, &there.1);
        assert!(bytes == 1 && matches!(end, End::Done), "{bytes}: {end:?}");
        drop((second, there));
        drains::<SHIPS>()
    });
    let Moved { bytes, end } = first.moves(&its_reader, &writer);
    assert!(bytes == 1 && matches!(end, End::Done), "{bytes}: {end:?}");
    join_all::<SHIPS>();
    assert_eq!(its_reader.look(&mut top()).there, There::Nothing);
    assert_eq!(first.reads(&reader, PAGE).bytes, 1);
    over::<SHIPS>((first, third, reader, writer, its_reader, its_writer))
}
/// One writes a byte and then closes its end, one moves what comes until it hears of the end, and one reads behind it. The byte comes once, and the end
/// only behind it, also if the last writer goes while the second one waits for a turn.
fn a_splice_beside_both_ends<const SHIPS: bool>() {
    let (world, all, another) = begins_with_two::<SHIPS>(2);
    let Scenario {
        programs: [first, second, third],
        reader,
        writer,
    } = all;
    let (its_reader, its_writer) = another.expect("there are two");
    beside::<SHIPS>(move || {
        runs(world.me(1));
        let wrote = second.writes(&writer, 1);
        assert!(matches!(wrote, End::Done), "{wrote:?}");
        writer.close(&mut top().lend());
        drop((second, writer));
        drains::<SHIPS>()
    });
    beside::<SHIPS>(move || {
        runs(world.me(2));
        for bytes in [1, 0] {
            let moved = third.moves(&reader, &its_writer);
            let is_right = moved.bytes == bytes && matches!(moved.end, End::Done);
            assert!(is_right, "{moved:?}, and {bytes} were to go");
        }
        its_writer.close(&mut top().lend());
        drop((third, reader, its_writer));
        drains::<SHIPS>()
    });
    assert_eq!(first.reads(&its_reader, PAGE).bytes, 1);
    assert_eq!(first.has(1), [letter(1)]);
    let Moved { bytes, end } = first.reads(&its_reader, PAGE);
    let is_the_end = bytes == 0 && matches!(end, End::NobodyWrites);
    assert!(is_the_end, "{bytes}: {end:?}");
    join_all::<SHIPS>();
    over::<SHIPS>((first, its_reader))
}
/// A byte is there, and somebody reads beside a splice. Whoever comes too late waits for the next one, and doesn't say that nothing went.
fn a_reader_is_faster_than_a_splice<const SHIPS: bool>() {
    let (world, all, another) = begins_with_two::<SHIPS>(2);
    let Scenario {
        programs: [first, second, third],
        reader,
        writer,
    } = all;
    let (its_reader, its_writer) = another.expect("there are two");
    first.writes(&writer, 1);
    let reader = Arc::new(reader);
    let its = reader.clone();
    beside::<SHIPS>(move || {
        runs(world.me(1));
        let moved = second.moves(&its, &its_writer);
        let is_right = moved.bytes == 1 && matches!(moved.end, End::Done);
        assert!(is_right, "nothing went: {moved:?}");
        reach::<SHIPS>(1);
        drop((second, its, its_writer));
        drains::<SHIPS>()
    });
    beside::<SHIPS>(move || {
        runs(world.me(2));
        assert_eq!(third.reads(&reader, PAGE).bytes, 1);
        reach::<SHIPS>(1);
        drop((third, reader));
        drains::<SHIPS>()
    });
    // Once one of them has the first byte, or it would take both.
    wait_for::<SHIPS>(1);
    first.writes(&writer, 1);
    join_all::<SHIPS>();
    assert_eq!(first.reads(&its_reader, PAGE).bytes, 1);
    over::<SHIPS>((first, writer, its_reader))
}
/// The second pipe is full. Somebody takes its page and puts another one in, which may come before a splice that waits there. That one sleeps until somebody
/// has read again.
fn a_splice_sleeps_at_a_full_pipe<const SHIPS: bool>() {
    let (world, all, another) = begins_with_two::<SHIPS>(2);
    let Scenario {
        programs: [first, second, third],
        reader,
        writer,
    } = all;
    let (its_reader, its_writer) = another.expect("there are two");
    first.writes(&writer, 1);
    first.writes(&its_writer, PAGE);
    let its_writer = Arc::new(its_writer);
    let its = its_writer.clone();
    beside::<SHIPS>(move || {
        runs(world.me(1));
        let moved = second.moves(&reader, &its);
        let is_right = moved.bytes == 1 && matches!(moved.end, End::Done);
        assert!(is_right, "{moved:?}");
        drop((second, reader, its));
        drains::<SHIPS>()
    });
    assert_eq!(first.reads(&its_reader, PAGE).bytes, PAGE);
    let wrote = first.writes(&its_writer, 1);
    assert!(matches!(wrote, End::Done), "{wrote:?}");
    let mut came = 0;
    while came < 2 {
        came += first.reads(&its_reader, PAGE).bytes
    }
    join_all::<SHIPS>();
    over::<SHIPS>((first, third, writer, its_reader, its_writer))
}
/// Somebody reads a full page, so both sides change, and at each of them somebody watches for the end alone. Then whoever has waited for the room
/// writes, before the reader has told all of the bytes that are gone. Whoever watches for news hears of the new ones.
fn a_newer_turn_beside_two_rests<const SHIPS: bool>() {
    let (world, all) = begins::<SHIPS>();
    let Scenario {
        programs: [first, second, third],
        reader,
        writer,
    } = all;
    first.writes(&writer, PAGE);
    let (reader, writer) = (Arc::new(reader), Arc::new(writer));
    let [from, to, room] = [reader.clone(), reader.clone(), reader.clone()];
    let [its, another] = [writer.clone(), writer.clone()];
    let heard = reader.look(&mut top()).news;
    beside::<SHIPS>(move || {
        runs(world.me(1));
        let end = Awaits::new(Counts::TheEnd, lookout::Awaits::Something);
        let newer = Awaits::new(Counts::All, lookout::Awaits::SomethingNewerThan(heard));
        let ends = [
            pin!(from.watch(&second.me, end)) as Pin<&mut _>,
            pin!(to.watch(&second.me, end)),
        ];
        let its_end = pin!(its.watch(&second.me, end));
        let bytes = pin!(room.watch(&second.me, newer));
        let [one, two] = ends.each_ref().map(|end| end.as_ref());
        let set: [Pin<&dyn Watched<_>>; 4] = [one, two, its_end.as_ref(), bytes.as_ref()];
        let came = wait_any(&mut top(), &second.me, &set, Until::default());
        assert_eq!(came.expect("nobody ends it"), 3);
        drop((second, from, to, room, its));
        drains::<SHIPS>()
    });
    beside::<SHIPS>(move || {
        runs(world.me(2));
        let wrote = third.writes(&another, 1);
        assert!(matches!(wrote, End::Done), "{wrote:?}");
        drop((third, another));
        drains::<SHIPS>()
    });
    assert_eq!(first.reads(&reader, PAGE).bytes, PAGE);
    join_all::<SHIPS>();
    assert_eq!(first.reads(&reader, PAGE).bytes, 1, "the new one");
    over::<SHIPS>((first, reader, writer))
}
/// A long write pauses after its first page. Meanwhile it has neither the turn nor a place in the line: somebody else reads that page, and writes
/// a byte. Then the long one goes on, beside a reader.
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
