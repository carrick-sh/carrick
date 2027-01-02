//! A connection, with the library's own code and programs' own memory. `way_sketch.rs` takes far more programs and orders, but of a sketch. These show that
//! the code does what the sketch says where two CPUs meet: at a close, at an end, and as somebody falls asleep.
//!
//! There is room for one page, a write pauses after each turn, and a hold looks at one who waits.
use super::{
    BrokenBy, Direction, Phase, Question, Shows, Unheard, Waits,
    way::{BeforeABreak, By, Connected, Moved, Ways, Why},
};
use carrick_arch::{PAGE, Pages, Rights, UserVa, VaRange};
use carrick_kernel::{
    drain_here, finishes,
    half::{Begins, Of, Takes},
    lookout::There,
    model::{
        machine::{beside, have_pages, join_all, nothing_is_left, runs, start_with},
        platform::{Loom, World, top, whole},
    },
};
use carrick_mem::{
    MapError, Mapped, Mark, NewMapping, Pool, Purse, Ref, Space, Tally, Transfer, UserRange,
};
use carrick_sync::{At, Current, StreamL, Until, Watched, wait_any};
use carrick_wire::Racy;
use std::{
    pin::{Pin, pin},
    sync::{Arc, Mutex},
};

carrick_kernel::scenarios! {
    a_close_beside_a_write = a_close_beside_a_write::<SHIPS>, None, None;
    an_empty_write_beside_a_close = || a_write_beside_a_close_with_a_byte::<SHIPS>(0), None, None;
    a_byte_beside_a_close_with_a_byte = || a_write_beside_a_close_with_a_byte::<SHIPS>(1), None, None;
    a_write_beside_an_end = a_write_beside_an_end::<SHIPS>, None, None;
    a_reader_beside_the_last_byte = a_reader_beside_the_last_byte::<SHIPS>, Some(3), Some(3);
    one_watches_for_an_end_alone = || watches_for_one::<SHIPS>(Sign::NoMoreBytes), Some(2), Some(2);
    one_watches_for_nothing_beside_a_break = || watches_for_one::<SHIPS>(Sign::None), Some(3), Some(3);
    two_watch_for_bytes = || two_watch::<SHIPS>(Of::Readers), Some(2), Some(2);
    two_watch_for_room = || two_watch::<SHIPS>(Of::Writers), Some(2), Some(2);
    an_ended_reading_beside_a_reader = an_ended_reading::<SHIPS>, None, None;
    a_close_that_ends_a_full_write = a_close_that_ends_a_full_write::<SHIPS>, Some(3), Some(3);
    a_break_beside_an_end = a_break_beside_an_end::<SHIPS>, None, None;
    a_close_beside_a_reader = || a_close_beside_a_reader::<SHIPS>(Close::Alone), Some(3), Some(3);
    a_close_that_ends_the_waits = || a_close_beside_a_reader::<SHIPS>(Close::EndsWaitsInSilence), None, None;
    a_byte_beside_a_close_that_ends_the_waits = || a_close_beside_a_reader::<SHIPS>(Close::EndsWaits), Some(3), Some(3);
    two_ask_what_went_wrong = two_ask_what_went_wrong::<SHIPS>, None, None;
    a_writer_sleeps_beside_a_close = a_writer_sleeps_beside_a_close::<SHIPS>, Some(2), Some(2);
    a_reader_beside_the_next_connect = || a_call_beside_the_next_connect::<SHIPS>(Of::Readers), Some(3), Some(3);
    a_writer_beside_the_next_connect = || a_call_beside_the_next_connect::<SHIPS>(Of::Writers), Some(3), Some(3);
}
type S<const SHIPS: bool> = Loom<SHIPS>;
pub type End<const SHIPS: bool> = Ref<Connected<S<SHIPS>>>;

fn forever(_: &mut At<'_, StreamL>) -> Option<Until> {
    Some(Until::default())
}
/// A thread with two pages of its own, which it has touched. So no copy waits for memory.
pub struct Program<const SHIPS: bool> {
    pub me: Current<'static, S<SHIPS>>,
    pub space: Ref<Space<S<SHIPS>>>,
}
pub const HERE: u64 = 1 << 21;
impl<const SHIPS: bool> Program<SHIPS> {
    pub fn new(world: &'static World<SHIPS>, n: usize) -> Self {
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
            let mut its = program.memory(page * PAGE, 1);
            let put = its.put(&mut top(), &program.me, &Racy::of(&mut [b'a']));
            put.expect("there is memory")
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
    pub fn reads(&self, end: &End<SHIPS>) -> Moved {
        let to = &mut self.memory(0, PAGE);
        let how = (Begins::New, BeforeABreak::CanBeRead, Takes::Them);
        end.reads(&mut top(), &self.me, to, how, forever)
    }
    /// All of it, with as many pauses as it takes. Or why not.
    pub fn writes(&self, end: &End<SHIPS>, len: usize) -> Why {
        let (mut done, mut begins) = (0, Begins::New);
        loop {
            let from = &mut self.memory(done, len - done);
            let Moved { bytes, why } = end.writes(&mut top(), &self.me, from, begins, forever);
            done += bytes;
            match why {
                Why::Pause => begins = Begins::GoesOn(Until::default()),
                Why::Done => {
                    assert_eq!(done, len, "a write is done, and not all has gone in");
                    return why;
                }
                Why::WouldWait
                | Why::Ended
                | Why::Broken
                | Why::Closed
                | Why::NoPage
                | Why::Stopped(_) => return why,
            }
        }
    }
}
/// Its call goes back, and it has let go of these.
fn goes_back<const SHIPS: bool>(all: impl Sized) {
    drop(all);
    drain_here::<S<SHIPS>>(&mut top().lend());
    finishes::<S<SHIPS>>(&mut top().lend());
    drain_here::<S<SHIPS>>(&mut top().lend())
}
fn looks<const SHIPS: bool>(end: &End<SHIPS>) -> Shows {
    end.looks(&mut top())
}
/// Three programs, and two ends. This CPU has the first one. In the end nothing is left.
fn with<const SHIPS: bool>(
    does: impl FnOnce(&'static World<SHIPS>, [Program<SHIPS>; 3], [End<SHIPS>; 2]),
) {
    start_with::<SHIPS>(1024, |_, _| Ok(()));
    have_pages();
    let world: &'static World<SHIPS> = Box::leak(Box::new(World::new()));
    let ways: &'static Ways<S<SHIPS>> = Box::leak(Box::default());
    let purses: &Pool<_> = Box::leak(Box::new(Pool::new::<S<SHIPS>>()));
    runs(world.me(0));
    let programs = [0, 1, 2].map(|n| Program::new(world, n));
    let at = &mut top();
    let bytes = &Tally::new(at).expect("there is memory");
    let itself = &Ref::new(at, purses, Purse::new(bytes.clone())).expect("there is memory");
    let ends = ways.pair(at, Pages(1), [(); 2].map(|()| By { bytes, itself }));
    goes_back::<SHIPS>(());
    does(world, programs, ends.expect("there is memory"));
    join_all::<SHIPS>();
    goes_back::<SHIPS>(());
}

/// One end closes as the other one writes. Nobody can ever read that byte, whichever comes first. So the connection is broken, and in no order does
/// the writer hear "broken" from one direction and "go on" from the other.
///
/// Who has broken it goes by what was there first. If the byte was there before the close, the close has left it unread. If the close had been heard of before the write, the
/// write went to nobody.
fn a_close_beside_a_write<const SHIPS: bool>() {
    with::<SHIPS>(|world, [first, second, third], [one, other]| {
        let seen = Arc::new(Mutex::new(There::Nothing));
        let there = seen.clone();
        beside::<SHIPS>(move || {
            runs(world.me(1));
            *there.lock().unwrap() = looks(&other).bytes;
            goes_back::<SHIPS>((second, other))
        });
        let before = looks(&one).comes;
        let why = first.writes(&one, 1);
        assert!(matches!(why, Why::Done), "a write beside a close: {why:?}");
        join_all::<SHIPS>();
        let Shows {
            comes,
            goes,
            broken_by,
            ..
        } = looks(&one);
        let is_over = comes != Direction::Open && goes == Direction::Broken;
        assert!(is_over, "a byte that nobody can read: {comes:?}, {goes:?}");
        if *seen.lock().unwrap() == There::Something {
            let by = BrokenBy::TheOtherEnd;
            assert_eq!(broken_by, by, "it had seen the byte before it closed")
        } else if before == Direction::Ended {
            let by = BrokenBy::ASendToNobody;
            assert_eq!(broken_by, by, "it had closed before the byte came")
        } else {
            assert_ne!(broken_by, BrokenBy::Nothing, "it's broken")
        }
        let why = first.writes(&one, 1);
        assert!(matches!(why, Why::Broken), "the next write: {why:?}");
        goes_back::<SHIPS>((first, third, one))
    });
    nothing_is_left::<SHIPS>()
}
/// One end closes with an unread byte as the other one is in a write, of nothing or of one more byte. That write may find the break before the close has said it. The first byte was
/// there before anybody went, so in no order has this end broken the connection.
fn a_write_beside_a_close_with_a_byte<const SHIPS: bool>(len: usize) {
    with::<SHIPS>(|world, [first, second, third], [one, other]| {
        let why = first.writes(&one, 1);
        assert!(matches!(why, Why::Done), "a byte that stays: {why:?}");
        beside::<SHIPS>(move || {
            runs(world.me(1));
            goes_back::<SHIPS>((second, other))
        });
        let why = first.writes(&one, len);
        let is_over = matches!(why, Why::Done | Why::Broken);
        assert!(is_over, "a write beside a close: {why:?}");
        join_all::<SHIPS>();
        let Shows {
            goes, broken_by, ..
        } = looks(&one);
        assert_eq!(goes, Direction::Broken, "a byte that nobody can read");
        let by = BrokenBy::TheOtherEnd;
        assert_eq!(broken_by, by, "the close broke it, and no write");
        goes_back::<SHIPS>((first, third, one))
    });
    nothing_is_left::<SHIPS>()
}
/// Two threads have one end. One writes, and the other ends the sending and then looks at the other end: nothing comes there after that.
fn a_write_beside_an_end<const SHIPS: bool>() {
    with::<SHIPS>(|world, [first, second, third], [one, other]| {
        let (its, reads) = (one.clone(), other.clone());
        let seen = Arc::new(Mutex::new(None));
        let there = seen.clone();
        beside::<SHIPS>(move || {
            runs(world.me(1));
            let done = its.ends_sending(&mut top(), &second.me);
            done.expect("nobody is killed");
            *there.lock().unwrap() = Some(looks(&reads).bytes);
            goes_back::<SHIPS>((second, its, reads))
        });
        let why = first.writes(&one, 1);
        let went_in = match why {
            Why::Done => 1,
            Why::Ended => 0,
            Why::Pause
            | Why::WouldWait
            | Why::Broken
            | Why::Closed
            | Why::NoPage
            | Why::Stopped(_) => panic!("a write beside an end: {why:?}"),
        };
        join_all::<SHIPS>();
        // What was there as the end had come. Nobody has read since.
        let seen = seen.lock().unwrap().expect("the other one has looked");
        assert_eq!(looks(&other).bytes, seen, "a byte comes after the end");
        let mut read = 0;
        loop {
            let Moved { bytes, why } = third.reads(&other);
            read += bytes;
            match why {
                Why::Done => {}
                Why::Ended => break,
                Why::Pause
                | Why::WouldWait
                | Why::Broken
                | Why::Closed
                | Why::NoPage
                | Why::Stopped(_) => panic!("a reader beside an end: {why:?}"),
            }
        }
        assert_eq!(read, went_in, "what has gone in");
        goes_back::<SHIPS>((first, third, one, other))
    });
    nothing_is_left::<SHIPS>()
}
/// One end writes a byte and closes, as the other one reads and mustn't wait. That one gets the byte, or hears "nothing yet". It never hears of the end
/// before it has the byte.
fn a_reader_beside_the_last_byte<const SHIPS: bool>() {
    with::<SHIPS>(|world, [first, second, third], [one, other]| {
        beside::<SHIPS>(move || {
            runs(world.me(1));
            let why = second.writes(&other, 1);
            assert!(matches!(why, Why::Done), "{why:?}");
            goes_back::<SHIPS>((second, other))
        });
        let to = &mut first.memory(0, PAGE);
        let how = (Begins::New, BeforeABreak::CanBeRead, Takes::Them);
        let Moved { bytes, why } = one.reads(&mut top(), &first.me, to, how, |_| None);
        match (bytes, why) {
            (1, Why::Done) | (0, Why::WouldWait) => {}
            (bytes, why) => panic!("the end came before the last byte: {bytes}, {why:?}"),
        }
        join_all::<SHIPS>();
        goes_back::<SHIPS>((first, third, one))
    });
    nothing_is_left::<SHIPS>()
}
/// Two threads watch one end, and each hold looks at one of them. One byte comes, or a full connection is read. Both hear of it.
fn two_watch<const SHIPS: bool>(of: Of) {
    with::<SHIPS>(|world, [first, second, third], [one, other]| {
        if matches!(of, Of::Writers) {
            let why = first.writes(&one, PAGE);
            assert!(matches!(why, Why::Done), "{why:?}")
        }
        for who in [1, 2] {
            let its = one.clone();
            beside::<SHIPS>(move || {
                let me = world.me(who);
                runs(world.me(who));
                {
                    let watch = pin!(its.face().watched(&me, its.own().waits(of)));
                    let set = [watch.as_ref() as Pin<&dyn Watched<_>>];
                    let came = wait_any(&mut top(), &me, &set, Until::default());
                    assert_eq!(came.expect("nobody is killed"), 0)
                }
                goes_back::<SHIPS>(its)
            })
        }
        if matches!(of, Of::Writers) {
            assert_eq!(first.reads(&other).bytes, PAGE)
        } else {
            let why = first.writes(&other, 1);
            assert!(matches!(why, Why::Done), "{why:?}")
        }
        join_all::<SHIPS>();
        goes_back::<SHIPS>((first, second, third, one, other))
    });
    nothing_is_left::<SHIPS>()
}
/// A thread sleeps in a read, and another one ends the reading of that end.
fn an_ended_reading<const SHIPS: bool>() {
    with::<SHIPS>(|world, [first, second, third], [one, other]| {
        let its = one.clone();
        beside::<SHIPS>(move || {
            runs(world.me(1));
            let Moved { bytes, why } = second.reads(&its);
            assert!(bytes == 0 && matches!(why, Why::Ended), "{bytes}, {why:?}");
            goes_back::<SHIPS>((second, its))
        });
        one.ends_reading(&mut top());
        join_all::<SHIPS>();
        goes_back::<SHIPS>((first, third, one, other))
    });
    nothing_is_left::<SHIPS>()
}
/// The connection is full, and a thread writes more there. Its number closes, and that ends the waits.
fn a_close_that_ends_a_full_write<const SHIPS: bool>() {
    with::<SHIPS>(|world, [first, second, third], [one, other]| {
        let why = first.writes(&one, PAGE);
        assert!(matches!(why, Why::Done), "{why:?}");
        let its = one.clone();
        beside::<SHIPS>(move || {
            runs(world.me(1));
            let why = second.writes(&its, 1);
            assert!(matches!(why, Why::Closed), "{why:?}");
            goes_back::<SHIPS>((second, its))
        });
        one.ends_waits(&mut top().lend());
        goes_back::<SHIPS>(one);
        join_all::<SHIPS>();
        let comes = looks(&other).comes;
        assert_eq!(comes, Direction::Broken, "somebody was sent away");
        goes_back::<SHIPS>((first, third, other))
    });
    nothing_is_left::<SHIPS>()
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Sign {
    /// `EPOLLRDHUP` and nothing else.
    NoMoreBytes,
    /// It hears only what nobody has to ask for.
    None,
}
impl Sign {
    fn finds(self) -> fn(&Shows, u32) -> bool {
        match self {
            Sign::NoMoreBytes => |shows, _| shows.reads_to_an_end(),
            Sign::None => |shows, _| shows.is_over(),
        }
    }
}
/// A `poll` that asks for one sign, or for none. The other end sends a byte first, which wakes nobody here, and then it ends its sending, or breaks off.
fn watches_for_one<const SHIPS: bool>(sign: Sign) {
    with::<SHIPS>(|world, [first, second, third], [one, other]| {
        beside::<SHIPS>(move || {
            runs(world.me(1));
            {
                let asked = Waits::For(Question::new(0, sign.finds()));
                let watch = pin!(other.face().watched(&second.me, asked));
                let set = [watch.as_ref() as Pin<&dyn Watched<_>>];
                let came = wait_any(&mut top(), &second.me, &set, Until::default());
                assert_eq!(came.expect("nobody is killed"), 0)
            }
            let shows = looks(&other);
            assert!(sign.finds()(&shows, 0), "it wakes too early: {shows:?}");
            goes_back::<SHIPS>((second, other))
        });
        let why = first.writes(&one, 1);
        assert!(matches!(why, Why::Done), "there is room: {why:?}");
        match sign {
            Sign::NoMoreBytes => {
                let done = one.ends_sending(&mut top(), &first.me);
                done.expect("nobody is killed")
            }
            Sign::None => one.breaks_off_when_it_goes(&mut top().lend()),
        }
        goes_back::<SHIPS>((first, third, one));
        join_all::<SHIPS>()
    });
    nothing_is_left::<SHIPS>()
}
/// One end ends its sending. As soon as the other one hears of that, it breaks off. Whoever writes at the first end hears that it has ended that itself.
fn a_break_beside_an_end<const SHIPS: bool>() {
    with::<SHIPS>(|world, [first, second, third], [one, other]| {
        beside::<SHIPS>(move || {
            runs(world.me(1));
            // It only watches. A read would wait for the turn, and that is over once both faces say it.
            {
                let waits = other.own().waits(Of::Readers);
                let watch = pin!(other.face().watched(&second.me, waits));
                let set = [watch.as_ref() as Pin<&dyn Watched<_>>];
                let came = wait_any(&mut top(), &second.me, &set, Until::default());
                assert_eq!(came.expect("nobody is killed"), 0)
            }
            assert_eq!(looks(&other).comes, Direction::Ended);
            other.breaks_off_when_it_goes(&mut top().lend());
            goes_back::<SHIPS>((second, other))
        });
        let done = one.ends_sending(&mut top(), &first.me);
        done.expect("nobody is killed");
        join_all::<SHIPS>();
        let Shows { comes, goes, .. } = looks(&one);
        assert_eq!(
            (comes, goes),
            (Direction::Broken, Direction::Ended),
            "its own end came first"
        );
        goes_back::<SHIPS>((first, third, one))
    });
    nothing_is_left::<SHIPS>()
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Close {
    Alone,
    EndsWaits,
    /// The same, and no byte comes.
    EndsWaitsInSilence,
}
/// A thread reads, another one closes the number that both have, and the other end sends a byte. The reader has the socket as long as it is in there. So it
/// gets its byte, and only then the connection ends. If the close ends the waits, the reader may come back without it, and then the connection is
/// broken.
fn a_close_beside_a_reader<const SHIPS: bool>(close: Close) {
    with::<SHIPS>(|world, programs, ends| reads(world, programs, ends, close));
    nothing_is_left::<SHIPS>()
}
fn reads<const SHIPS: bool>(
    world: &'static World<SHIPS>,
    [first, second, third]: [Program<SHIPS>; 3],
    [one, other]: [End<SHIPS>; 2],
    close: Close,
) {
    let its = one.clone();
    beside::<SHIPS>(move || {
        runs(world.me(1));
        let Moved { bytes, why } = second.reads(&its);
        match (bytes, why) {
            (1, Why::Done) if close != Close::EndsWaitsInSilence => {}
            (0, Why::Closed) if close != Close::Alone => {}
            (bytes, why) => panic!("a reader beside a close: {bytes}, {why:?}"),
        }
        goes_back::<SHIPS>((second, its))
    });
    if close != Close::Alone {
        one.ends_waits(&mut top().lend())
    }
    goes_back::<SHIPS>(one);
    if close != Close::EndsWaitsInSilence {
        let why = first.writes(&other, 1);
        // If the reader has been sent away before, the connection is broken already.
        let was_late = close == Close::EndsWaits && matches!(why, Why::Broken);
        assert!(was_late || matches!(why, Why::Done), "{why:?}")
    }
    join_all::<SHIPS>();
    let Shows { comes, goes, .. } = looks(&other);
    // Its reader has the byte, or it's lost and everybody knows.
    match goes {
        Direction::Open => {
            assert!(close != Close::EndsWaitsInSilence, "somebody was sent away");
            assert_eq!(comes, Direction::Ended, "the last one has gone")
        }
        Direction::Broken => {
            assert!(close != Close::Alone, "it was read, and is broken");
            assert_ne!(comes, Direction::Open, "the last one has gone")
        }
        Direction::Ended => panic!("nobody has ended that"),
    }
    goes_back::<SHIPS>((first, third, other))
}
/// The connection breaks, and two threads ask why. One of them hears it.
fn two_ask_what_went_wrong<const SHIPS: bool>() {
    with::<SHIPS>(|world, [first, second, third], [one, other]| {
        other.breaks_off_when_it_goes(&mut top().lend());
        goes_back::<SHIPS>(other);
        let (its, heard) = (one.clone(), Arc::new(Mutex::new(Unheard::Nothing)));
        let theirs = heard.clone();
        beside::<SHIPS>(move || {
            runs(world.me(1));
            *theirs.lock().unwrap() = its.face().hears_what_went_wrong(&mut top());
            goes_back::<SHIPS>((second, its))
        });
        let here = one.face().hears_what_went_wrong(&mut top());
        join_all::<SHIPS>();
        let both = [here, *heard.lock().unwrap()];
        let one_has_it = matches!(
            both,
            [Unheard::Broke, Unheard::Nothing] | [Unheard::Nothing, Unheard::Broke]
        );
        assert!(one_has_it, "one error, and two ask: {both:?}");
        goes_back::<SHIPS>((first, third, one))
    });
    nothing_is_left::<SHIPS>()
}
/// The connection is full, and somebody writes more, as the other end closes. What was there is unread, so it's broken.
fn a_writer_sleeps_beside_a_close<const SHIPS: bool>() {
    with::<SHIPS>(|world, [first, second, third], [one, other]| {
        let why = first.writes(&one, PAGE);
        assert!(matches!(why, Why::Done), "{why:?}");
        beside::<SHIPS>(move || {
            runs(world.me(1));
            goes_back::<SHIPS>((second, other))
        });
        let why = first.writes(&one, 1);
        assert!(matches!(why, Why::Broken), "{why:?}");
        assert_eq!(looks(&one).comes, Direction::Broken, "one gate has both");
        goes_back::<SHIPS>((first, third, one))
    });
    nothing_is_left::<SHIPS>()
}
/// A thread reads or writes at a connection. It breaks, and another thread hears that, so the socket is as good as new, and connects anew. The first one
/// was at the older connection, and that is broken for it, wherever it was. What the next connect shows is nothing to it.
fn a_call_beside_the_next_connect<const SHIPS: bool>(of: Of) {
    with::<SHIPS>(|world, [first, second, third], [one, other]| {
        if matches!(of, Of::Writers) {
            let why = first.writes(&one, PAGE);
            assert!(matches!(why, Why::Done), "{why:?}")
        }
        let its = one.clone();
        beside::<SHIPS>(move || {
            runs(world.me(1));
            let why = match of {
                Of::Readers => second.reads(&its).why,
                Of::Writers => second.writes(&its, 1),
            };
            assert!(matches!(why, Why::Broken), "a call from before: {why:?}");
            goes_back::<SHIPS>((second, its))
        });
        other.breaks_off_when_it_goes(&mut top().lend());
        goes_back::<SHIPS>(other);
        let face = one.face();
        assert_eq!(face.hears_what_went_wrong(&mut top()), Unheard::Broke);
        face.is_new_again(&mut top());
        let begun = face.begins(&mut top(), Phase::Connecting);
        let next = face.since(begun.expect("it's as good as new").change);
        let Shows { comes, goes, .. } = looks(&one);
        let both = [comes, goes];
        assert_eq!(
            both,
            [Direction::Broken; 2],
            "an old end looks at the next connect"
        );
        join_all::<SHIPS>();
        // Somebody will want to hear this, and nobody from before.
        next.says(&mut top(), |face| {
            face.isnt_in(Phase::Refused, Unheard::NobodyListened)
        });
        assert_eq!(one.hears_what_went_wrong(&mut top()), Unheard::Nothing);
        let refused = face.hears_what_went_wrong(&mut top());
        assert_eq!(refused, Unheard::NobodyListened);
        goes_back::<SHIPS>((first, third, next, one))
    });
    nothing_is_left::<SHIPS>()
}
