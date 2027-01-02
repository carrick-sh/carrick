//! Connections of `carrick-net` on the fake CPU, without any personality (`docs/design/NETWORK.md`, sections 3 to 6): two toy programs that send both ways,
//! what each side hears of each way to end, what counts for whom, and memory that runs out. Where two CPUs meet, `tests/model` of that crate tries the
//! orders.
use carrick_arch::{PAGE, Pages};
use carrick_kernel::{
    finishes,
    half::{Begins, Takes},
    lookout::There,
};
use carrick_ladder::{
    alone::alone,
    barrier::Barrier,
    fake_cpu::{Fake, Refuse, Setup},
    one_each::{Place, own_errands},
};
use carrick_mem::{Array, Pool, Purse, Ref, Space, TakeError, Tally, Transfer, UserRange};
use carrick_net::{
    BeforeABreak, BrokenBy, By, Connected, Direction, Moved, Shows, Unheard, Ways, Why,
};
use carrick_sync::{Alerts, At, Current, StreamL, Top, Until};
use carrick_wire::{Count, Racy};
use std::{
    sync::{LazyLock, Mutex},
    thread::yield_now,
};

#[path = "fake_ways/datagrams.rs"]
mod datagrams;
#[path = "fake_ways/listeners.rs"]
mod listeners;
#[path = "fake_ways/operations.rs"]
mod operations;
#[path = "fake_ways/two_kinds.rs"]
mod two_kinds;

/// So many of its own has a program.
const PAGES: usize = 32;
const FOREVER: Until = Until {
    deadline: None,
    accept: Alerts::NONE,
};
type End = Ref<Connected<Fake>>;
static WAYS: LazyLock<Ways<Fake>> = LazyLock::new(Ways::default);
static PURSES: Pool<Purse<Fake>> = Pool::new::<Fake>();

/// May a call wait?
#[derive(Clone, Copy, PartialEq, Eq)]
enum Waits {
    Forever,
    Never,
}
impl Waits {
    fn until(self) -> impl Fn(&mut At<'_, StreamL>) -> Option<Until> {
        move |_| match self {
            Waits::Forever => Some(FOREVER),
            Waits::Never => None,
        }
    }
}
/// A CPU with a program on it, and two containers: one for each end.
struct Program<'a, 'b> {
    cpu: u32,
    at: &'a mut At<'b, Top>,
    me: &'a Current<'a, Fake>,
    space: &'a Space<Fake>,
    start: u64,
    tallies: [Ref<Tally<Fake>>; 2],
    purses: [Ref<Purse<Fake>>; 2],
}
impl<'a> Program<'a, '_> {
    #[expect(
        clippy::disallowed_methods,
        reason = "a test says itself where its bytes are"
    )]
    fn memory(&self, len: usize) -> Transfer<'a, Fake> {
        let range = UserRange::new(self.start, len);
        Transfer::new(self.space, range.expect("an address"))
    }
    /// The first `len` bytes of its memory, so often.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test says itself where its bytes are"
    )]
    fn memory_so_often(
        &self,
        len: usize,
        often: usize,
    ) -> Transfer<'a, Fake, impl Iterator<Item = UserRange> + use<'a>> {
        let start = self.start;
        let ranges = (0..often).map(move |_| UserRange::new(start, len).expect("an address"));
        Transfer::of_pieces(self.space, ranges, len * often)
    }
    fn tries_to_connect(&mut self, room: usize) -> Option<[End; 2]> {
        let [first, second] = [0, 1].map(|nth| By {
            bytes: &self.tallies[nth],
            itself: &self.purses[nth],
        });
        let ends = WAYS.pair(self.at, Pages(room), [first, second]);
        self.goes_back();
        ends.ok()
    }
    fn connects(&mut self, room: usize) -> [End; 2] {
        self.tries_to_connect(room).expect("there is memory")
    }
    /// Its call goes back.
    fn goes_back(&mut self) {
        own_errands(&mut self.at.lend());
        finishes::<Fake>(&mut self.at.lend());
        own_errands(&mut self.at.lend())
    }
    fn lets_go(&mut self, end: End) {
        drop(end);
        self.goes_back()
    }
    /// The first `len` bytes of its memory.
    fn has(&mut self, mut bytes: Vec<u8>) {
        let put = self
            .memory(bytes.len())
            .put(self.at, self.me, &Racy::of(&mut bytes));
        put.expect("there is memory")
    }
    /// What is in its memory goes there.
    fn sends(&mut self, to: &End, len: usize, waits: Waits) -> Moved {
        let mut its = self.memory(len);
        to.writes(self.at, self.me, &mut its, Begins::New, waits.until())
    }
    fn writes(&mut self, to: &End, bytes: &[u8]) {
        self.has(bytes.to_vec());
        let Moved { bytes: n, why } = self.sends(to, bytes.len(), Waits::Forever);
        assert!(
            n == bytes.len() && matches!(why, Why::Done),
            "{n} of {}: {why:?}",
            bytes.len()
        )
    }
    fn takes(&mut self, from: &End, most: usize, before: BeforeABreak, waits: Waits) -> Moved {
        let mut its = self.memory(most);
        let how = (Begins::New, before, Takes::Them);
        from.reads(self.at, self.me, &mut its, how, waits.until())
    }
    /// What it reads, or why nothing.
    fn reads(&mut self, from: &End, most: usize, waits: Waits) -> Result<Vec<u8>, Why> {
        let Moved { bytes, why } = self.takes(from, most, BeforeABreak::CanBeRead, waits);
        if bytes == 0 {
            return Err(why);
        }
        assert!(matches!(why, Why::Done), "{bytes}: {why:?}");
        let mut own = vec![0; bytes];
        let got = self
            .memory(bytes)
            .get(self.at, self.me, &Racy::of(&mut own));
        got.expect("its own");
        Ok(own)
    }
    /// The word that a read hears, and the one that a write hears. Neither waits.
    fn hears(&mut self, end: &End) -> [Said; 2] {
        let read = self.reads(end, 1, Waits::Never);
        let Moved { bytes, why } = self.sends(end, 1, Waits::Never);
        let wrote = match (bytes, why) {
            (1, Why::Done) => Said::Goes,
            (0, why) => why.into(),
            (bytes, why) => panic!("a write of one byte: {bytes}, {why:?}"),
        };
        [read.map_or_else(Said::from, |_| Said::Goes), wrote]
    }
    fn ends_sending(&mut self, end: &End) {
        let done = end.ends_sending(self.at, self.me);
        done.expect("nobody is killed");
        self.goes_back()
    }
    fn looks(&mut self, end: &End) -> Shows {
        end.looks(self.at)
    }
    /// How many pages are on their way from here.
    fn pages(&mut self, end: &End) -> usize {
        let Pages(pages) = end.pages(self.at, self.me).expect("nobody is killed");
        pages
    }
    fn counts(&self) -> [usize; 2] {
        self.tallies.each_ref().map(|tally| tally.held().0)
    }
}
/// What a call hears.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Said {
    Goes,
    WouldWait,
    Ended,
    Broken,
}
impl From<Why> for Said {
    fn from(why: Why) -> Said {
        match why {
            Why::WouldWait => Said::WouldWait,
            Why::Ended => Said::Ended,
            Why::Broken => Said::Broken,
            Why::Closed | Why::Done | Why::Pause | Why::NoPage | Why::Stopped(_) => {
                panic!("{why:?}")
            }
        }
    }
}
/// Frames and pieces that are out.
fn out() -> [u64; 2] {
    let counts = Fake::counts();
    [
        [Count::FrameOut, Count::FrameBack],
        [Count::PieceOut, Count::PieceBack],
    ]
    .map(|both| {
        let [out, back] = both.map(|what| counts[what as usize]);
        out - back
    })
}
/// Two or more CPUs come to one place.
fn meet(at: &Barrier, all: u32) {
    let waits = || {
        yield_now();
        true
    };
    assert!(at.come(all, waits))
}
/// Each CPU does `test` once, with a program of its own, and in the end nothing is left.
fn on(name: &str, cpus: u32, test: impl Fn(&mut Program) + Sync) {
    alone(name, || {
        let setup = Setup {
            cpus,
            ram: 32 << 20,
            drain: own_errands,
        };
        Fake::run(setup, |cpu, at, me| {
            Fake::with_pages(at, me, PAGES, |at, space, start| {
                let tallies = [(); 2].map(|()| Tally::new(at).expect("there is memory"));
                let purses = tallies.each_ref().map(|tally| {
                    let purse = Purse::new(tally.clone());
                    Ref::new(at, &PURSES, purse).expect("there is memory")
                });
                let program = &mut Program {
                    cpu: cpu.0,
                    at,
                    me,
                    space,
                    start: start.get(),
                    tallies,
                    purses,
                };
                test(program);
                program.goes_back()
            })
        });
        assert_eq!(out()[1], 0, "pieces stayed behind")
    })
}

/// So many bytes go each way.
const MANY: usize = 100 * PAGE + 123;
/// The byte at that place of what this end sends. No two pages are the same, and neither are the two ends.
fn byte(end: usize, place: usize) -> u8 {
    (place / PAGE * 7 + place % PAGE * 3 + end * 101) as u8
}
/// A write of 300 pages into a connection that has room for them. If it may wait, it pauses after 256. If it mustn't, it does it all: it would hear "no
/// room" otherwise, and there is some. What goes on after a pause fills the page that is there.
#[test]
fn a_long_write_pauses_if_it_may_wait() {
    const LONG: usize = 300;
    on("a_long_write_pauses_if_it_may_wait", 1, |program| {
        for waits in [Waits::Forever, Waits::Never] {
            let [one, other] = program.connects(640);
            program.has(vec![b'x'; PAGE]);
            let mut its = program.memory_so_often(PAGE, LONG);
            let Moved { bytes, why } =
                one.writes(program.at, program.me, &mut its, Begins::New, waits.until());
            match waits {
                Waits::Forever => assert!(
                    bytes == 256 * PAGE && matches!(why, Why::Pause),
                    "it may wait, so it pauses: {bytes}, {why:?}"
                ),
                Waits::Never => assert!(
                    bytes == LONG * PAGE && matches!(why, Why::Done),
                    "there is room for all of it: {bytes}, {why:?}"
                ),
            }
            program.lets_go(one);
            program.lets_go(other)
        }
    })
}
/// Nobody has read anything, and both ends go. At the next drain point only a few pages go back, and the others once the thread finishes what it has let go.
///
/// Both directions are full, or only the one that goes second, or there is just as much as goes in one part.
#[test]
fn a_connection_ends_in_parts() {
    const A_FEW: usize = 32;
    /// The connection is over then, and counts for both.
    const ITSELF: usize = 2;
    on("a_connection_ends_in_parts", 1, |program| {
        program.has(vec![b'x'; PAGE]);
        for pages in [[300, 300], [0, 300], [0, A_FEW]] {
            let ends = program.connects(640);
            for (end, pages) in ends.iter().zip(pages) {
                let mut its = program.memory_so_often(PAGE, pages);
                let until = Waits::Never.until();
                let Moved { bytes, .. } =
                    end.writes(program.at, program.me, &mut its, Begins::New, until);
                assert_eq!(bytes, pages * PAGE, "there is room for all of it")
            }
            let of_both = |program: &Program| program.counts().into_iter().sum::<usize>();
            let all = of_both(program);
            assert!(all >= pages[0] + pages[1], "they count: {all}");
            drop(ends);
            own_errands(&mut program.at.lend());
            let gone = all - of_both(program);
            assert!(
                (1..=A_FEW + ITSELF).contains(&gone),
                "the end goes in parts, and not {gone} pages in one"
            );
            program.goes_back();
            assert_eq!(of_both(program), 0, "the rest goes before the call is over")
        }
    })
}
/// Short pieces go into one page, whoever brings them, and also if a call goes on with them after a pause.
#[test]
fn short_pieces_share_a_page() {
    on("short_pieces_share_a_page", 1, |program| {
        let [one, other] = program.connects(4);
        program.has(vec![b'x'; 10]);
        for begins in [Begins::New, Begins::GoesOn(FOREVER)] {
            let mut its = program.memory(10);
            let Moved { bytes, .. } = one.writes(
                program.at,
                program.me,
                &mut its,
                begins,
                Waits::Never.until(),
            );
            assert_eq!(bytes, 10)
        }
        assert_eq!(program.pages(&one), 1, "both pieces fit into one page");
        program.lets_go(one);
        program.lets_go(other)
    })
}
/// Two ends, and a thread for each direction at both. Each sends more than has room, in pieces of any length, and ends its sending. Each reads the other's
/// bytes in their order, and then the end.
#[test]
fn both_ways_at_once_and_more_than_has_room() {
    let (ends, begins) = (Mutex::new(None), Barrier::new());
    let name = "both_ways_at_once_and_more_than_has_room";
    on(name, 4, |program| {
        if program.cpu == 0 {
            *ends.lock().unwrap() = Some(program.connects(5))
        }
        meet(&begins, 4);
        let nth = program.cpu as usize % 2;
        let end = ends.lock().unwrap().as_ref().expect("two ends")[nth].clone();
        meet(&begins, 4);
        if program.cpu == 0 {
            // Each thread has its end now.
            let all = ends.lock().unwrap().take();
            all.into_iter()
                .flatten()
                .for_each(|end| program.lets_go(end))
        }
        let mut place = 0;
        let lengths = [1, PAGE, 3 * PAGE + 17, 100, 2 * PAGE - 1, 7 * PAGE];
        let mut lengths = lengths.into_iter().cycle();
        let mut next = || lengths.next().expect("it goes round");
        if program.cpu < 2 {
            while place < MANY {
                let len = next().min(MANY - place);
                let bytes: Vec<u8> = (place..place + len).map(|at| byte(nth, at)).collect();
                program.writes(&end, &bytes);
                place += len
            }
            program.ends_sending(&end)
        } else {
            loop {
                match program.reads(&end, next(), Waits::Forever) {
                    Ok(bytes) => {
                        for byte_ in bytes {
                            assert_eq!(byte_, byte(1 - nth, place), "byte {place}");
                            place += 1
                        }
                    }
                    Err(why) => {
                        assert!(matches!(why, Why::Ended), "after {place}: {why:?}");
                        break;
                    }
                }
            }
            assert_eq!(place, MANY, "what has come before the end")
        }
        program.lets_go(end)
    })
}

/// What both ends can come to, one after the other. `one` does something, and the other end hears of it.
#[test]
fn each_way_to_end_says_the_right_word() {
    use Said::{Broken, Ended, Goes, WouldWait};
    on("each_way_to_end_says_the_right_word", 1, |program| {
        let [one, other] = program.connects(4);
        assert_eq!(program.hears(&one), [WouldWait, Goes], "a new one");
        assert_eq!(program.hears(&other), [Goes, Goes], "a byte is there");
        // Everything is read. So the close is clean, and the first byte after it breaks the connection.
        assert_eq!(program.reads(&one, 9, Waits::Never).unwrap().len(), 1);
        program.lets_go(one);
        assert_eq!(program.hears(&other), [Ended, Goes], "after a clean close");
        assert_eq!(program.hears(&other), [Ended, Broken], "nobody can read it");
        assert_eq!(program.hears(&other), [Ended, Broken], "and it stays so");
        program.lets_go(other);

        // Something is unread. What had come before the break is read first, and being broken is no news that somebody can use up.
        let [one, other] = program.connects(4);
        program.writes(&one, b"abc");
        program.writes(&other, b"lost");
        program.lets_go(one);
        let read = program.reads(&other, 2, Waits::Never);
        assert_eq!(read.ok().as_deref(), Some(&b"ab"[..]), "before the break");
        assert_eq!(program.reads(&other, 2, Waits::Never).unwrap(), b"c");
        assert_eq!(program.hears(&other), [Broken, Broken], "then the break");
        assert_eq!(program.hears(&other), [Broken, Broken], "once more");
        program.lets_go(other);

        // The same for a program that wants no bytes after a break.
        let [one, other] = program.connects(4);
        program.writes(&one, b"abc");
        program.writes(&other, b"lost");
        program.lets_go(one);
        let Moved { bytes, why } = program.takes(&other, 2, BeforeABreak::AreLost, Waits::Never);
        assert!(bytes == 0 && matches!(why, Why::Broken), "{bytes}: {why:?}");
        program.lets_go(other);

        // One direction ends, and the other one goes on.
        let [one, other] = program.connects(4);
        program.writes(&one, b"last");
        program.ends_sending(&one);
        assert_eq!(program.hears(&one), [WouldWait, Ended], "its own end");
        let read = program.reads(&other, 9, Waits::Never);
        assert_eq!(read.unwrap(), b"last", "before the end");
        assert_eq!(program.hears(&other), [Ended, Goes], "the other direction");
        assert_eq!(program.hears(&one), [Goes, Ended], "its byte");
        // A break comes after an end, and changes only what is open.
        program.writes(&other, b"lost");
        program.lets_go(one);
        assert_eq!(
            program.hears(&other),
            [Ended, Broken],
            "an end, then a break"
        );
        program.lets_go(other);

        // Both have ended, so nothing is left that could break.
        let [one, other] = program.connects(4);
        program.ends_sending(&one);
        program.ends_sending(&other);
        one.breaks_off_when_it_goes(&mut program.at.lend());
        program.lets_go(one);
        assert_eq!(
            program.hears(&other),
            [Ended, Ended],
            "two ends, then a break"
        );
        program.lets_go(other);

        // It breaks off, whoever is the last one that has it, and with everything read.
        let [one, other] = program.connects(4);
        let a_call = one.clone();
        one.breaks_off_when_it_goes(&mut program.at.lend());
        program.lets_go(one);
        assert_eq!(
            program.hears(&other),
            [WouldWait, Goes],
            "a call has it still"
        );
        assert_eq!(program.hears(&a_call), [Goes, Goes], "and reads and writes");
        assert_eq!(program.reads(&other, 9, Waits::Never).unwrap().len(), 1);
        program.lets_go(a_call);
        assert_eq!(program.hears(&other), [Broken, Broken], "now it has gone");
        program.lets_go(other);

        // Whoever ends its own reading still gets what is there, and then the end.
        let [one, other] = program.connects(4);
        program.writes(&other, b"a");
        one.ends_reading(program.at);
        assert_eq!(program.hears(&one), [Goes, Goes], "it was there");
        assert_eq!(program.hears(&one), [Ended, Goes], "nobody waits for more");
        assert_eq!(
            program.hears(&other),
            [Goes, Goes],
            "the other end hears nothing"
        );
        assert_eq!(program.hears(&one), [Goes, Goes], "it came later");
        program.lets_go(one);
        program.lets_go(other);

        // A close that ends the waits. What is there can still be read by a call that is in there.
        let [one, other] = program.connects(4);
        program.writes(&other, b"a");
        one.ends_waits(&mut program.at.lend());
        assert_eq!(program.hears(&one), [Goes, Goes], "it needn't wait");
        assert_eq!(program.hears(&one), [WouldWait, Goes], "it mustn't wait");
        let Moved { bytes, why } = program.takes(&one, 1, BeforeABreak::CanBeRead, Waits::Forever);
        assert!(bytes == 0 && matches!(why, Why::Closed), "{bytes}: {why:?}");
        // Somebody was sent away, and that breaks the connection, whatever has been read.
        let all = program.reads(&other, 9, Waits::Never).unwrap();
        assert_eq!(all.len(), 2, "what was sent before");
        program.lets_go(one);
        assert_eq!(
            program.hears(&other),
            [Broken, Broken],
            "somebody waited as it closed"
        );
        program.lets_go(other);

        // The same close, and nobody waits.
        let [one, other] = program.connects(4);
        one.ends_waits(&mut program.at.lend());
        program.lets_go(one);
        assert_eq!(
            program.hears(&other),
            [Ended, Goes],
            "nobody waited as it closed"
        );
        program.lets_go(other)
    })
}

/// What went wrong is heard once, and it stays broken. An end that isn't a break is no error.
#[test]
fn what_went_wrong_is_heard_once() {
    on("what_went_wrong_is_heard_once", 1, |program| {
        let hears = |program: &mut Program, end: &End| {
            let [first, second] = [(); 2].map(|()| end.face().hears_what_went_wrong(program.at));
            assert_eq!(second, Unheard::Nothing, "it has been heard");
            first
        };
        // It breaks off while it could still have sent something.
        let [one, other] = program.connects(4);
        one.breaks_off_when_it_goes(&mut program.at.lend());
        program.lets_go(one);
        assert_eq!(hears(program, &other), Unheard::Broke);
        program.lets_go(other);
        // The same for one that has ended its own sending.
        let [one, other] = program.connects(4);
        program.ends_sending(&other);
        one.breaks_off_when_it_goes(&mut program.at.lend());
        program.lets_go(one);
        assert_eq!(hears(program, &other), Unheard::Broke, "after its own end");
        program.lets_go(other);
        // A clean close is no error. What is written after it makes one.
        let [one, other] = program.connects(4);
        program.lets_go(one);
        assert_eq!(hears(program, &other), Unheard::Nothing, "a clean close");
        program.writes(&other, b"a");
        assert_eq!(hears(program, &other), Unheard::BrokeAfterItsEnd);
        program.lets_go(other);
        // Nothing is open any more that could break.
        let [one, other] = program.connects(4);
        program.ends_sending(&one);
        program.ends_sending(&other);
        one.breaks_off_when_it_goes(&mut program.at.lend());
        program.lets_go(one);
        assert_eq!(hears(program, &other), Unheard::Nothing, "both had ended");
        program.lets_go(other)
    })
}
/// After an end both look the same: the other one closes with unread bytes, or this one sends when it has gone. Who has broken the connection is told all the same.
#[test]
fn a_lost_send_isnt_any_break() {
    on("a_lost_send_isnt_any_break", 1, |program| {
        let by = |program: &mut Program, end: &End| program.looks(end).broken_by;
        // It has sent all, and is still there to read. Then it goes, and hasn't.
        let [one, other] = program.connects(4);
        program.writes(&one, b"last");
        program.ends_sending(&one);
        program.writes(&other, b"unread");
        assert_eq!(by(program, &other), BrokenBy::Nothing, "after an end");
        program.lets_go(one);
        assert_eq!(program.looks(&other).goes, Direction::Broken);
        assert_eq!(by(program, &other), BrokenBy::TheOtherEnd, "it was there");
        // Nothing goes in any more, so this changes nothing.
        let Moved { bytes, .. } = program.sends(&other, 1, Waits::Never);
        assert_eq!(bytes, 0);
        assert_eq!(by(program, &other), BrokenBy::TheOtherEnd, "it stays");
        program.lets_go(other);
        // It has read all and gone. The next byte breaks the connection.
        let [one, other] = program.connects(4);
        program.writes(&one, b"last");
        program.lets_go(one);
        assert_eq!(by(program, &other), BrokenBy::Nothing, "a clean close");
        program.writes(&other, b"lost");
        assert_eq!(program.looks(&other).goes, Direction::Broken);
        assert_eq!(by(program, &other), BrokenBy::ASendToNobody, "a lost send");
        program.lets_go(other);
        // Both have ended, so nothing was open that could break.
        let [one, other] = program.connects(4);
        program.ends_sending(&one);
        program.ends_sending(&other);
        one.breaks_off_when_it_goes(&mut program.at.lend());
        program.lets_go(one);
        assert_eq!(by(program, &other), BrokenBy::Nothing, "both had ended");
        program.lets_go(other)
    })
}
/// Who only looks at bytes or counts them leaves them there, in all pages, and whoever throws some away writes nothing.
#[test]
fn a_look_leaves_the_bytes() {
    on("a_look_leaves_the_bytes", 1, |program| {
        const SOME: usize = 2 * PAGE + 100;
        let bytes = |from: usize| (from..SOME).map(|nr| (nr / 7) as u8).collect::<Vec<_>>();
        let [one, other] = program.connects(8);
        program.writes(&one, &bytes(0));
        let takes = |program: &mut Program, len: usize, takes: Takes| {
            program.has(vec![0; SOME]);
            let mut its = program.memory(len);
            let how = (Begins::New, BeforeABreak::CanBeRead, takes);
            let Moved { bytes, why } = other.reads(program.at, program.me, &mut its, how, |_| None);
            assert!(matches!(why, Why::Done), "the bytes have gone: {why:?}");
            let mut own = vec![0; SOME];
            let got = program
                .memory(SOME)
                .get(program.at, program.me, &Racy::of(&mut own));
            got.expect("its own");
            (bytes, own)
        };
        for _ in 0..2 {
            let all = takes(program, SOME, Takes::ALook);
            assert_eq!(all, (SOME, bytes(0)), "it has looked at all of them");
        }
        assert_eq!(takes(program, SOME, Takes::ACount), (SOME, vec![0; SOME]));
        const AWAY: usize = PAGE + 10;
        assert_eq!(takes(program, AWAY, Takes::ThemAway), (AWAY, vec![0; SOME]));
        let (got, own) = takes(program, SOME, Takes::Them);
        assert_eq!((got, &own[..got]), (SOME - AWAY, &bytes(AWAY)[..]));
        program.lets_go(one);
        program.lets_go(other)
    })
}

/// A writer that finds no room sleeps until a third is free, and not only until somebody has read a page. Whoever looks is told the same.
#[test]
fn room_shows_once_a_third_is_free() {
    let (ends, sleeps) = (Mutex::new(None), Barrier::new());
    on("room_shows_once_a_third_is_free", 2, |program| {
        const MOST: usize = 30;
        if program.cpu == 1 {
            meet(&sleeps, 2);
            let [_, other]: [End; 2] = ends.lock().unwrap().take().expect("two ends");
            // It sleeps now, and that stays so until the next meeting.
            let pages = program.reads(&other, 10 * PAGE, Waits::Never);
            assert_eq!(pages.unwrap().len(), 10 * PAGE);
            meet(&sleeps, 2);
            meet(&sleeps, 2);
            return program.lets_go(other);
        }
        let [one, other] = program.connects(MOST);
        let Moved { bytes, why } = program.sends(&one, PAGES * PAGE, Waits::Never);
        assert!(matches!(why, Why::WouldWait), "{why:?}");
        assert_eq!(bytes, MOST * PAGE, "all that has room");
        assert_eq!(program.looks(&one).room, There::Nothing, "it's full");
        for free in 1..=10 {
            program
                .reads(&other, PAGE, Waits::Never)
                .expect("it's full");
            let has = program.looks(&one).room;
            let says = There::from(free >= 10);
            assert_eq!(has, says, "{free} of {MOST} pages are free")
        }
        // Whoever comes new uses what is free, whether it's a third or not.
        program.has(vec![b'x'; PAGE]);
        for _ in 0..10 {
            let Moved { bytes, why } = program.sends(&one, PAGE, Waits::Never);
            assert!(
                bytes == PAGE && matches!(why, Why::Done),
                "{bytes}: {why:?}"
            )
        }
        *ends.lock().unwrap() = Some([one.clone(), other]);
        let mut slept = false;
        let falls_asleep = || {
            meet(&sleeps, 2);
            meet(&sleeps, 2);
            slept = true
        };
        Fake::during(Place::FallsAsleep, falls_asleep, || {
            program.writes(&one, b"x")
        });
        assert!(slept, "it never fell asleep");
        meet(&sleeps, 2);
        program.lets_go(one)
    })
}

/// Each end counts for its own container, and so do its bytes, page by page, until somebody has read them. A small write goes into a page that has room.
#[test]
fn what_is_on_its_way_counts_for_whoever_sent_it() {
    on(
        "what_is_on_its_way_counts_for_whoever_sent_it",
        1,
        |program| {
            assert_eq!(program.counts(), [0, 0]);
            let [one, other] = program.connects(640);
            // Less than a frame each, and that counts as one.
            assert_eq!(program.counts(), [1, 1], "a connection without bytes");
            for _ in 0..100 {
                program.writes(&one, b"small")
            }
            assert_eq!(
                (program.pages(&one), program.counts()),
                (1, [2, 1]),
                "small ones"
            );
            program.has(vec![b'x'; PAGES * PAGE]);
            let mut sent = 0;
            while let Moved {
                bytes,
                why: Why::Done,
            } = program.sends(&one, PAGES * PAGE, Waits::Never)
            {
                sent += bytes
            }
            let pages = program.pages(&one);
            assert_eq!(pages, 640, "all that has room, after {sent} bytes");
            let [first, second] = program.counts();
            // Besides its pages it has the list of them, which takes a few frames by now.
            assert!(
                (1 + 640 + 2..=1 + 640 + 8).contains(&first),
                "a long list: {first}"
            );
            assert_eq!(second, 1, "nothing is on its way from there");
            while program.reads(&other, PAGES * PAGE, Waits::Never).is_ok() {}
            assert_eq!(program.pages(&one), 0);
            assert_eq!(program.counts()[0], first - 640, "all is read");
            program.lets_go(one);
            program.lets_go(other);
            assert_eq!(program.counts(), [0, 0], "after both ends")
        },
    )
}

/// Memory may be missing at each place. A connection that finds none never was. A write that finds none has done what it says, and the connection goes on.
#[test]
fn a_connection_may_find_no_memory() {
    on("a_connection_may_find_no_memory", 1, |program| {
        let (mut all, mut refusals) = (vec![], 0);
        // So many that each piece has to come from a new frame now and then.
        while all.len() < 100 {
            for n in 0.. {
                let before = (out()[1], program.counts());
                let (ends, refused) = Refuse::From(n).during(|| program.tries_to_connect(4));
                if let Some(ends) = ends {
                    all.push(ends);
                    break;
                }
                assert!(refused, "why else?");
                let after = (out()[1], program.counts());
                assert_eq!(after, before, "place {n}: what stayed behind");
                refusals += 1
            }
        }
        assert!(refusals > 5, "only {refusals} times was no memory there");
        for end in all.into_iter().flatten() {
            let ((), refused) = Refuse::From(0).during(|| program.lets_go(end));
            assert!(!refused, "a close asks for memory")
        }
        let [one, other] = program.connects(640);
        program.has(vec![b'x'; PAGES * PAGE]);
        let (wrote, refused) =
            Refuse::From(3).during(|| program.sends(&one, 5 * PAGE, Waits::Never));
        assert!(refused, "five pages need five frames");
        assert!(matches!(wrote.why, Why::NoPage), "{:?}", wrote.why);
        assert_eq!(wrote.bytes, 3 * PAGE, "what has gone in before");
        assert_eq!(program.pages(&one), 3);
        let read = program.reads(&other, PAGES * PAGE, Waits::Never);
        assert_eq!(read.unwrap().len(), 3 * PAGE, "that can be read");
        program.writes(&one, b"and it goes on");
        program.lets_go(one);
        program.lets_go(other)
    })
}
/// The list of pages should get longer, and there is no memory for that. Then the connection goes on with the room that it has, and whoever waits for room
/// waits only for a reader.
#[test]
fn a_list_that_cant_grow_has_less_room() {
    on("a_list_that_cant_grow_has_less_room", 1, |program| {
        let [one, other] = program.connects(640);
        program.has(vec![b'x'; PAGES * PAGE]);
        // The list begins with a place for each of these.
        let Moved { bytes, why } = program.sends(&one, 16 * PAGE, Waits::Never);
        assert!(
            bytes == 16 * PAGE && matches!(why, Why::Done),
            "{bytes}: {why:?}"
        );
        // Until the heap has no piece left, of whatever size.
        let mut pieces = vec![];
        for size in (1..=PAGE / 64).map(|nth| nth * 64) {
            loop {
                let mut piece = Array::<u8, Fake>::new();
                let took = Refuse::From(0).during(|| piece.reserve(program.at, size));
                if took.0.is_err() {
                    break;
                }
                pieces.push(piece)
            }
        }
        let wrote = Refuse::From(0).during(|| program.sends(&one, PAGE, Waits::Never));
        let (Moved { bytes, why }, refused) = wrote;
        assert!(refused, "a longer list needs memory");
        assert!(
            bytes == 0 && matches!(why, Why::WouldWait),
            "{bytes}: {why:?}"
        );
        assert_eq!(
            program.looks(&one).room,
            There::Nothing,
            "it has no more than that"
        );
        for _ in 0..6 {
            program
                .reads(&other, PAGE, Waits::Never)
                .expect("it's full");
        }
        assert_eq!(program.looks(&one).room, There::Something, "a third of 16");
        program.writes(&one, b"x");
        drop(pieces);
        for end in [one, other] {
            program.lets_go(end)
        }
    })
}
#[test]
fn nothing_is_left_behind_after_many_connections() {
    let name = "nothing_is_left_behind_after_many_connections";
    on(name, 1, |program| {
        let rounds = |program: &mut Program| {
            for nr in 0..1_000 {
                let [one, other] = program.connects(640);
                // Some have a long list, and some go with bytes that nobody has read.
                let pages = if nr % 50 == 0 { PAGES - 1 } else { nr % 2 };
                program.writes(&one, &vec![b'x'; 1 + pages * PAGE]);
                program.writes(&other, b"y");
                if nr % 2 == 0 {
                    program
                        .reads(&other, PAGES * PAGE, Waits::Never)
                        .expect("bytes");
                }
                if nr % 3 == 0 {
                    program.ends_sending(&one)
                }
                program.lets_go(one);
                program.lets_go(other)
            }
            (out(), program.counts())
        };
        let after_1000 = rounds(program);
        let after_2000 = rounds(program);
        assert_eq!(after_1000, after_2000, "what is in use, and what counts")
    })
}
/// A byte costs as many holds as in a pipe (`a_byte_with_a_long_list_takes_short_holds`): a turn, a page, and what each side sees.
#[test]
fn a_byte_costs_as_many_holds_as_in_a_pipe() {
    on("a_byte_costs_as_many_holds_as_in_a_pipe", 1, |program| {
        let [one, other] = program.connects(640);
        let mut writes = || {
            program.goes_back();
            program.has(vec![b'x']);
            let sends = || program.sends(&one, 1, Waits::Never);
            let (Moved { bytes, why }, holds) = Fake::holds_of(sends);
            assert!(bytes == 1 && matches!(why, Why::Done), "{bytes}: {why:?}");
            program.reads(&other, PAGE, Waits::Never).expect("a byte");
            holds
        };
        writes();
        assert_eq!(writes(), 6, "holds of a byte");
        program.lets_go(one);
        program.lets_go(other)
    })
}
