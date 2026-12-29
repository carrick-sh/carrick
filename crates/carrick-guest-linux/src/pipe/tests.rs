//! On the fake CPU. Where two CPUs meet, the second one acts at a certain place in the first one's call: when it has
//! joined the line, and hasn't fallen asleep yet, or right before it copies. So each meeting happens in every run.
//!
//! What a pipe answers is Linux's: the records `pages` and `sleepers` in `carrick-ladder/native`.
extern crate std;

use super::*;
use crate::{
    Arg,
    descriptors::{Copying, Files, Numbers, OpenFile, What},
};
use carrick_arch::Pages;
use carrick_ladder::{
    alone::alone,
    barrier::Barrier,
    fake_cpu::{Fake, Refuse, Setup},
    one_each::{self, own_errands},
};
use carrick_linux_abi::{Access, CloseOnExec, Fd, Limit};
use carrick_mem::{Space, UserRange};
use carrick_wire::Count;
use std::{
    sync::{LazyLock, Mutex as HostMutex},
    thread::yield_now,
    vec,
    vec::Vec,
};

/// Each on a machine of its own.
macro_rules! cases { ($($name:ident = $test:expr;)*) => { $(
    #[test]
    fn $name() {
        alone(concat!("pipe::tests::", stringify!($name)), || $test)
    }
)* } }

type File = Ref<OpenFile<Fake>>;
const PAGES: usize = PipeSize::FIRST.pages();
const FULL: usize = PAGES * PAGE;
/// More than a pipe holds.
const PROGRAMS: usize = 24;
const WAITS: Option<Until> = Some(Until {
    deadline: None,
    accept: carrick_sync::Alerts::NONE,
});
const NEVER_WAITS: Option<Until> = None;

/// What a call says to its program.
#[derive(Debug, PartialEq, Eq)]
enum Said {
    Bytes(usize),
    No(Errno),
    /// Nobody hears it.
    Killed,
    /// Nor this: a page of the program itself has no memory, so the program ends.
    OutOfMemory,
}
use Said::{Bytes, Killed, No, OutOfMemory};
fn said(answer: Result<usize, PipeEnd>) -> Said {
    match answer {
        Ok(n) => Bytes(n),
        Err(PipeEnd::Refused(why)) => No(why),
        Err(PipeEnd::Ended(StreamEnd::Fault)) => No(Errno::EFAULT),
        Err(PipeEnd::Ended(StreamEnd::Ended(Ended::Killed(_)))) => Killed,
        Err(PipeEnd::Ended(StreamEnd::NoMemory)) => OutOfMemory,
        Err(why) => panic!("{why:?}"),
    }
}

/// A CPU with a program on it.
struct Program<'a, 'b> {
    cpu: u32,
    at: &'a mut At<'b, Top>,
    me: &'a Current<'a, Fake>,
    space: &'a Space<Fake>,
    /// Its pages, and behind them a hole.
    start: u64,
}
impl Program<'_, '_> {
    fn range(&self, from: usize, len: usize) -> UserRange {
        let start = Arg::new(self.start + from as u64);
        let range = start.buffer_of_read_or_write(Arg::new(len as u64));
        range.unwrap()
    }
    fn write(&mut self, to: &File, bytes: &[u8], until: Option<Until>) -> Said {
        let mut own = bytes.to_vec();
        let range = self.range(0, bytes.len());
        let put = Transfer::new(self.space, range).put(self.at, self.me, &Racy::of(&mut own));
        put.unwrap();
        self.write_from(to, range, until)
    }
    /// Only so many bytes of the buffer are there. They are all `letter`.
    fn write_into_a_hole(&mut self, to: &File, letter: u8, good: usize, len: usize) -> Said {
        let start = PROGRAMS * PAGE - good;
        let mut own = vec![letter; good];
        let there = self.range(start, good);
        let put = Transfer::new(self.space, there).put(self.at, self.me, &Racy::of(&mut own));
        put.unwrap();
        self.write_from(to, self.range(start, len), NEVER_WAITS)
    }
    fn write_from(&mut self, to: &File, range: UserRange, until: Option<Until>) -> Said {
        let What::Writing(end) = to.what() else {
            panic!("not a writing end")
        };
        let mut from = Transfer::new(self.space, range);
        let mut done = 0;
        loop {
            let nobody = |_: &mut At<'_, _>| Errno::EPIPE;
            let sent = end.write(self.at, self.me, &mut from, &mut done, |_| until, nobody);
            if let Some(sent) = sent.transpose() {
                return said(sent);
            }
        }
    }
    fn read_to(&mut self, from: &File, range: UserRange, until: Option<Until>) -> Said {
        let What::Reading(end) = from.what() else {
            panic!("not a reading end")
        };
        let mut to = Transfer::new(self.space, range);
        said(end.read(self.at, self.me, &mut to, |_| until))
    }
    fn read(&mut self, from: &File, most: usize, until: Option<Until>) -> Result<Vec<u8>, Said> {
        let range = self.range(0, most);
        match self.read_to(from, range, until) {
            Bytes(n) => {
                let mut own = vec![0; n];
                let there = self.range(0, n);
                let get =
                    Transfer::new(self.space, there).get(self.at, self.me, &Racy::of(&mut own));
                get.unwrap();
                Ok(own)
            }
            why @ (No(_) | Killed | OutOfMemory) => Err(why),
        }
    }
    /// All that is in the pipe now, as runs of one letter.
    fn drain_pipe(&mut self, from: &File) -> Vec<(u8, usize)> {
        let mut runs: Vec<(u8, usize)> = vec![];
        while let Ok(bytes) = self.read(from, FULL, NEVER_WAITS) {
            if bytes.is_empty() {
                break;
            }
            for byte in bytes {
                match runs.last_mut() {
                    Some((last, n)) if *last == byte => *n += 1,
                    _ => runs.push((byte, 1)),
                }
            }
        }
        runs
    }
    /// Nothing is in it, nobody has its turn, and both sides see that.
    fn is_whole(&mut self, [reading, writing]: &[File; 2]) {
        assert_eq!(self.drain_pipe(reading), [], "the pipe should be empty");
        let What::Writing(Writing(pipe)) = writing.what() else {
            panic!("not a writing end")
        };
        let pages = |ring: &mut Ring<Fake>, _: &mut At<'_, SizeL>| {
            (ring.len(), ring.slots.iter().flatten().count())
        };
        let pages = pipe.turn.with(self.at, self.me, Until::default(), pages);
        assert_eq!(pages.unwrap(), (0, 0), "pages in an empty pipe");
        assert_eq!(self.looks(reading), PollEvents::NONE);
        assert_eq!(self.looks(writing), writable());
    }
    /// The first bytes of its memory.
    fn fill(&mut self, letter: u8, n: usize) {
        let there = self.range(0, n);
        let mut own = vec![letter; n];
        let put = Transfer::new(self.space, there).put(self.at, self.me, &Racy::of(&mut own));
        put.unwrap()
    }
    fn is_whole_after_reading(&mut self, reading: &File, writing: &File) {
        self.drain_pipe(reading);
        self.is_whole(&[reading.clone(), writing.clone()])
    }
    fn looks(&mut self, file: &File) -> PollEvents {
        file.found(self.at)
    }
    fn pipe(&mut self) -> [File; 2] {
        let tally = Tally::new(self.at).unwrap();
        self.pipe_for(&tally)
    }
    fn pipe_for(&mut self, tally: &Ref<Tally<Fake>>) -> [File; 2] {
        static PIPES: LazyLock<Pipes<Fake>> = LazyLock::new(Pipes::default);
        let (reading, writing) = PIPES.open(self.at, tally).unwrap();
        let mut file = |what, access| Ref::new(self.at, files(), OpenFile::new(what, access));
        [
            file(What::Reading(reading), Access::Read).unwrap(),
            file(What::Writing(writing), Access::Write).unwrap(),
        ]
    }
    fn drain(&mut self) {
        own_errands(&mut self.at.lend())
    }
    fn come(&self, meeting: &Barrier, all: u32) {
        let waits = || {
            yield_now();
            true
        };
        assert!(meeting.come(all, waits))
    }
    /// Does `body`. When it gets to `place`, this comes to the meeting, and goes on after the next one.
    fn stops_at<R>(
        &mut self,
        place: one_each::Place,
        meeting: &Barrier,
        all: u32,
        body: impl FnOnce(&mut Self) -> R,
    ) -> R {
        let mut met = false;
        let come = || {
            let waits = || {
                yield_now();
                true
            };
            assert!(meeting.come(all, waits));
            assert!(meeting.come(all, waits));
            met = true
        };
        let done = Fake::during(place, come, || body(self));
        assert!(met, "nobody met");
        done
    }
}
/// It is in a queue, and about to sleep.
const ASLEEP: one_each::Place = one_each::Place::FallsAsleep;
/// Somebody else has the turn.
const BUSY: one_each::Place = one_each::Place::HasToWait;
const COPIES: one_each::Place = one_each::Place::Counts(Count::Copy);

fn files() -> &'static Pool<OpenFile<Fake>> {
    static POOL: LazyLock<Pool<OpenFile<Fake>>> = LazyLock::new(Pool::new::<Fake>);
    &POOL
}
/// Every CPU does `test` once, with a program of its own. In the end no memory is left out.
fn on(cpus: u32, test: impl Fn(&mut Program) + Sync) {
    let setup = Setup {
        cpus,
        ram: 8 << 20,
        drain: own_errands,
    };
    Fake::run(setup, |cpu, at, me| {
        Fake::with_pages(at, me, PROGRAMS, |at, space, start| {
            let (cpu, start) = (cpu.0, start.get());
            test(&mut Program {
                cpu,
                at,
                me,
                space,
                start,
            })
        })
    });
    let counts = Fake::counts();
    let out = |out: Count, back: Count| counts[out as usize] - counts[back as usize];
    assert_eq!(files().live(), 0, "open files stayed behind");
    assert_eq!(
        out(Count::PieceOut, Count::PieceBack),
        0,
        "pieces stayed behind"
    );
}
/// One pipe for all. Whoever is done with an end lets it go.
#[derive(Default)]
struct Shared(HostMutex<[Option<File>; 2]>);
impl Shared {
    fn put(&self, files: &[File; 2]) {
        *self.0.lock().unwrap() = files.clone().map(Some)
    }
    fn reading(&self) -> File {
        self.0.lock().unwrap()[0].clone().unwrap()
    }
    fn writing(&self) -> File {
        self.0.lock().unwrap()[1].clone().unwrap()
    }
    fn both(&self) -> [File; 2] {
        [self.reading(), self.writing()]
    }
    fn forget(&self) {
        *self.0.lock().unwrap() = [None, None]
    }
}
fn writable() -> PollEvents {
    PollEvent::OUT.with(PollEvent::WRNORM)
}
fn readable() -> PollEvents {
    PollEvent::IN.with(PollEvent::RDNORM)
}

/// Its container counts the pages that are in it. A new size moves them, and the end of the pipe takes them all.
#[test]
fn its_pages_count_for_its_container() {
    alone("pipe::tests::its_pages_count_for_its_container", || {
        on(1, |program| {
            let tally = Tally::new(program.at).unwrap();
            let [reading, writing] = program.pipe_for(&tally);
            assert_eq!(tally.held(), Pages(0), "an empty pipe");
            let bytes = vec![b'a'; 3 * PAGE];
            assert_eq!(
                program.write(&writing, &bytes, NEVER_WAITS),
                Bytes(3 * PAGE)
            );
            assert_eq!(tally.held(), Pages(3), "three full pages");
            assert_eq!(program.read(&reading, PAGE, WAITS).unwrap().len(), PAGE);
            assert_eq!(tally.held(), Pages(2), "somebody has read one");

            let What::Reading(Reading(pipe)) = reading.what() else {
                panic!("not a reading end")
            };
            let size = Arg::new(4 * PAGE as u64).read(Errno::EINVAL).unwrap();
            let ring = Ring::new(program.at, size, Held::nothing(pipe.by.clone())).unwrap();
            let moved = pipe.turn(program.at, program.me, |now, _| {
                now.moves_into(ring)?;
                Ok(Turn::Ends(Rest::Nothing))
            });
            moved.unwrap();
            assert_eq!(tally.held(), Pages(2), "it has another size");
            drop((reading, writing));
            program.drain();
            assert_eq!(tally.held(), Pages(0), "the pipe has gone");
        })
    })
}

/// As in the record `pages`.
#[test]
fn it_holds_pages_and_not_bytes() {
    alone("pipe::tests::it_holds_pages_and_not_bytes", || {
        on(1, |program| {
            let [reading, writing] = &program.pipe();
            let again = No(Errno::EAGAIN);
            let write =
                |program: &mut Program, len| program.write(writing, &vec![b'a'; len], NEVER_WAITS);
            assert_eq!(write(program, PROGRAMS * PAGE), Bytes(FULL));
            assert_eq!(program.looks(writing), PollEvents::NONE);
            // Not one byte before its first page is empty.
            assert_eq!(
                program.read(reading, PAGE - 1, WAITS).unwrap().len(),
                PAGE - 1
            );
            assert_eq!(
                program.looks(writing),
                PollEvents::NONE,
                "a page that isn't empty yet"
            );
            assert_eq!(write(program, 1), again);
            assert_eq!(program.read(reading, 1, WAITS).unwrap().len(), 1);
            assert_eq!(program.looks(writing), writable());
            assert_eq!(write(program, PAGE + 1), Bytes(PAGE));
            assert_eq!(program.drain_pipe(reading), [(b'a', FULL)]);

            for n in 0..PAGES {
                assert_eq!(
                    program.looks(writing),
                    writable(),
                    "after {n} writes of 3000"
                );
                assert_eq!(write(program, 3000), Bytes(3000));
            }
            assert_eq!(program.looks(writing), PollEvents::NONE);
            for (len, answer) in [(1097, again), (1096, Bytes(1096)), (1, No(Errno::EAGAIN))] {
                assert_eq!(write(program, len), answer, "a write of {len}");
            }
            program.is_whole_after_reading(reading, writing);
        })
    })
}
/// Only 5 bytes are free. As in the record `pages`.
#[test]
fn a_short_write_goes_in_whole_or_not_at_all() {
    alone(
        "pipe::tests::a_short_write_goes_in_whole_or_not_at_all",
        || {
            on(1, |program| {
                for (len, answer) in [
                    (6, No(Errno::EAGAIN)),
                    (5, Bytes(5)),
                    (5000, No(Errno::EAGAIN)),
                    // Its odd byte goes first.
                    (4097, Bytes(1)),
                    (0, Bytes(0)),
                ] {
                    let [reading, writing] = &program.pipe();
                    assert_eq!(
                        program.write(writing, &[b'a'; FULL - 5], WAITS),
                        Bytes(FULL - 5)
                    );
                    let got = program.write(writing, &vec![b'b'; len], NEVER_WAITS);
                    assert_eq!(got, answer, "5 bytes are free, and a write of {len}");
                    program.is_whole_after_reading(reading, writing);
                }
            })
        },
    )
}
/// Bytes in the pipe, how many of the next write are there and how many it wants, and what goes in. As in the record
/// `pages`.
#[test]
fn a_copy_that_faults_loses_nothing() {
    alone("pipe::tests::a_copy_that_faults_loses_nothing", || {
        on(1, |program| {
            let fault = || No(Errno::EFAULT);
            for (before, good, len, answer) in [
                (0, 50, 100, fault()),
                (10, 50, 100, fault()),
                (10, 4095, 4096, fault()),
                (0, 4999, 5000, Bytes(4096)),
                (10, 4999, 5000, Bytes(904)),
                (10, 903, 5000, fault()),
                (4000, 4999, 5000, Bytes(4096)),
                (4000, 9000, 10_000, Bytes(8192)),
            ] {
                let [reading, writing] = &program.pipe();
                program.write(writing, &vec![b'a'; before], WAITS);
                let got = program.write_into_a_hole(writing, b'b', good, len);
                let case = std::format!("{good} good bytes of {len}, behind {before}");
                assert_eq!(got, answer, "{case}");
                let went = if let Bytes(n) = got { n } else { 0 };
                let mut want = vec![(b'a', before), (b'b', went)];
                want.retain(|(_, n)| *n > 0);
                assert_eq!(
                    program.drain_pipe(reading),
                    want,
                    "in the pipe after {case}"
                );
                program.is_whole(&[reading.clone(), writing.clone()]);
                // And the last page takes more.
                assert_eq!(program.write(writing, b"x", NEVER_WAITS), Bytes(1));
                assert_eq!(program.write(writing, b"y", NEVER_WAITS), Bytes(1));
                assert_eq!(program.drain_pipe(reading), [(b'x', 1), (b'y', 1)]);
            }
            for (writes, len, good, answer) in [
                (1, 100, 50, fault()),
                (2, 4096, 5000, Bytes(4096)),
                (3, 3000, 4000, Bytes(3000)),
                (2, 50, 70, fault()),
            ] {
                let [reading, writing] = &program.pipe();
                for _ in 0..writes {
                    program.write(writing, &vec![b'a'; len], WAITS);
                }
                let range = program.range(PROGRAMS * PAGE - good, FULL);
                let got = program.read_to(reading, range, WAITS);
                assert_eq!(got, answer, "{writes} writes of {len}, and room for {good}");
                let went = if let Bytes(n) = got { n } else { 0 };
                let left = program.drain_pipe(reading);
                assert_eq!(left, [(b'a', writes * len - went)], "bytes that nobody got");
                program.is_whole(&[reading.clone(), writing.clone()]);
            }
        })
    })
}
/// And what else its ends answer when the other one has gone.
#[test]
fn the_end_comes_after_the_bytes() {
    alone("pipe::tests::the_end_comes_after_the_bytes", || {
        on(1, |program| {
            let [reading, writing] = program.pipe();
            assert_eq!(program.looks(&reading), PollEvents::NONE);
            assert_eq!(
                program.read(&reading, 1, NEVER_WAITS),
                Err(No(Errno::EAGAIN))
            );
            program.write(&writing, &[b'a'; PAGE + 1], WAITS);
            assert_eq!(program.looks(&reading), readable());
            drop(writing);
            program.drain();
            assert_eq!(program.looks(&reading), readable().with(PollEvent::HUP));
            let all = program.read(&reading, FULL, WAITS).unwrap();
            assert_eq!(all, [b'a'; PAGE + 1], "before the end");
            assert_eq!(program.looks(&reading), PollEvent::HUP.into());
            for until in [WAITS, NEVER_WAITS] {
                assert_eq!(program.read(&reading, 9, until), Ok(vec![]), "the end");
            }
            for (len, look) in [
                (1, writable().with(PollEvent::ERR)),
                (FULL, PollEvent::ERR.into()),
            ] {
                let [reading, writing] = program.pipe();
                program.write(&writing, &vec![b'a'; len], WAITS);
                drop(reading);
                program.drain();
                assert_eq!(
                    program.looks(&writing),
                    look,
                    "nobody reads, and {len} bytes"
                );
                assert_eq!(program.write(&writing, b"", WAITS), Bytes(0));
                assert_eq!(program.write(&writing, b"b", WAITS), No(Errno::EPIPE));
                // Nobody looks at the bytes any more.
                assert_eq!(
                    program.write_into_a_hole(&writing, b'b', 0, 1),
                    No(Errno::EPIPE)
                );
            }
        })
    })
}
fn frames() -> u64 {
    let counts = Fake::counts();
    counts[Count::FrameOut as usize] - counts[Count::FrameBack as usize]
}
#[test]
fn an_empty_pipe_keeps_no_frames() {
    alone("pipe::tests::an_empty_pipe_keeps_no_frames", || {
        on(1, |program| {
            // The program has touched its pages, and so has the kernel's heap.
            let [reading, writing] = program.pipe();
            program.write(&writing, &[b'a'; FULL], WAITS);
            program.drain_pipe(&reading);
            program.drain();
            let before = frames();
            for len in [1, PAGE, FULL] {
                program.write(&writing, &vec![b'a'; len], WAITS);
                assert_eq!(
                    frames() - before,
                    len.div_ceil(PAGE) as u64,
                    "for {len} bytes"
                );
                program.drain_pipe(&reading);
                program.drain();
                assert_eq!(frames(), before, "an empty pipe after {len} bytes");
            }
            // Nor does one that has gone.
            program.write(&writing, &[b'a'; FULL], WAITS);
            drop((reading, writing));
            program.drain();
            assert_eq!(frames(), before, "without its ends");
        })
    })
}
#[test]
fn no_memory_for_a_page() {
    alone("pipe::tests::no_memory_for_a_page", || {
        on(1, |program| {
            let [reading, writing] = &program.pipe();
            // So that its own pages are there.
            program.write(writing, &[b'a'; FULL], WAITS);
            program.drain_pipe(reading);
            let range = program.range(0, 3 * PAGE);
            let (none, _) = Refuse::From(0).during(|| program.write_from(writing, range, WAITS));
            assert_eq!(none, No(Errno::ENOMEM));
            let (some, _) = Refuse::From(2).during(|| program.write_from(writing, range, WAITS));
            assert_eq!(
                some,
                Bytes(2 * PAGE),
                "whoever asks for the rest hears of it"
            );
            // Into a page that is there it needs none.
            program.read(reading, FULL, WAITS).unwrap();
            assert_eq!(program.write(writing, b"b", WAITS), Bytes(1));
            let range = program.range(0, 1);
            let (one, _) = Refuse::From(0).during(|| program.write_from(writing, range, WAITS));
            assert_eq!(one, Bytes(1));
            program.is_whole_after_reading(reading, writing);
        })
    })
}
/// The pages of a buffer come when they're touched, so memory can run out in the middle of a copy. That ends the program, as
/// it does beside a stream. A count would let it go on.
#[test]
fn no_memory_for_a_page_of_the_program() {
    alone("pipe::tests::no_memory_for_a_page_of_the_program", || {
        on(1, |program| {
            let [reading, writing] = &program.pipe();
            // Its first page is there now, and the second one isn't.
            for _ in 0..2 {
                assert_eq!(program.write(writing, &[b'a'; PAGE], WAITS), Bytes(PAGE));
            }
            let two = program.range(0, 2 * PAGE);
            let (end, asked) = Refuse::From(0).during(|| program.read_to(reading, two, WAITS));
            assert!(asked, "nobody needed memory");
            assert_eq!(end, OutOfMemory);
            // What the program didn't get is still there for others.
            assert_eq!(program.drain_pipe(reading), [(b'a', PAGE)]);
            program.is_whole(&[reading.clone(), writing.clone()])
        })
    })
}

/// CPU 0 writes 4096 bytes behind `before` others, and has to wait. Then CPU 1 does `other`, and CPU 0 goes on.
fn beside_a_sleeper(
    before: usize,
    other: impl Fn(&mut Program, &[File; 2]) + Sync,
    after: impl Fn(&mut Program, &[File; 2], Said) + Sync,
) {
    let (shared, meeting) = (Shared::default(), Barrier::new());
    on(2, |program| {
        if program.cpu == 0 {
            let pipe = program.pipe();
            shared.put(&pipe);
            program.write(&pipe[1], &vec![b'-'; before], WAITS);
            let writes = |program: &mut Program| program.write(&pipe[1], &[b'A'; PAGE], WAITS);
            let said = program.stops_at(ASLEEP, &meeting, 2, writes);
            program.come(&meeting, 2);
            after(program, &pipe, said);
            shared.forget()
        } else {
            program.come(&meeting, 2);
            other(program, &shared.both());
            program.come(&meeting, 2);
            program.come(&meeting, 2)
        }
    })
}
/// The program of #4662: the only reader writes a short piece before it reads. As in the record `sleepers`.
#[test]
fn a_short_write_goes_past_a_sleeper() {
    alone("pipe::tests::a_short_write_goes_past_a_sleeper", || {
        beside_a_sleeper(
            FULL - 5,
            |program, [reading, writing]| {
                let six = program.write(writing, b"BBBBBB", NEVER_WAITS);
                assert_eq!(six, No(Errno::EAGAIN), "it doesn't fit");
                let five = program.write(writing, b"BBBBB", NEVER_WAITS);
                assert_eq!(five, Bytes(5), "beside a writer that sleeps");
                let all = program.read(reading, FULL, NEVER_WAITS).unwrap();
                assert!(all.ends_with(b"-BBBBB"), "it was there first");
            },
            |program, pipe, said| {
                assert_eq!(said, Bytes(PAGE));
                assert_eq!(program.drain_pipe(&pipe[0]), [(b'A', PAGE)]);
                program.is_whole(pipe)
            },
        )
    })
}
/// A page comes free, and the sleeper hasn't woken up yet. As on Linux, whoever is faster has the page, and the sleeper
/// sleeps again.
#[test]
fn a_newcomer_may_be_faster_than_a_sleeper() {
    alone(
        "pipe::tests::a_newcomer_may_be_faster_than_a_sleeper",
        || {
            beside_a_sleeper(
                FULL,
                |program, [reading, writing]| {
                    program.read(reading, PAGE, WAITS).unwrap();
                    assert_eq!(program.looks(writing), writable());
                    assert_eq!(program.write(writing, b"B", NEVER_WAITS), Bytes(1));
                    assert_eq!(program.looks(writing), PollEvents::NONE);
                    program.read(reading, PAGE, WAITS).unwrap();
                },
                |program, pipe, said| {
                    assert_eq!(said, Bytes(PAGE));
                    let want = [(b'-', FULL - 2 * PAGE), (b'B', 1), (b'A', PAGE)];
                    assert_eq!(program.drain_pipe(&pipe[0]), want);
                    program.is_whole(pipe)
                },
            )
        },
    )
}
/// Which end somebody polls.
#[derive(Clone, Copy, Debug)]
enum Polls {
    Reading,
    Writing,
}
/// CPU 0 polls one end of a pipe that has nothing for it, and is about to sleep. Then CPU 1 does something about it.
#[test]
fn what_comes_as_a_poller_falls_asleep() {
    type Does = fn(&mut Program, &Shared);
    let closes = |program: &mut Program, pipe: &Shared| {
        pipe.forget();
        program.drain()
    };
    let rows: [(_, Polls, PollEvents, Does, Option<PollEvents>); 6] = [
        (
            "a byte comes",
            Polls::Reading,
            PollEvent::IN.into(),
            |program, pipe| assert_eq!(program.write(&pipe.writing(), b"a", WAITS), Bytes(1)),
            Some(readable()),
        ),
        (
            "the last writer goes",
            Polls::Reading,
            PollEvent::IN.into(),
            closes,
            Some(PollEvent::HUP.into()),
        ),
        (
            "a page is read",
            Polls::Writing,
            PollEvent::OUT.into(),
            |program, pipe| {
                let page = program.read(&pipe.reading(), PAGE, WAITS);
                assert_eq!(page.unwrap().len(), PAGE)
            },
            Some(writable()),
        ),
        (
            "the last reader goes",
            Polls::Writing,
            PollEvent::OUT.into(),
            closes,
            Some(PollEvent::ERR.into()),
        ),
        (
            "a byte comes for which nobody asks, and the last writer goes",
            Polls::Reading,
            PollEvents::NONE,
            |program, pipe| {
                assert_eq!(program.write(&pipe.writing(), b"a", WAITS), Bytes(1));
                pipe.forget();
                program.drain()
            },
            Some(readable().with(PollEvent::HUP)),
        ),
        (
            "somebody kills it",
            Polls::Reading,
            PollEvent::IN.into(),
            |program, _| Fake::kill(program.at, carrick_arch::CpuId(0)),
            None,
        ),
    ];
    alone("pipe::tests::what_comes_as_a_poller_falls_asleep", || {
        let (shared, meeting) = (Shared::default(), Barrier::new());
        on(2, |program| {
            for (name, end, wanted, does, finds) in rows {
                if program.cpu == 1 {
                    program.come(&meeting, 2);
                    does(program, &shared);
                    shared.forget();
                    program.come(&meeting, 2);
                    program.come(&meeting, 2);
                    continue;
                }
                let [reading, writing] = program.pipe();
                if let Polls::Writing = end {
                    program.write(&writing, &[b'-'; FULL], WAITS);
                }
                shared.put(&[reading.clone(), writing.clone()]);
                // It has only its own end from here on.
                let (its, other) = match end {
                    Polls::Reading => (reading, writing),
                    Polls::Writing => (writing, reading),
                };
                drop(other);
                program.drain();
                let polls = |program: &mut Program| {
                    let until = Until::default();
                    if let What::Reading(end) = its.what() {
                        return end.polls(program.at, program.me, wanted, until);
                    }
                    let What::Writing(end) = its.what() else {
                        panic!("not an end of a pipe")
                    };
                    end.polls(program.at, program.me, wanted, until)
                };
                let found = program.stops_at(ASLEEP, &meeting, 2, polls);
                assert_eq!(found.ok(), finds, "{end:?}: {name}");
                program.come(&meeting, 2);
                drop(its)
            }
        })
    })
}
/// CPUs 0 and 1 write `len` bytes each into a full pipe, and sleep in that order. Then CPU 2 reads one page, and may
/// kill the first of them.
fn two_sleep(
    len: usize,
    kill: Option<Kill>,
    after: impl Fn(&mut Program, &[File; 2], Said) + Sync,
) {
    let shared = Shared::default();
    let (first, second) = (Barrier::new(), Barrier::new());
    on(3, |program| {
        match program.cpu {
            0 => {
                let pipe = program.pipe();
                shared.put(&pipe);
                program.write(&pipe[1], &[b'-'; FULL], WAITS);
                let writes =
                    |program: &mut Program| program.write(&pipe[1], &vec![b'A'; len], WAITS);
                let said = program.stops_at(ASLEEP, &first, 2, writes);
                after(program, &pipe, said)
            }
            1 => {
                // The first one sleeps now, and goes on once this one does too, and a page is free.
                program.come(&first, 2);
                let writing = shared.writing();
                let writes =
                    |program: &mut Program| program.write(&writing, &vec![b'B'; len], WAITS);
                let said = program.stops_at(ASLEEP, &second, 2, writes);
                assert_eq!(said, Bytes(len), "the second sleeper");
                drop(writing);
                // The first one has gone before it.
                let pipe = shared.both();
                program.is_whole_after_reading(&pipe[0], &pipe[1]);
                shared.forget()
            }
            _ => {
                program.come(&second, 2);
                if kill == Some(Kill::First) {
                    Fake::kill(program.at, carrick_arch::CpuId(0))
                }
                let page = program.read(&shared.reading(), PAGE, WAITS);
                assert_eq!(page.unwrap().len(), PAGE);
                if kill == Some(Kill::AsItWakes) {
                    Fake::kill(program.at, carrick_arch::CpuId(0))
                }
                program.come(&second, 2);
                program.come(&first, 2)
            }
        }
    })
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kill {
    First,
    /// It has been woken for the page, and hasn't looked yet.
    AsItWakes,
}
/// Linux wakes only one of them for one page. Here the second one looks when it comes to the front, and finds room.
#[test]
fn whoever_comes_to_the_front_looks() {
    alone("pipe::tests::whoever_comes_to_the_front_looks", || {
        two_sleep(10, None, |_, _, said| assert_eq!(said, Bytes(10)))
    })
}
#[test]
fn a_killed_sleeper_lets_the_next_one_go() {
    alone("pipe::tests::a_killed_sleeper_lets_the_next_one_go", || {
        two_sleep(PAGE, Some(Kill::First), |_, _, said| {
            assert_eq!(said, Killed)
        })
    })
}
#[test]
fn a_sleeper_killed_as_it_wakes_lets_the_next_one_go() {
    alone(
        "pipe::tests::a_sleeper_killed_as_it_wakes_lets_the_next_one_go",
        || {
            two_sleep(PAGE, Some(Kill::AsItWakes), |program, pipe, said| {
                // If it had time to write, the page is taken, and the next one needs another.
                if said != Killed {
                    program.read(&pipe[0], PAGE, WAITS).unwrap();
                }
            })
        },
    )
}

/// CPU 0 does `first`, and stops right before it copies. CPU 1 begins `second`, and has to wait for the turn. Only then
/// does CPU 0 go on.
fn in_the_middle_of_a_turn(
    before: impl Fn(&mut Program) -> [File; 2] + Sync,
    first: impl Fn(&mut Program, &[File; 2]) + Sync,
    second: impl Fn(&mut Program, &[File; 2]) + Sync,
    after: impl Fn(&mut Program, &[File; 2]) + Sync,
) {
    let (shared, meeting) = (Shared::default(), Barrier::new());
    on(2, |program| {
        if program.cpu == 0 {
            let pipe = before(program);
            shared.put(&pipe);
            program.stops_at(COPIES, &meeting, 2, |program| first(program, &pipe));
            program.come(&meeting, 2);
            after(program, &pipe);
            shared.forget()
        } else {
            program.come(&meeting, 2);
            let pipe = shared.both();
            let mut waited = false;
            let come = || {
                let waits = || {
                    yield_now();
                    true
                };
                assert!(meeting.come(2, waits));
                waited = true
            };
            Fake::during(BUSY, come, || second(program, &pipe));
            assert!(waited, "it didn't wait for the turn");
            drop(pipe);
            program.come(&meeting, 2)
        }
    })
}
/// The review of #4697 found that the second one slept for ever, or heard EAGAIN. On Linux neither can happen, because
/// its byte goes behind the first one's.
fn two_short_writes(until: Option<Until>) {
    in_the_middle_of_a_turn(
        |program| {
            let pipe = program.pipe();
            program.write(&pipe[1], &[b'-'; FULL - PAGE], WAITS);
            program.fill(b'A', 10);
            pipe
        },
        |program, pipe| {
            let range = program.range(0, 10);
            assert_eq!(program.write_from(&pipe[1], range, WAITS), Bytes(10))
        },
        |program, pipe| {
            let range = program.range(0, 1);
            let one = program.write_from(&pipe[1], range, until);
            assert_eq!(one, Bytes(1), "one byte beside a short write")
        },
        |program, pipe| {
            let all = program.read(&pipe[0], FULL, WAITS).unwrap();
            assert_eq!(all.len(), FULL - PAGE + 11);
            program.is_whole(pipe)
        },
    )
}
cases! {
    two_short_writes_share_the_last_page = two_short_writes(WAITS);
    two_short_writes_share_the_last_page_and_one_doesnt_wait = two_short_writes(NEVER_WAITS);
}
/// #4662 with a short sleeper: the only reader takes a page, and then writes a byte before it reads on. The sleeper is
/// anywhere on its way.
fn only_reader_writes(until: Option<Until>, woken_first: bool) {
    let (shared, meeting) = (Shared::default(), Barrier::new());
    on(2, |program| {
        if program.cpu == 0 {
            let pipe = program.pipe();
            shared.put(&pipe);
            program.write(&pipe[1], &[b'-'; FULL], WAITS);
            let place = if woken_first { COPIES } else { ASLEEP };
            program.fill(b'A', 10);
            let range = program.range(0, 10);
            program.come(&meeting, 2);
            let writes = |program: &mut Program| program.write_from(&pipe[1], range, WAITS);
            assert_eq!(program.stops_at(place, &meeting, 2, writes), Bytes(10));
            program.come(&meeting, 2);
            program.is_whole_after_reading(&pipe[0], &pipe[1]);
            shared.forget()
        } else {
            program.come(&meeting, 2);
            let [reading, writing] = shared.both();
            if !woken_first {
                program.come(&meeting, 2)
            }
            program.read(&reading, PAGE, WAITS).unwrap();
            if woken_first {
                program.come(&meeting, 2)
            }
            let range = program.range(0, 1);
            let one = if woken_first {
                let come = || {
                    let waits = || {
                        yield_now();
                        true
                    };
                    assert!(meeting.come(2, waits))
                };
                Fake::during(BUSY, come, || program.write_from(&writing, range, until))
            } else {
                let one = program.write_from(&writing, range, until);
                program.come(&meeting, 2);
                one
            };
            assert_eq!(one, Bytes(1), "the only reader writes");
            drop((reading, writing));
            program.come(&meeting, 2)
        }
    })
}
cases! {
    the_only_reader_writes_as_a_short_sleeper_wakes = only_reader_writes(WAITS, false);
    the_only_reader_writes_as_a_short_sleeper_copies = only_reader_writes(WAITS, true);
    the_only_reader_doesnt_wait_as_a_short_sleeper_wakes = only_reader_writes(NEVER_WAITS, false);
    the_only_reader_doesnt_wait_as_a_short_sleeper_copies = only_reader_writes(NEVER_WAITS, true);
}
/// They fit, so nobody waits for a reader, however they meet.
fn many_short_writes(until: Option<Until>) {
    let (shared, meeting) = (Shared::default(), Barrier::new());
    on(4, |program| {
        if program.cpu == 0 {
            let pipe = program.pipe();
            shared.put(&pipe)
        }
        program.come(&meeting, 4);
        let writing = shared.writing();
        let range = program.range(0, 1);
        program.come(&meeting, 4);
        for _ in 0..FULL / 4 {
            assert_eq!(
                program.write_from(&writing, range, until),
                Bytes(1),
                "there is room for all"
            )
        }
        drop(writing);
        program.come(&meeting, 4);
        if program.cpu == 0 {
            let pipe = shared.both();
            assert_eq!(program.looks(&pipe[1]), PollEvents::NONE);
            program.is_whole_after_reading(&pipe[0], &pipe[1]);
            shared.forget()
        }
    })
}
cases! {
    many_short_writes_all_fit = many_short_writes(WAITS);
    many_short_writes_all_fit_without_waiting = many_short_writes(NEVER_WAITS);
}
/// As on Linux: whoever comes second finds all of the first one's pages there.
#[test]
fn long_writes_that_fit_dont_mix() {
    alone("pipe::tests::long_writes_that_fit_dont_mix", || {
        let (shared, meeting) = (Shared::default(), Barrier::new());
        on(2, |program| {
            for _ in 0..200 {
                if program.cpu == 0 {
                    let pipe = program.pipe();
                    shared.put(&pipe)
                }
                let half = vec![b'A' + program.cpu as u8; FULL / 2];
                program.come(&meeting, 2);
                let writing = shared.writing();
                assert_eq!(program.write(&writing, &half, NEVER_WAITS), Bytes(FULL / 2));
                drop(writing);
                program.come(&meeting, 2);
                if program.cpu == 0 {
                    let runs = program.drain_pipe(&shared.reading());
                    assert_eq!(runs.len(), 2, "they mix: {runs:?}");
                    shared.forget()
                }
                program.drain();
                program.come(&meeting, 2)
            }
        })
    })
}
/// The second reader sees the bytes that the write brings, or that there is a hole. It doesn't hear EAGAIN before that.
fn reader_beside_a_copy(good: usize, answer: Said) {
    let brought = if good == 100 { 100 } else { 0 };
    in_the_middle_of_a_turn(
        |program| {
            let pipe = program.pipe();
            program.write(&pipe[1], &[b'a'; 10], WAITS);
            // So that the buffer is there.
            let another = program.pipe();
            program.write_into_a_hole(&another[1], b'b', good, 100);
            pipe
        },
        |program, pipe| {
            let range = program.range(PROGRAMS * PAGE - good, 100);
            assert_eq!(program.write_from(&pipe[1], range, WAITS), answer)
        },
        |program, pipe| {
            let mut want = vec![(b'a', 10), (b'b', brought)];
            want.retain(|(_, n)| *n > 0);
            assert_eq!(program.drain_pipe(&pipe[0]), want)
        },
        |program, pipe| program.is_whole(pipe),
    )
}
cases! {
    a_reader_beside_a_copy_into_the_last_page = reader_beside_a_copy(100, Bytes(100));
    a_reader_beside_a_copy_that_faults = reader_beside_a_copy(50, No(Errno::EFAULT));
}
/// The last writer has gone, so EAGAIN would be wrong: nothing can come any more.
fn two_readers(left: usize) {
    in_the_middle_of_a_turn(
        |program| {
            let [reading, writing] = program.pipe();
            program.write(&writing, &vec![b'a'; 3 + left], WAITS);
            drop(writing);
            program.drain();
            [reading.clone(), reading]
        },
        |program, pipe| {
            let range = program.range(0, 3);
            assert_eq!(program.read_to(&pipe[0], range, WAITS), Bytes(3))
        },
        |program, pipe| {
            let range = program.range(0, 9);
            let rest = program.read_to(&pipe[0], range, NEVER_WAITS);
            assert_eq!(rest, Bytes(left), "bytes, or the end")
        },
        |_, _| (),
    )
}
cases! {
    two_readers_at_the_end = two_readers(0);
    two_readers_before_the_end = two_readers(2);
}
/// A copy may take long, and then nobody waits for it longer than they live.
#[test]
fn a_kill_ends_the_wait_for_the_turn() {
    alone("pipe::tests::a_kill_ends_the_wait_for_the_turn", || {
        let shared = Shared::default();
        let (holds, asks) = (Barrier::new(), Barrier::new());
        on(3, |program| {
            match program.cpu {
                0 => {
                    let pipe = program.pipe();
                    shared.put(&pipe);
                    program.fill(b'A', 10);
                    let range = program.range(0, 10);
                    let writes = |program: &mut Program| program.write_from(&pipe[1], range, WAITS);
                    assert_eq!(program.stops_at(COPIES, &holds, 3, writes), Bytes(10));
                    assert_eq!(program.drain_pipe(&pipe[0]), [(b'A', 10)]);
                    program.is_whole(&pipe);
                    shared.forget()
                }
                1 => {
                    program.come(&holds, 3);
                    let writing = shared.writing();
                    let range = program.range(0, 1);
                    let writes =
                        |program: &mut Program| program.write_from(&writing, range, NEVER_WAITS);
                    assert_eq!(program.stops_at(ASLEEP, &asks, 2, writes), Killed);
                    drop(writing);
                    // Only now does the first one copy.
                    program.come(&holds, 3)
                }
                _ => {
                    program.come(&holds, 3);
                    program.come(&asks, 2);
                    Fake::kill(program.at, carrick_arch::CpuId(1));
                    program.come(&asks, 2);
                    program.come(&holds, 3)
                }
            }
        })
    })
}
/// The first page has come, and the second doesn't. The reader that sleeps gets the first.
#[test]
fn a_fault_in_the_middle_wakes_the_reader() {
    alone(
        "pipe::tests::a_fault_in_the_middle_wakes_the_reader",
        || {
            let (shared, meeting) = (Shared::default(), Barrier::new());
            on(2, |program| {
                if program.cpu == 0 {
                    let pipe = program.pipe();
                    shared.put(&pipe);
                    let reads = |program: &mut Program| program.read(&pipe[0], FULL, WAITS);
                    let got = program.stops_at(ASLEEP, &meeting, 2, reads).unwrap();
                    assert_eq!(got, [b'b'; PAGE]);
                    program.is_whole(&pipe);
                    shared.forget()
                } else {
                    program.come(&meeting, 2);
                    let writing = shared.writing();
                    let said = program.write_into_a_hole(&writing, b'b', PAGE + 9, 2 * PAGE);
                    assert_eq!(said, Bytes(PAGE));
                    drop(writing);
                    program.come(&meeting, 2)
                }
            })
        },
    )
}
/// Killed right before it copies. The bytes are gone only if it has got them.
#[test]
fn a_reader_killed_in_the_middle() {
    alone("pipe::tests::a_reader_killed_in_the_middle", || {
        let (shared, meeting) = (Shared::default(), Barrier::new());
        on(2, |program| {
            if program.cpu == 0 {
                let pipe = program.pipe();
                shared.put(&pipe);
                program.write(&pipe[1], &[b'a'; FULL], WAITS);
                let range = program.range(0, PAGE);
                let reads = |program: &mut Program| program.read_to(&pipe[0], range, WAITS);
                let said = program.stops_at(COPIES, &meeting, 2, reads);
                let got = if let Bytes(n) = said { n } else { 0 };
                let left = program.drain_pipe(&pipe[0]);
                assert_eq!(left, [(b'a', FULL - got)], "after a reader was killed");
                program.is_whole(&pipe);
                shared.forget()
            } else {
                program.come(&meeting, 2);
                Fake::kill(program.at, carrick_arch::CpuId(0));
                program.come(&meeting, 2)
            }
        })
    })
}

/// CPUs 0 and 1 are about to fall asleep, as CPU 2 closes the only other end.
fn as_they_fall_asleep(
    gone: usize,
    before: impl Fn(&mut Program, &[File; 2]) + Sync,
    sleeps: impl Fn(&mut Program, &File) + Sync,
) {
    let (shared, meeting) = (Shared::default(), Barrier::new());
    on(3, |program| {
        if program.cpu == 2 {
            let pipe = program.pipe();
            before(program, &pipe);
            shared.put(&pipe);
            let [reading, writing] = pipe;
            let last = if gone == 0 {
                drop(writing);
                reading
            } else {
                drop(reading);
                writing
            };
            program.come(&meeting, 3);
            program.come(&meeting, 3);
            shared.forget();
            program.drain();
            program.come(&meeting, 3);
            drop(last);
            program.drain();
            program.come(&meeting, 3)
        } else {
            program.come(&meeting, 3);
            let mine = shared.both().into_iter().nth(1 - gone).unwrap();
            program.come(&meeting, 3);
            program.stops_at(ASLEEP, &meeting, 3, |program| sleeps(program, &mine))
        }
    })
}
#[test]
fn the_last_writer_goes_as_the_readers_fall_asleep() {
    alone(
        "pipe::tests::the_last_writer_goes_as_the_readers_fall_asleep",
        || {
            as_they_fall_asleep(
                1,
                |_, _| (),
                |program, reading| assert_eq!(program.read(reading, 9, WAITS), Ok(vec![])),
            )
        },
    )
}
/// One of them is in the middle of a long write, so it hears how much has gone.
#[test]
fn the_last_reader_goes_as_the_writers_fall_asleep() {
    alone(
        "pipe::tests::the_last_reader_goes_as_the_writers_fall_asleep",
        || {
            as_they_fall_asleep(
                0,
                |program, [_, writing]| {
                    program.write(writing, &[b'-'; FULL - PAGE], WAITS);
                },
                |program, writing| {
                    // Only one of the two finds the page that is free.
                    let said = program.write(writing, &[b'a'; 2 * PAGE], WAITS);
                    static FIRST: HostMutex<Vec<Said>> = HostMutex::new(vec![]);
                    let mut both = FIRST.lock().unwrap();
                    both.push(said);
                    if both.len() == 2 {
                        both.sort_by_key(|said| matches!(said, No(_)));
                        assert_eq!(*both, [Bytes(PAGE), No(Errno::EPIPE)])
                    }
                },
            )
        },
    )
}

/// A fork copies both ends. The parent closes its writing end, and reads until the end. That comes only when the child
/// has ended too, although it never closes anything, and although it has a reading end as well.
#[test]
fn the_last_writer_ends_in_a_child() {
    alone("pipe::tests::the_last_writer_ends_in_a_child", || {
        let (childs, meeting) = (HostMutex::new(None), Barrier::new());
        on(2, |program| {
            if program.cpu == 0 {
                let parent = Files::new();
                let numbers = Numbers {
                    from: Fd::STDIN,
                    below: Limit(1024),
                };
                let [reading, writing] = program.pipe().map(|file| {
                    let fd = parent.open(program.at, file, numbers, CloseOnExec(false));
                    fd.unwrap()
                });
                let mut copying =
                    Copying::new_with_until(&parent, program.at, program.me, Until::default())
                        .unwrap()
                        .unwrap();
                let child = copying.goes_on(program.at).unwrap().expect("a small table");
                *childs.lock().unwrap() = Some((child, writing));
                parent.close(program.at, writing).unwrap();
                program.drain();
                let reading = parent.get(program.at, reading).unwrap();
                assert_eq!(
                    program.looks(&reading),
                    PollEvents::NONE,
                    "the child still has it"
                );
                let reads = |program: &mut Program| program.read(&reading, 99, WAITS);
                let heard = program.stops_at(ASLEEP, &meeting, 2, reads);
                assert_eq!(heard.as_deref(), Ok(&b"last words"[..]));
                let heard = program.read(&reading, 99, WAITS);
                assert_eq!(heard, Ok(vec![]), "the child has ended");
                drop(parent.close_all(program.at))
            } else {
                program.come(&meeting, 2);
                let (child, writing) = childs.lock().unwrap().take().unwrap();
                let writing = child.get(program.at, writing).unwrap();
                assert_eq!(program.write(&writing, b"last words", WAITS), Bytes(10));
                drop(writing);
                drop(child.close_all(program.at));
                program.drain();
                program.come(&meeting, 2)
            }
        })
    })
}

/// Looks random, and is the same in each run. What differs is how the CPUs meet.
struct Dice(u64);
impl Dice {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as usize
    }
}
/// Three CPUs write at once, and the last one reads until the end, in pieces of any size.
fn three_write(writes: impl Fn(&mut Program, &File) + Sync, look: impl Fn(Vec<u8>) + Sync) {
    let (shared, meeting) = (Shared::default(), Barrier::new());
    on(4, |program| {
        if program.cpu == 3 {
            let [reading, writing] = program.pipe();
            shared.put(&[reading.clone(), writing.clone()]);
            drop(writing);
            program.come(&meeting, 4);
            program.come(&meeting, 4);
            shared.forget();
            program.drain();
            let (mut all, mut dice) = (vec![], Dice(9));
            loop {
                let most = 1 + dice.below(if cfg!(miri) { 200 } else { 3 * PAGE });
                let some = program.read(&reading, most, WAITS).unwrap();
                // As at the end of a call. Until then its frames are nobody's.
                program.drain();
                if some.is_empty() {
                    break;
                }
                all.extend(some)
            }
            look(all)
        } else {
            program.come(&meeting, 4);
            let writing = shared.writing();
            program.come(&meeting, 4);
            writes(program, &writing)
        }
    })
}
/// Each says who wrote it, which one it is, and how long. So one that was split, or lost, or came too early shows.
#[test]
fn small_writes_stay_whole() {
    const EACH: usize = if cfg!(miri) { 10 } else { 3000 };
    alone("pipe::tests::small_writes_stay_whole", || {
        three_write(
            |program, writing| {
                let who = program.cpu as u8 + 1;
                let mut dice = Dice(who.into());
                for n in 0..EACH {
                    let len = 5 + match dice.below(3) {
                        0 if !cfg!(miri) => dice.below(PAGE - 4),
                        _ => dice.below(100),
                    };
                    let mut line = vec![who; len];
                    line[1..3].copy_from_slice(&[n as u8, (n >> 8) as u8]);
                    line[3..5].copy_from_slice(&[len as u8, (len >> 8) as u8]);
                    assert_eq!(program.write(writing, &line, WAITS), Bytes(len));
                    program.drain()
                }
            },
            |all| {
                let (mut rest, mut next) = (&all[..], [0usize; 3]);
                while let [who @ 1..=3, n, n_high, len, len_high, ..] = *rest {
                    let two = |low: u8, high: u8| usize::from(low) | usize::from(high) << 8;
                    let (line, more) = rest.split_at(two(len, len_high));
                    let other = line[5..].iter().find(|&&byte| byte != who);
                    assert_eq!(other, None, "a line that isn't whole");
                    let next = &mut next[usize::from(who) - 1];
                    assert_eq!(two(n, n_high), *next, "the lines of one writer");
                    *next += 1;
                    rest = more
                }
                assert!(rest.is_empty(), "a line that isn't whole");
                assert_eq!(next, [EACH; 3])
            },
        )
    })
}
/// Each page is of one writer, and each writer's pages are in its order.
#[test]
fn long_writes_mix_in_whole_pages() {
    const EACH: usize = if cfg!(miri) { 2 } else { 50 };
    const LONG: usize = 20;
    alone("pipe::tests::long_writes_mix_in_whole_pages", || {
        three_write(
            |program, writing| {
                for n in 0..EACH {
                    let mut all = vec![program.cpu as u8; LONG * PAGE];
                    for (page, bytes) in all.chunks_mut(PAGE).enumerate() {
                        let n = n * LONG + page;
                        bytes[1..3].copy_from_slice(&[n as u8, (n >> 8) as u8])
                    }
                    assert_eq!(program.write(writing, &all, WAITS), Bytes(all.len()));
                    program.drain()
                }
            },
            |all| {
                let mut next = [0; 3];
                for page in all.chunks(PAGE) {
                    let who = page[0];
                    assert!(page[3..].iter().all(|&byte| byte == who), "a mixed page");
                    let next = &mut next[usize::from(who)];
                    let n = usize::from(page[1]) | usize::from(page[2]) << 8;
                    assert_eq!(n, *next, "the pages of one writer");
                    *next += 1
                }
                assert_eq!(next, [EACH * LONG; 3])
            },
        )
    })
}
