//! Bytes between a file and a pipe. What programs hear of it is in the records of `filetopipe`. Here it's what the core has to keep by itself: no byte is lost,
//! none comes twice, and nobody waits for more than it has to.
//!
//! Where two CPUs meet, the second one acts in the middle of the first one's call. So each meeting happens in every run.
use super::{
    Cx, Node, Through, in_the_kernel,
    memory::{NO_LIMIT, grows_for},
    shelf::{self, IS_DAMAGED_FROM, WHILE_READ},
};
use carrick_arch::{CpuId, PAGE, Pages};
use carrick_files::{
    Asker, ChangeEnd, CopyEnd, FileEnd, Gives, Limits, NewTimes, Origin, Part, Piped, PipedEnd,
    Waits, WallTime, WriteAt, WriteEnd, WriteTo,
};
use carrick_kernel::{
    lookout,
    pipe::{Awaits, Counts, End, Pipe, Pipes, Reader, Seen, Untold, Writer},
};
use carrick_ladder::{
    alone::alone,
    fake_cpu::{Fake, FakeCpu, Setup},
    one_each::{Place, own_errands},
};
use carrick_mem::{AccessError, Ref, Tally};
use carrick_sync::{
    A_PORTION, Alert, Alerts, At, Current, Drain, ObjectL, StreamL, Until, Watch, WatchSet,
    Watched, wait_any_of,
};
use carrick_wire::Racy;
use std::{
    iter,
    pin::Pin,
    sync::{
        Barrier, LazyLock, Mutex,
        atomic::{
            AtomicBool, AtomicUsize,
            Ordering::{Relaxed, SeqCst},
        },
    },
    thread,
};

/// The other side may take as long as it likes.
const WAITS: Option<Until> = Some(Until {
    deadline: None,
    accept: Alerts::NONE,
});
const MUSTNT: Option<Until> = None;
/// For the pipe. No file here takes its time.
fn waits(pipe: Option<Until>) -> Waits {
    let file = Until::default();
    Waits { pipe, file }
}
const OLD: WallTime = WallTime(3);
const NEW: WallTime = WallTime(4);

fn text(len: usize) -> Vec<u8> {
    (0..len).map(|n| (n % 251) as u8 + 1).collect()
}
/// Bytes of the kernel's own.
struct Own<'a>(&'a [u8]);
impl Gives<Fake> for Own<'_> {
    fn left(&self) -> usize {
        self.0.len()
    }
    fn gives(
        &mut self,
        _: &mut At<'_, StreamL>,
        _: &Current<'_, Fake>,
        to: &Racy<'_>,
    ) -> Result<(), AccessError> {
        let (some, rest) = self.0.split_at(to.len());
        to.copy_from(some);
        self.0 = rest;
        Ok(())
    }
}
struct Ends {
    reader: Reader<Fake>,
    writer: Writer<Fake>,
    by: Ref<Tally<Fake>>,
}
fn times_of(time: WallTime) -> NewTimes {
    NewTimes {
        written: Some(time),
        ..NewTimes::default()
    }
}
static PIPES: LazyLock<Pipes<Fake>> = LazyLock::new(Pipes::default);
impl Cx<'_, '_, '_> {
    fn pipe(&mut self, pages: usize) -> Ends {
        let by = Tally::new(self.at).expect("there is memory");
        let ends = PIPES.open(self.at, Pages(pages), &by);
        let (reader, writer) = ends.expect("there is memory");
        Ends { reader, writer, by }
    }
    fn fills(&mut self, file: &Node, text: &[u8]) {
        let to = WriteTo {
            at: WriteAt::Place(0),
            most: u64::MAX,
            times: &|| times_of(OLD),
        };
        let by = &Asker::nobody(self.me);
        let done = file.write(self.at, by, to, &mut Own(text), Until::default());
        assert_eq!(done.expect("there is room").count, text.len())
    }
    /// From a place in the file.
    fn fills_the_pipe(
        &mut self,
        (file, at): (&Node, u64),
        len: usize,
        pipe: &Ends,
        until: Option<Until>,
    ) -> Piped {
        let by = &Asker::nobody(self.me);
        let from = Part {
            of: Origin::File(file),
            at,
            len,
        };
        Node::goes_into(from, self.at, by, &pipe.writer, waits(until))
    }
    fn out_of_it(
        &mut self,
        (pipe, most): (&Ends, usize),
        file: &Node,
        at: WriteAt,
        until: Option<Until>,
    ) -> Piped {
        let to = WriteTo {
            at,
            most: u64::MAX,
            times: &|| times_of(NEW),
        };
        let by = &Asker::nobody(self.me);
        file.takes_from(self.at, by, to, (&pipe.reader, most), waits(until))
    }
    /// The next bytes, if there are so many.
    fn reads(&mut self, pipe: &Ends, most: usize) -> Vec<u8> {
        let mut rest = Untold::default();
        let got = pipe.reader.lends(self.at, self.me, &mut rest, |lent, _| {
            let mut got = vec![0; most.min(lent.bytes())];
            assert_eq!(lent.gives(&Racy::of(&mut got)), got.len());
            got
        });
        pipe.reader.tells(self.at, rest);
        got.expect("nobody ends it")
    }
    /// Pages that a writer hands over, each with one byte.
    fn writes_pages(&mut self, pipe: &Ends, bytes: &[u8]) {
        let mut hand = pipe.writer.hand();
        for byte in bytes {
            let fill = |_: &mut At<'_, _>, to: &Racy<'_>| {
                to.copy_from(&[*byte]);
                Ok::<_, carrick_mem::TakeError>(1)
            };
            hand.fills(self.at, 1, fill).expect("there is memory");
        }
        let taken = pipe.writer.takes(self.at, self.me, &mut hand, MUSTNT);
        assert_eq!(taken.expect("there is room").bytes, bytes.len())
    }
    fn holds_bytes(&mut self, file: &Node, want: &[u8]) {
        let got = self.look_at(file, 0, want.len() + 9);
        assert!(got.expect("it isn't damaged") == want, "the file's bytes")
    }
}
#[track_caller]
fn went(what: &Piped, bytes: usize) {
    let done = matches!(what.end, PipedEnd::Done);
    assert!(done && what.bytes == bytes, "{bytes} bytes: {what:?}")
}
#[track_caller]
fn has_to_wait(what: &Piped) {
    let waits = matches!(what.end, PipedEnd::Pipe(End::WouldWait));
    assert!(waits && what.bytes == 0, "nothing went: {what:?}")
}

/// As much as there is room for, and then it mustn't wait or there is nothing more. Linux says the same: `filetopipe`.
#[test]
fn a_file_goes_into_a_pipe() {
    in_the_kernel("piped::a_file_goes_into_a_pipe", |cx| {
        const FULL: usize = 16 * PAGE;
        const LONG: usize = 100_000;
        let text = text(LONG);
        let root = cx.tree();
        let file = cx.file(&root, "file");
        cx.fills(&file, &text);
        let pipe = cx.pipe(16);
        // It may wait, and doesn't, because something has gone in.
        went(&cx.fills_the_pipe((&file, 0), LONG, &pipe, WAITS), FULL);
        assert_eq!(pipe.by.held(), Pages(16), "the pipe's pages");
        has_to_wait(&cx.fills_the_pipe((&file, 0), 1, &pipe, MUSTNT));
        has_to_wait(&cx.fills_the_pipe((&file, LONG as u64), 1, &pipe, MUSTNT));
        assert!(cx.reads(&pipe, LONG) == text[..FULL], "what is in the pipe");

        // Each page of it is a part of one of the file's.
        let first = PAGE - 100;
        let most = FULL - 100;
        went(&cx.fills_the_pipe((&file, 100), LONG, &pipe, MUSTNT), most);
        assert!(cx.reads(&pipe, first) == text[100..PAGE], "the first page");
        assert!(
            cx.reads(&pipe, LONG) == text[PAGE..FULL],
            "and all the others"
        );
        // To the end of the file, and behind it.
        let last = LONG as u64 - 5;
        went(&cx.fills_the_pipe((&file, last), 99, &pipe, MUSTNT), 5);
        went(
            &cx.fills_the_pipe((&file, LONG as u64), 99, &pipe, MUSTNT),
            0,
        );
        assert!(cx.reads(&pipe, 99) == text[LONG - 5..], "the end");
        let folder = cx.fills_the_pipe((&root, 0), 9, &pipe, MUSTNT);
        let is_none = matches!(
            folder.end,
            PipedEnd::File(CopyEnd::Source(FileEnd::OtherKind))
        );
        assert!(is_none, "a folder has no bytes: {folder:?}");

        pipe.reader.close(&mut cx.at.lend::<Drain>());
        for at in [0, LONG as u64] {
            let gone = cx.fills_the_pipe((&file, at), 9, &pipe, WAITS);
            let hears = matches!(gone.end, PipedEnd::Pipe(End::NobodyReads));
            assert!(hears && gone.bytes == 0, "nobody reads: {gone:?}")
        }
        pipe.writer.close(&mut cx.at.lend::<Drain>());
        assert_eq!(pipe.by.held(), Pages(0), "pages stayed behind")
    })
}

/// Bytes leave the pipe only once the file has them, and only what goes in gives a file its new time.
#[test]
fn a_pipe_goes_into_a_file() {
    in_the_kernel("piped::a_pipe_goes_into_a_file", |cx| {
        let (by, limits) = (
            Tally::new(cx.at).expect("there is memory"),
            Limits {
                bytes: Some(3 * PAGE as u64),
                ..NO_LIMIT
            },
        );
        let root = grows_for(cx, by, limits).expect("there is memory");
        let (from, to) = (cx.file(&root, "from"), cx.file(&root, "to"));
        let text = text(PAGE + 5);
        cx.fills(&from, &text);
        cx.fills(&to, b"");
        cx.fills(&to, b"old");
        let pipe = cx.pipe(4);
        has_to_wait(&cx.out_of_it((&pipe, 9), &to, WriteAt::End, MUSTNT));
        // Whoever wants nothing waits for nothing.
        went(&cx.out_of_it((&pipe, 0), &to, WriteAt::End, WAITS), 0);
        assert_eq!(cx.when_written(&to), OLD, "nothing came");

        went(
            &cx.fills_the_pipe((&from, 0), 2 * PAGE, &pipe, MUSTNT),
            PAGE + 5,
        );
        // Less than a page, and from one page of the pipe into two of the file.
        went(&cx.out_of_it((&pipe, 7), &to, WriteAt::End, MUSTNT), 7);
        assert_eq!(cx.when_written(&to), NEW, "the time after seven bytes");
        cx.holds_bytes(&to, &[b"old", &text[..7]].concat());
        // All that is there goes into the file's one page. For more the tree has no room.
        let fits = PAGE - 10;
        went(
            &cx.out_of_it((&pipe, usize::MAX), &to, WriteAt::End, MUSTNT),
            fits,
        );
        let full = cx.out_of_it((&pipe, usize::MAX), &to, WriteAt::End, MUSTNT);
        let no_room = matches!(
            full.end,
            PipedEnd::File(CopyEnd::Target(WriteEnd::Change(ChangeEnd::NoRoom)))
        );
        assert!(no_room && full.bytes == 0, "the tree is full: {full:?}");
        assert!(
            cx.reads(&pipe, PAGE) == text[7 + fits..],
            "what the file didn't take"
        );

        pipe.writer.close(&mut cx.at.lend::<Drain>());
        went(&cx.out_of_it((&pipe, 9), &to, WriteAt::End, WAITS), 0);
        pipe.reader.close(&mut cx.at.lend::<Drain>())
    })
}

/// A pipe with a name that nobody has opened to write yet. A `read` there is over at once, and so is this.
#[test]
fn nobody_writes_yet() {
    in_the_kernel("piped::nobody_writes_yet", |cx| {
        let root = cx.tree();
        let file = cx.file(&root, "file");
        let by = Tally::new(cx.at).expect("there is memory");
        let pipe = PIPES.with_a_name(cx.at, Pages(1), &by);
        let pipe = pipe.expect("there is memory");
        let reader = Pipe::reads(&pipe, cx.at);
        let writer = Pipe::writes(&pipe, cx.at);
        writer.close(&mut cx.at.lend::<Drain>());
        let late = Pipe::reads(&pipe, cx.at);
        for (who, reader) in [("somebody has written", reader), ("nobody has yet", late)] {
            let to = WriteTo {
                at: WriteAt::End,
                most: u64::MAX,
                times: &NewTimes::default,
            };
            let by = &Asker::nobody(cx.me);
            let done = file.takes_from(cx.at, by, to, (&reader, 9), waits(WAITS));
            let is_over = matches!(done.end, PipedEnd::Done);
            assert!(done.bytes == 0 && is_over, "{who}: {done:?}");
            reader.close(&mut cx.at.lend::<Drain>())
        }
    })
}

/// What both CPUs have.
static PIPE: Mutex<Option<&'static Ends>> = Mutex::new(None);
static MEET: Barrier = Barrier::new(2);
fn on_two(name: &str, test: impl Fn(&mut Cx<'_, '_, '_>, CpuId) + Sync) {
    alone(name, || {
        let setup = Setup {
            cpus: 2,
            ram: 32 << 20,
            drain: own_errands,
        };
        Fake::run(setup, |cpu, at, me| {
            test(
                &mut Cx {
                    at,
                    me,
                    through: Through::Nothing,
                },
                cpu,
            )
        });
    })
}
fn first_makes(cx: &mut Cx<'_, '_, '_>, cpu: CpuId, pages: usize) -> &'static Ends {
    if cpu.0 == 0 {
        *PIPE.lock().expect("nobody panics") = Some(Box::leak(Box::new(cx.pipe(pages))));
    }
    MEET.wait();
    PIPE.lock().expect("nobody panics").expect("a pipe")
}

/// There was room for two pages as somebody began to read them from a file, and then another writer is faster. Its pages are still its own, they count, and no
/// byte is lost or comes twice.
#[test]
fn somebody_is_faster_than_a_files_pages() {
    /// How many pages are read already, and who waits for that.
    static READS: AtomicUsize = AtomicUsize::new(0);
    const NAME: &str = "piped::somebody_is_faster_than_a_files_pages";
    on_two(NAME, |cx, cpu| {
        let pipe = first_makes(cx, cpu, 2);
        let text = text(2 * PAGE + 5);
        if cpu.0 == 0 {
            let root = shelf::new_shelf(cx.at, 9110);
            let file = shelf::new_file(cx, &root, b"file");
            cx.fills(&file, &text);
            *WHILE_READ.lock().expect("nobody panics") = Some(|| {
                if READS.fetch_add(1, SeqCst) % 2 == 1 {
                    MEET.wait();
                    MEET.wait();
                }
            });
            // It mustn't wait. So nothing went, and a file's position stays.
            has_to_wait(&cx.fills_the_pipe((&file, 0), text.len(), pipe, MUSTNT));
            assert_eq!(pipe.by.held(), Pages(2), "its pages have gone back");
            MEET.wait();
            MEET.wait();
            // It may, and sleeps with its pages.
            let mut slept = false;
            let sleeps = || {
                slept = true;
                MEET.wait();
            };
            let done = Fake::during(Place::FallsAsleep, sleeps, || {
                cx.fills_the_pipe((&file, 0), text.len(), pipe, WAITS)
            });
            assert!(slept, "the pipe was full");
            *WHILE_READ.lock().expect("nobody panics") = None;
            went(&done, 2 * PAGE);
            assert!(
                cx.reads(pipe, 3 * PAGE) == text[..2 * PAGE],
                "the file's pages"
            );
            pipe.reader.close(&mut cx.at.lend::<Drain>());
            pipe.writer.close(&mut cx.at.lend::<Drain>())
        } else {
            for round in 0..2 {
                MEET.wait();
                assert_eq!(pipe.by.held(), Pages(1), "a page in somebody's hand counts");
                cx.writes_pages(pipe, b"xy");
                MEET.wait();
                // The other one has heard that there is no room, or sleeps.
                MEET.wait();
                assert_eq!(cx.reads(pipe, 9), b"xy");
                if round == 0 {
                    MEET.wait();
                }
            }
        }
    })
}

/// Somebody is in the middle of a long write to a file. Whoever wants to put a pipe's bytes there and mustn't wait hears at once that there are none.
#[test]
fn an_empty_pipe_is_seen_without_the_file() {
    static FILE: Mutex<Option<Node>> = Mutex::new(None);
    static IS_OVER: AtomicBool = AtomicBool::new(false);
    /// Goes on once the other CPU has its answer, or sleeps.
    struct Long;
    static LEFT: AtomicUsize = AtomicUsize::new(1);
    impl Gives<Fake> for Long {
        fn left(&self) -> usize {
            LEFT.load(Relaxed)
        }
        fn gives(
            &mut self,
            _: &mut At<'_, StreamL>,
            _: &Current<'_, Fake>,
            to: &Racy<'_>,
        ) -> Result<(), AccessError> {
            MEET.wait();
            while !IS_OVER.load(SeqCst) && !FakeCpu::sleeps_on(CpuId(1)) {
                thread::yield_now()
            }
            let waits = !IS_OVER.load(SeqCst);
            assert!(!waits, "it waits for somebody's write to the file");
            to.copy_from(b"a");
            LEFT.store(0, Relaxed);
            Ok(())
        }
    }
    on_two(
        "piped::an_empty_pipe_is_seen_without_the_file",
        |cx, cpu| {
            let pipe = first_makes(cx, cpu, 2);
            if cpu.0 == 0 {
                let root = cx.tree();
                let file = cx.file(&root, "file");
                *FILE.lock().expect("nobody panics") = Some(file.clone());
                let to = WriteTo {
                    at: WriteAt::End,
                    most: u64::MAX,
                    times: &NewTimes::default,
                };
                let by = &Asker::nobody(cx.me);
                let done = file.write(cx.at, by, to, &mut Long, Until::default());
                assert_eq!(done.expect("there is room").count, 1);
                MEET.wait();
            } else {
                MEET.wait();
                let file = FILE.lock().expect("nobody panics").take();
                let file = file.expect("the other one has made it");
                has_to_wait(&cx.out_of_it((pipe, 9), &file, WriteAt::End, MUSTNT));
                IS_OVER.store(true, SeqCst);
                drop(file);
                MEET.wait();
                pipe.reader.close(&mut cx.at.lend::<Drain>());
                pipe.writer.close(&mut cx.at.lend::<Drain>())
            }
        },
    )
}

/// Somebody sleeps at an empty pipe until bytes come for its file, and then until nobody writes any more.
#[test]
fn whoever_sleeps_at_a_pipe_gets_its_bytes() {
    on_two(
        "piped::whoever_sleeps_at_a_pipe_gets_its_bytes",
        |cx, cpu| {
            let pipe = first_makes(cx, cpu, 2);
            if cpu.0 == 0 {
                let root = cx.tree();
                let file = cx.file(&root, "file");
                for bytes in [2, 0] {
                    let mut slept = false;
                    let sleeps = || {
                        slept = true;
                        MEET.wait();
                    };
                    let done = Fake::during(Place::FallsAsleep, sleeps, || {
                        cx.out_of_it((pipe, 9), &file, WriteAt::End, WAITS)
                    });
                    assert!(slept, "the pipe was empty");
                    went(&done, bytes);
                }
                cx.holds_bytes(&file, b"xy");
                pipe.reader.close(&mut cx.at.lend::<Drain>())
            } else {
                MEET.wait();
                cx.writes_pages(pipe, b"xy");
                MEET.wait();
                pipe.writer.close(&mut cx.at.lend::<Drain>())
            }
        },
    )
}

/// Each page is news for whoever watches, also if there were bytes before.
#[test]
fn a_files_page_is_news() {
    in_the_kernel("piped::a_files_page_is_news", |cx| {
        let root = cx.tree();
        let file = cx.file(&root, "file");
        cx.fills(&file, b"ab");
        let pipe = cx.pipe(4);
        for what in ["the first page is news", "the second page is news too"] {
            let before = pipe.reader.look(cx.at).news;
            went(&cx.fills_the_pipe((&file, 0), 2, &pipe, MUSTNT), 2);
            assert_ne!(pipe.reader.look(cx.at).news, before, "{what}")
        }
        pipe.reader.close(&mut cx.at.lend::<Drain>());
        pipe.writer.close(&mut cx.at.lend::<Drain>())
    })
}

/// A file's second page can't be read. The first one goes in, and the next call hears why there is no more.
#[test]
fn a_bad_page_comes_after_a_good_one() {
    in_the_kernel("piped::a_bad_page_comes_after_a_good_one", |cx| {
        let root = shelf::new_shelf(cx.at, 9111);
        let file = shelf::new_file(cx, &root, b"file");
        let text = text(2 * PAGE);
        cx.fills(&file, &text);
        IS_DAMAGED_FROM.store(PAGE as u64, Relaxed);
        let pipe = cx.pipe(4);
        went(&cx.fills_the_pipe((&file, 0), 9 * PAGE, &pipe, WAITS), PAGE);
        let bad = cx.fills_the_pipe((&file, PAGE as u64), PAGE, &pipe, WAITS);
        let hears = matches!(bad.end, PipedEnd::File(CopyEnd::Source(FileEnd::Damaged)));
        assert!(hears && bad.bytes == 0, "the second page is bad: {bad:?}");
        assert!(cx.reads(&pipe, 2 * PAGE) == text[..PAGE], "the first page");
        pipe.reader.close(&mut cx.at.lend::<Drain>());
        pipe.writer.close(&mut cx.at.lend::<Drain>());
        assert_eq!(pipe.by.held(), Pages(0), "pages stayed behind")
    })
}

/// However much room there is, a call comes back after as much as the largest pipe of Linux holds.
#[test]
fn a_call_takes_no_more_than_the_largest_pipe() {
    const NAME: &str = "piped::a_call_takes_no_more_than_the_largest_pipe";
    in_the_kernel(NAME, |cx| {
        const MOST: usize = 256 * PAGE;
        let root = cx.tree();
        let file = cx.file(&root, "file");
        cx.fills(&file, &text(MOST + 5));
        let pipe = cx.pipe(300);
        went(
            &cx.fills_the_pipe((&file, 0), usize::MAX, &pipe, WAITS),
            MOST,
        );
        pipe.reader.close(&mut cx.at.lend::<Drain>());
        pipe.writer.close(&mut cx.at.lend::<Drain>())
    })
}

/// Somebody wants a pipe's bytes for a file, and a signal is there. It doesn't go to sleep, and nothing has gone.
#[test]
fn a_signal_ends_a_sleep_at_a_pipe() {
    in_the_kernel("piped::a_signal_ends_a_sleep_at_a_pipe", |cx| {
        const SIGNAL: Alert = Alert::new(3);
        let root = cx.tree();
        let file = cx.file(&root, "file");
        let pipe = cx.pipe(1);
        cx.me.word().post(cx.at, SIGNAL);
        let until = Some(Until {
            deadline: None,
            accept: Alerts::NONE.with(SIGNAL),
        });
        let sleeps = || panic!("it sleeps, and a signal is there");
        let done = Fake::during(Place::FallsAsleep, sleeps, || {
            cx.out_of_it((&pipe, 9), &file, WriteAt::End, until)
        });
        let PipedEnd::Pipe(End::Ended(why)) = &done.end else {
            panic!("a signal ends it: {done:?}")
        };
        assert!(format!("{why:?}").contains("Attention"), "{done:?}");
        assert_eq!(done.bytes, 0);
        pipe.reader.close(&mut cx.at.lend::<Drain>());
        pipe.writer.close(&mut cx.at.lend::<Drain>())
    })
}

/// Somebody has seen a pipe's bytes, and waits for the file's turn. Meanwhile a reader takes them. That isn't the end of the pipe.
#[test]
fn a_reader_is_faster_than_the_files_turn() {
    static FILE: Mutex<Option<Node>> = Mutex::new(None);
    /// Somebody's write, which has the file's turn until the other CPU is in line for it.
    struct Before(&'static [u8]);
    impl Gives<Fake> for Before {
        fn left(&self) -> usize {
            self.0.len()
        }
        fn gives(
            &mut self,
            _: &mut At<'_, StreamL>,
            _: &Current<'_, Fake>,
            to: &Racy<'_>,
        ) -> Result<(), AccessError> {
            MEET.wait();
            MEET.wait();
            to.copy_from(self.0);
            self.0 = &[];
            Ok(())
        }
    }
    const NAME: &str = "piped::a_reader_is_faster_than_the_files_turn";
    on_two(NAME, |cx, cpu| {
        let pipe = first_makes(cx, cpu, 2);
        if cpu.0 == 0 {
            MEET.wait();
            let file = FILE.lock().expect("nobody panics").take();
            let file = file.expect("the other one has made it");
            let mut slept = false;
            let sleeps = || {
                slept = true;
                MEET.wait();
                // The other one leaves the turn, and reads.
                MEET.wait();
            };
            let done = Fake::during(Place::FallsAsleep, sleeps, || {
                cx.out_of_it((pipe, 9), &file, WriteAt::End, MUSTNT)
            });
            assert!(slept, "somebody else had the file's turn");
            has_to_wait(&done);
            cx.holds_bytes(&file, b"a");
            pipe.reader.close(&mut cx.at.lend::<Drain>());
            pipe.writer.close(&mut cx.at.lend::<Drain>())
        } else {
            cx.writes_pages(pipe, b"xy");
            let root = cx.tree();
            let file = cx.file(&root, "file");
            *FILE.lock().expect("nobody panics") = Some(file.clone());
            let to = WriteTo {
                at: WriteAt::End,
                most: u64::MAX,
                times: &NewTimes::default,
            };
            let by = &Asker::nobody(cx.me);
            let done = file.write(cx.at, by, to, &mut Before(b"a"), Until::default());
            assert_eq!(done.expect("there is room").count, 1);
            assert_eq!(cx.reads(pipe, 9), b"xy");
            MEET.wait();
        }
    })
}

/// The last reader goes while somebody fills pages from a file. They go nowhere, and nobody hears that they did.
#[test]
fn the_last_reader_goes_while_pages_are_filled() {
    const NAME: &str = "piped::the_last_reader_goes_while_pages_are_filled";
    on_two(NAME, |cx, cpu| {
        let pipe = first_makes(cx, cpu, 2);
        if cpu.0 == 0 {
            let root = shelf::new_shelf(cx.at, 9112);
            let file = shelf::new_file(cx, &root, b"file");
            cx.fills(&file, b"ab");
            *WHILE_READ.lock().expect("nobody panics") = Some(|| {
                MEET.wait();
                MEET.wait();
            });
            let gone = cx.fills_the_pipe((&file, 0), 2, pipe, WAITS);
            let hears = matches!(gone.end, PipedEnd::Pipe(End::NobodyReads));
            assert!(hears && gone.bytes == 0, "nobody reads any more: {gone:?}");
            pipe.writer.close(&mut cx.at.lend::<Drain>());
            assert_eq!(pipe.by.held(), Pages(0), "pages stayed behind")
        } else {
            MEET.wait();
            pipe.reader.close(&mut cx.at.lend::<Drain>());
            MEET.wait();
        }
    })
}

/// There was room for two pages, and another writer takes one of the two. So one page of the file goes in, and the call says so at once, also if it may wait.
#[test]
fn one_page_of_two_goes_in() {
    static READS: AtomicUsize = AtomicUsize::new(0);
    static IS_OVER: AtomicBool = AtomicBool::new(false);
    on_two("piped::one_page_of_two_goes_in", |cx, cpu| {
        let pipe = first_makes(cx, cpu, 2);
        let text = text(2 * PAGE);
        if cpu.0 == 0 {
            let root = shelf::new_shelf(cx.at, 9113);
            let file = shelf::new_file(cx, &root, b"file");
            cx.fills(&file, &text);
            *WHILE_READ.lock().expect("nobody panics") = Some(|| {
                if READS.fetch_add(1, SeqCst) == 1 {
                    MEET.wait();
                    MEET.wait();
                }
            });
            went(&cx.fills_the_pipe((&file, 0), 2 * PAGE, pipe, WAITS), PAGE);
            IS_OVER.store(true, SeqCst);
            assert_eq!(pipe.by.held(), Pages(2), "the other page has gone back");
            let mut want = b"x".to_vec();
            want.extend(&text[..PAGE]);
            assert!(cx.reads(pipe, 3 * PAGE) == want, "both pages");
            pipe.reader.close(&mut cx.at.lend::<Drain>());
            pipe.writer.close(&mut cx.at.lend::<Drain>())
        } else {
            MEET.wait();
            cx.writes_pages(pipe, b"x");
            MEET.wait();
            while !IS_OVER.load(SeqCst) && !FakeCpu::sleeps_on(CpuId(0)) {
                thread::yield_now()
            }
            let waits = !IS_OVER.load(SeqCst);
            assert!(!waits, "it waits, and a page has gone in")
        }
    })
}

/// So many lines of one `poll`, all for the same pipe.
struct Lines<'a>(Pin<Box<[Watch<'a, Seen, ObjectL, Fake>]>>);
impl WatchSet<Fake> for Lines<'_> {
    fn nth(&self, n: usize) -> Option<Pin<&dyn Watched<Fake>>> {
        let one = self.0.as_ref().get_ref().get(n)?;
        // SAFETY: the box is pinned, and so is each one in it.
        Some(unsafe { Pin::new_unchecked(one) })
    }
}
/// A pipe is full, somebody waits for room there with 1,000 lines, and a file takes the bytes. Whoever moves them looks at all the lines, a portion in each hold:
/// 15 holds more than while nobody waits.
#[test]
fn all_who_watch_hear_of_the_room() {
    static FILE: Mutex<Option<Node>> = Mutex::new(None);
    on_two("piped::all_who_watch_hear_of_the_room", |cx, cpu| {
        let pipe = first_makes(cx, cpu, 1);
        if cpu.0 == 0 {
            let root = cx.tree();
            *FILE.lock().expect("nobody panics") = Some(cx.file(&root, "file"));
        }
        MEET.wait();
        let file = FILE.lock().expect("nobody panics").clone();
        let file = file.expect("the first one has made it");
        // The pipe's page goes back at the first pause, and only a long list has one. So the errands count each time.
        let moves = |cx: &mut Cx<'_, '_, '_>| {
            own_errands(&mut cx.at.lend());
            let (done, holds) = Fake::holds_of(|| {
                let done = cx.out_of_it((pipe, 9), &file, WriteAt::Place(0), MUSTNT);
                own_errands(&mut cx.at.lend());
                done
            });
            went(&done, 1);
            holds
        };
        let mut alone = 0;
        if cpu.0 == 1 {
            // The first time the file gets its page.
            for _ in 0..2 {
                cx.writes_pages(pipe, b"x");
                alone = moves(cx)
            }
        }
        for (lines, more) in [(A_PORTION, 0), (1_000, 15)] {
            if cpu.0 == 1 {
                cx.writes_pages(pipe, b"x");
                MEET.wait();
                MEET.wait();
                let holds = moves(cx);
                MEET.wait();
                assert_eq!(holds, alone + more, "holds with {lines} lines");
            } else {
                MEET.wait();
                let awaits = Awaits::new(Counts::All, lookout::Awaits::Something);
                let one = || pipe.writer.watch(cx.me, awaits);
                let all = Lines(Box::into_pin(iter::repeat_with(one).take(lines).collect()));
                // It stands in all the queues until the file has the byte.
                let stays = || {
                    MEET.wait();
                    MEET.wait();
                };
                let forever = WAITS.expect("it may wait");
                let won = Fake::during(Place::FallsAsleep, stays, || {
                    wait_any_of(cx.at, cx.me, &all, forever)
                });
                assert!(won.is_ok(), "one of them has heard")
            }
            MEET.wait();
        }
        if cpu.0 == 0 {
            FILE.lock().expect("nobody panics").take();
        }
        drop(file);
        MEET.wait();
        if cpu.0 == 1 {
            pipe.reader.close(&mut cx.at.lend::<Drain>());
            pipe.writer.close(&mut cx.at.lend::<Drain>())
        }
    })
}
