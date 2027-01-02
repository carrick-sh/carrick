//! The core's pipe on the fake CPU, without any personality. Linux's own tests of its pipes show what a program of Linux hears. Here are the
//! rules that the core has to keep by itself (#5219).
//!
//! Where two CPUs meet, the second one acts at a certain place in the first one's call. So each meeting happens in every run.
use carrick_arch::{OwnerCount, PAGE, Pages};
use carrick_kernel::{
    StreamEnd, finishes,
    half::{self, Half, Left, Of, Pieces, Ring},
    lookout::{self, Times},
    pipe::{Awaits, Begins, Counts, End, Goes, Moved, Pipes, Reader, Seen, Stay, Taken, Writer},
};
use carrick_ladder::{
    alone::alone,
    barrier::Barrier,
    fake_cpu::{Fake, FakeCpu, Setup},
    one_each::{NOTHING_TO_FINISH, Place, own_errands},
};
use carrick_mem::{STEPS_OF_A_LOOK, Space, TakeError, Tally, Transfer, UserRange};
use carrick_sync::{
    A_PORTION, Alerts, At, Current, Ended, MayAllocate, ObjectL, PositionL, Round, StreamL, Ticks,
    Top, Until, Watch, WatchSet, Watched, wait_any_of,
};
use carrick_wire::{Count, Racy};
use std::{
    iter,
    pin::Pin,
    sync::{
        Arc, LazyLock, Mutex,
        atomic::{AtomicU32, Ordering::SeqCst},
    },
    thread::yield_now,
};

/// So many of its own has a program. Behind them is a hole.
const PAGES: usize = 4;
/// So many have room in a pipe.
const ROOM: usize = 2;
const FULL: usize = ROOM * PAGE;
/// The other side may take as long as it likes.
const FOREVER: Until = Until {
    deadline: None,
    accept: Alerts::NONE,
};
fn forever(_: &mut At<'_, StreamL>) -> Option<Until> {
    Some(FOREVER)
}

#[derive(Clone)]
struct Ends {
    reader: Arc<Reader<Fake>>,
    writer: Arc<Writer<Fake>>,
    /// Those that a test has closed already. An end closes once.
    closed: Vec<Side>,
}
/// A CPU with a program on it.
struct Program<'a, 'b> {
    cpu: u32,
    at: &'a mut At<'b, Top>,
    me: &'a Current<'a, Fake>,
    space: &'a Space<Fake>,
    start: u64,
    /// The first one leaves the pipe here for the others.
    ends: &'a Mutex<Option<Ends>>,
}
impl<'a> Program<'a, '_> {
    #[expect(
        clippy::disallowed_methods,
        reason = "a test says itself where its bytes are"
    )]
    fn memory(&self, from: usize, len: usize) -> Transfer<'a, Fake> {
        let range = UserRange::new(self.start + from as u64, len);
        Transfer::new(self.space, range.expect("an address"))
    }
    /// Writes `len` bytes. The program has only the first `good` of them.
    fn writes_into_a_hole(&mut self, begins: Begins, letter: u8, good: usize, len: usize) -> Moved {
        self.writes_as(begins, Goes::AsBytes, (letter, good), len)
    }
    fn writes_as(
        &mut self,
        begins: Begins,
        goes: Goes,
        (letter, good): (u8, usize),
        len: usize,
    ) -> Moved {
        let from = PAGES * PAGE - good;
        let mut own = vec![letter; good];
        let mut its = self.memory(from, good);
        let put = its.put(&mut *self.at, self.me, &Racy::of(&mut own));
        put.expect("there is memory");
        let mut its = self.memory(from, len);
        let writer = self.ends().writer;
        writer.write_as(&mut *self.at, self.me, &mut its, (begins, goes), forever)
    }
    fn writes(&mut self, begins: Begins, letter: u8, len: usize) {
        let Moved { bytes, end } = self.writes_into_a_hole(begins, letter, len, len);
        assert!(bytes == len && matches!(end, End::Done), "{bytes}: {end:?}")
    }
    /// At most so many, and there have to be some.
    fn reads(&mut self, begins: Begins, most: usize) -> Vec<u8> {
        let reader = self.ends().reader;
        let mut its = self.memory(0, most);
        let Moved { bytes, end } = reader.read(self.at, self.me, &mut its, begins, forever);
        assert!(bytes > 0 && matches!(end, End::Done), "{bytes}: {end:?}");
        let mut own = vec![0; bytes];
        let mut its = self.memory(0, bytes);
        let got = its.get(&mut *self.at, self.me, &Racy::of(&mut own));
        got.expect("its own");
        own
    }
    fn has_a_pipe(&mut self) {
        static PIPES: LazyLock<Pipes<Fake>> = LazyLock::new(Pipes::default);
        let by = Tally::new(self.at).expect("there is memory");
        let ends = PIPES.open(self.at, Pages(ROOM), &by);
        let (reader, writer) = ends.expect("there is memory");
        let ends = Ends {
            reader: Arc::new(reader),
            writer: Arc::new(writer),
            closed: Vec::new(),
        };
        *self.ends.lock().unwrap() = Some(ends)
    }
    fn ends(&self) -> Ends {
        let ends = self.ends.lock().unwrap();
        ends.clone().expect("a pipe")
    }
    fn closes(&mut self, end: Side) {
        let Ends { reader, writer, .. } = self.ends();
        let mut ends = self.ends.lock().unwrap();
        ends.as_mut().expect("a pipe").closed.push(end);
        drop(ends);
        match end {
            Side::Readers => reader.close(&mut self.at.lend()),
            Side::Writers => writer.close(&mut self.at.lend()),
        }
    }
    /// It falls asleep in `body`, and there it does `comes`.
    fn falls_asleep<R>(&mut self, mut comes: impl FnMut(), body: impl FnOnce(&mut Self) -> R) -> R {
        let mut slept = false;
        let comes = || {
            comes();
            slept = true
        };
        let done = Fake::during(Place::FallsAsleep, comes, || body(self));
        assert!(slept, "it never fell asleep");
        done
    }
    fn news(&mut self) -> [Times; 2] {
        let Ends { reader, writer, .. } = self.ends();
        [reader.look(self.at).news, writer.look(self.at).news]
    }
    fn has_room_for(&mut self, pages: usize) {
        let pipe = self.ends().reader;
        let done = pipe.pipe().set_room(self.at, self.me, Pages(pages));
        assert!(done.is_ok(), "what is in it fits, and there is memory")
    }
    /// How many pages are in it.
    fn pages(&mut self) -> usize {
        let pipe = self.ends().reader;
        let pages = pipe.pipe().pages(self.at, self.me);
        let (Pages(says), Pages(has)) = pages.expect("nobody ends it");
        assert_eq!(says, has, "it has as many as it says");
        has
    }
}
/// What both sides know of.
struct News([Times; 2]);
impl News {
    /// There was some since the last time for `whom`, and for nobody else.
    #[track_caller]
    fn since(&mut self, program: &mut Program, about: &str, whom: Option<Side>) {
        let now = program.news();
        for (nth, side) in [Side::Readers, Side::Writers].into_iter().enumerate() {
            let some = now[nth] > self.0[nth];
            assert_eq!(some, whom == Some(side), "{about}: news for the {side:?}")
        }
        self.0 = now
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Side {
    Readers,
    Writers,
}
/// Two come to it, each from another CPU.
fn meet(at: &Barrier) {
    let waits = || {
        yield_now();
        true
    };
    assert!(at.come(2, waits))
}
/// Each CPU does `test` once, with a program of its own. The first one has made a pipe before, and in the end the pipe is empty and nothing
/// is left.
fn on(name: &str, cpus: u32, test: impl Fn(&mut Program) + Sync) {
    alone(name, || {
        let (ends, begins, over) = (Mutex::default(), Barrier::new(), AtomicU32::new(0));
        let waits = || {
            yield_now();
            true
        };
        let setup = Setup {
            cpus,
            ram: 8 << 20,
            drain: own_errands,
        };
        Fake::run(setup, |cpu, at, me| {
            Fake::with_pages(at, me, PAGES, |at, space, start| {
                let program = &mut Program {
                    cpu: cpu.0,
                    at,
                    me,
                    space,
                    start: start.get(),
                    ends: &ends,
                };
                if program.cpu == 0 {
                    program.has_a_pipe()
                }
                assert!(begins.come(cpus, waits));
                test(program);
                // The last one. Nobody waits for the others here, or a sleep that never ends would look like work.
                if over.fetch_add(1, SeqCst) + 1 == cpus {
                    assert_eq!(program.pages(), 0, "the pipe should be empty");
                    for end in [Side::Readers, Side::Writers] {
                        if !program.ends().closed.contains(&end) {
                            program.closes(end)
                        }
                    }
                    *ends.lock().unwrap() = None
                }
            })
        });
        let counts = Fake::counts();
        let [out, back] = [Count::PieceOut, Count::PieceBack].map(|what| counts[what as usize]);
        assert_eq!(out, back, "pieces stayed behind")
    })
}

/// Two writers sleep behind each other, and one page gets free, which has room for both. The first one alone is woken. The other one finds
/// its room as it comes to the front, although no page is free any more.
#[test]
fn whoever_comes_to_the_front_looks() {
    let (first, second) = (Barrier::new(), Barrier::new());
    on("whoever_comes_to_the_front_looks", 3, |program| {
        // Whoever sleeps in the line waits there until all of them are ready.
        let sleeps = |at: &Barrier| {
            meet(at);
            meet(at)
        };
        match program.cpu {
            0 => {
                program.writes(Begins::New, b'-', FULL);
                let writes = |program: &mut Program| program.writes(Begins::New, b'a', 10);
                program.falls_asleep(|| sleeps(&first), writes)
            }
            1 => {
                meet(&first);
                let writes = |program: &mut Program| program.writes(Begins::New, b'b', 10);
                program.falls_asleep(|| sleeps(&second), writes);
                assert_eq!(program.pages(), ROOM, "one page has both");
                let bytes = program.reads(Begins::New, FULL);
                let (before, behind) = bytes.split_at(PAGE);
                assert_eq!(before, [b'-'; PAGE]);
                assert_eq!(behind, b"aaaaaaaaaabbbbbbbbbb")
            }
            _ => {
                meet(&second);
                assert_eq!(program.reads(Begins::New, PAGE).len(), PAGE);
                meet(&second);
                meet(&first)
            }
        }
    })
}
/// Whoever has nothing to finish pays for that with one look before it sleeps. `a_futex_wait_looks_once` of the Linux part is the other one.
#[test]
fn a_reader_with_nothing_to_finish_looks_once() {
    let sleeps = Barrier::new();
    on("a_reader_with_nothing_to_finish_looks_once", 2, |program| {
        if program.cpu == 0 {
            let reads = |program: &mut Program| program.reads(Begins::New, FULL);
            let bytes = program.falls_asleep(|| meet(&sleeps), reads);
            assert_eq!(bytes, b"a");
            assert_eq!(Fake::before_it_left(), NOTHING_TO_FINISH)
        } else {
            meet(&sleeps);
            program.writes(Begins::New, b'a', 1)
        }
    })
}
/// Two pages should go in, and the program has only the first. The reader that sleeps gets that one.
#[test]
fn a_fault_in_the_middle_wakes_the_reader() {
    let sleeps = Barrier::new();
    on("a_fault_in_the_middle_wakes_the_reader", 2, |program| {
        if program.cpu == 0 {
            let reads = |program: &mut Program| program.reads(Begins::New, FULL);
            let bytes = program.falls_asleep(|| meet(&sleeps), reads);
            assert_eq!(bytes, [b'b'; PAGE])
        } else {
            meet(&sleeps);
            let Moved { bytes, end } =
                program.writes_into_a_hole(Begins::New, b'b', PAGE, 2 * PAGE);
            let is_a_fault = matches!(end, End::Ended(StreamEnd::Fault));
            assert!(bytes == PAGE && is_a_fault, "{bytes}: {end:?}")
        }
    })
}
/// Somebody sleeps in the line, and there is something for it. Before it wakes, somebody else comes who has been here before, and lines up
/// behind it.
fn goes_on_behind(
    name: &str,
    before: usize,
    does: impl Fn(&mut Program, Begins) + Sync,
    comes: impl Fn(&mut Program) + Sync,
    after: impl Fn(&mut Program) + Sync,
) {
    let sleeps = Barrier::new();
    on(name, 2, |program| {
        if program.cpu == 0 {
            if before > 0 {
                program.writes(Begins::New, b'-', before)
            }
            let asleep = || {
                meet(&sleeps);
                meet(&sleeps)
            };
            program.falls_asleep(asleep, |program| does(program, Begins::New));
        } else {
            meet(&sleeps);
            comes(program);
            program.falls_asleep(
                || meet(&sleeps),
                |program| does(program, Begins::GoesOn(FOREVER)),
            );
            after(program)
        }
    })
}
#[test]
fn a_writer_that_goes_on_lines_up() {
    goes_on_behind(
        "a_writer_that_goes_on_lines_up",
        FULL,
        |program, begins| {
            let letter = b'a' + program.cpu as u8;
            program.writes(begins, letter, 1)
        },
        |program| assert_eq!(program.reads(Begins::New, FULL).len(), FULL),
        |program| {
            assert_eq!(program.pages(), 2, "a page for each");
            assert_eq!(program.reads(Begins::New, FULL), *b"ab")
        },
    )
}
#[test]
fn a_reader_that_goes_on_lines_up() {
    goes_on_behind(
        "a_reader_that_goes_on_lines_up",
        0,
        |program, begins| {
            let letter = b'a' + program.cpu as u8;
            assert_eq!(program.reads(begins, 1), [letter], "whose byte it is")
        },
        |program| {
            program.writes(Begins::New, b'a', 1);
            program.writes(Begins::New, b'b', 1)
        },
        |_| (),
    )
}

/// What real Linux tells a program that hears of edges only: `epoll_edges`. Each write is news, also if nobody has read the last one. That there
/// is room is news once a full pipe has some again, and whenever somebody sets its size.
#[test]
fn a_pipe_says_how_often_there_was_news() {
    on("a_pipe_says_how_often_there_was_news", 1, |program| {
        let [readers, writers] = [Side::Readers, Side::Writers].map(Some);
        let mut news = News(program.news());
        program.writes(Begins::New, b'a', 8);
        news.since(program, "somebody writes", readers);
        program.writes(Begins::New, b'a', 8);
        news.since(program, "somebody writes once more", readers);
        program.reads(Begins::New, 4);
        news.since(program, "a part is read, and there was room before", None);
        program.reads(Begins::New, 100);
        news.since(program, "all is read, and there was room before", None);
        program.writes(Begins::New, b'a', FULL);
        news.since(program, "it's full", readers);
        program.reads(Begins::New, 1);
        news.since(program, "a byte is read, and no page is free", None);
        program.reads(Begins::New, PAGE);
        news.since(program, "a page is free again", writers);
        program.reads(Begins::New, FULL);
        news.since(program, "it's empty", None);
        program.has_room_for(32);
        news.since(program, "it's larger, and had room", writers);
        program.has_room_for(32);
        news.since(program, "it has the same size once more", writers);
        program.has_room_for(1);
        news.since(program, "it's smaller, and has room", writers);
        program.writes(Begins::New, b'a', PAGE);
        news.since(program, "one page is full", readers);
        program.has_room_for(1);
        news.since(program, "it has the same size, and is full", None);
        program.has_room_for(2);
        news.since(program, "it was full, and is larger", writers);
        program.reads(Begins::New, PAGE);
        news.since(program, "it's empty again", None);
        program.closes(Side::Writers);
        news.since(program, "nobody writes any more", readers);
        program.closes(Side::Readers);
        news.since(program, "nobody reads any more", writers)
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
/// Somebody waits for a pipe with 1,000 lines, and a byte comes. Whoever writes it looks at all of them, and has the lock for a portion at a
/// time: 1,000 lines are 15 holds more. If one portion is enough, a byte costs what it costs while nobody waits.
#[test]
fn a_byte_with_a_long_list_takes_short_holds() {
    /// A turn, a page, and what each side sees.
    const A_BYTE: u64 = 6;
    let asleep = Barrier::new();
    on("a_byte_with_a_long_list_takes_short_holds", 2, |program| {
        for (counts, lines, more) in [
            (Counts::All, 1, 0),
            (Counts::All, A_PORTION, 0),
            (Counts::All, 1_000, 15),
            // A byte is nothing for these, and all of them stay.
            (Counts::TheEnd, 1_000, 15),
        ] {
            if program.cpu == 0 {
                meet(&asleep);
                let Ends { reader, .. } = program.ends();
                let awaits = Awaits::new(counts, lookout::Awaits::Something);
                let one = || reader.watch(program.me, awaits);
                let all = Lines(Box::into_pin(iter::repeat_with(one).take(lines).collect()));
                let until = FOREVER;
                // It stands in all the queues, and stays there until the byte is written. Otherwise the first portion would wake it, and it
                // could take its other lines away before anybody looks at them.
                let stays = || {
                    meet(&asleep);
                    meet(&asleep)
                };
                let won = program.falls_asleep(stays, |program| {
                    wait_any_of(program.at, program.me, &all, until)
                });
                assert!(won.is_ok(), "one of them has it");
                drop(all);
                meet(&asleep)
            } else {
                let mut writes = || {
                    // Its own errands would count too, at the first pause.
                    own_errands(&mut program.at.lend());
                    let writes = || program.writes(Begins::New, b'a', 1);
                    let (((), longest), holds) = Fake::holds_of(|| Fake::longest_hold(writes));
                    program.reads(Begins::New, FULL);
                    (holds, longest)
                };
                writes();
                assert_eq!(writes().0, A_BYTE, "holds of a byte that nobody waits for");
                meet(&asleep);
                meet(&asleep);
                let (holds, longest) = writes();
                meet(&asleep);
                assert_eq!(holds, A_BYTE + more, "holds with {lines} lines");
                let looks = u64::from(STEPS_OF_A_LOOK) * lines.min(A_PORTION) as u64;
                assert_eq!(longest, looks, "steps in one hold with {lines} lines");
                if counts == Counts::TheEnd {
                    program.closes(Side::Writers);
                    finishes::<Fake>(&mut program.at.lend())
                }
                meet(&asleep)
            }
        }
    })
}
/// Somebody sleeps first in line. Whoever stands behind may wait only until a time that has come already, and hears of that there.
#[test]
fn whoever_stands_behind_hears_of_its_time() {
    let sleeps = Barrier::new();
    on("whoever_stands_behind_hears_of_its_time", 2, |program| {
        if program.cpu == 0 {
            let reads = |program: &mut Program| program.reads(Begins::New, FULL);
            let bytes = program.falls_asleep(|| meet(&sleeps), reads);
            assert_eq!(bytes, b"a")
        } else {
            meet(&sleeps);
            let Ends { reader, .. } = program.ends();
            let now = Until {
                deadline: Some(Ticks(0)),
                accept: Alerts::NONE,
            };
            let mut its = program.memory(0, FULL);
            let Moved { bytes, end } =
                reader.read(program.at, program.me, &mut its, Begins::New, |_| Some(now));
            let is_late = matches!(end, End::Ended(StreamEnd::Ended(Ended::TimedOut)));
            assert!(bytes == 0 && is_late, "{bytes}: {end:?}");
            program.writes(Begins::New, b'a', 1)
        }
    })
}
/// Whoever has a half without any gates. It only says when it is to tell the rest.
struct Tells<'a>(&'a (dyn Fn() + Sync));
impl half::Shows<Fake> for Tells<'_> {
    fn shows(&self, _: &mut At<'_, StreamL>, _: Left) -> [Round; 2] {
        Default::default()
    }
    fn tells_the_rest<H: MayAllocate>(&self, _: &mut At<'_, H>, _: [Round; 2]) {
        (self.0)()
    }
    fn sleeps(
        &self,
        _: &mut At<'_, PositionL>,
        _: &Current<'_, Fake>,
        _: Of,
        _: Until,
    ) -> Result<(), Ended> {
        unreachable!("nobody waits here")
    }
}
/// A turn tells the rest of those who watch. Somebody else takes the next turn meanwhile, and doesn't wait for that.
#[test]
fn the_rest_is_told_without_the_turn() {
    let (half, comes) = (Mutex::new(None), Barrier::new());
    on("the_rest_is_told_without_the_turn", 2, |program| {
        let nothing = |_: &mut Ring<Fake>, _: &mut At<'_, StreamL>| Ok::<_, Ended>(());
        if program.cpu == 0 {
            let by = Tally::new(program.at).expect("there is memory");
            let new = Half::new(program.at, Pages(1), Pieces::Whole, by);
            let its = Arc::new(new.expect("there is memory"));
            *half.lock().unwrap() = Some(its.clone());
            let tells = Tells(&|| {
                meet(&comes);
                meet(&comes)
            });
            let done = its.turn(program.at, program.me, &tells, nothing);
            done.expect("nobody is killed");
            meet(&comes)
        } else {
            meet(&comes);
            let its: Arc<Half<Fake>> = half.lock().unwrap().take().expect("a half");
            let mut slept = false;
            let asleep = || {
                slept = true;
                meet(&comes)
            };
            let done = Fake::during(Place::FallsAsleep, asleep, || {
                its.turn(program.at, program.me, &Tells(&|| ()), nothing)
            });
            done.expect("nobody is killed");
            assert!(!slept, "the turn isn't free");
            meet(&comes);
            drop(its);
            meet(&comes)
        }
    })
}

/// pipe(7), and `pipe_packets` has the same from real Linux. What goes in behind somebody's bytes is no packet, whatever it was written as.
#[test]
fn a_read_ends_behind_a_packet() {
    const SHORT: usize = 3;
    on("a_read_ends_behind_a_packet", 1, |program| {
        let writes = |program: &mut Program, goes, letter, len| {
            let Moved { bytes, end } = program.writes_as(Begins::New, goes, (letter, len), len);
            assert!(bytes == len && matches!(end, End::Done), "{bytes}: {end:?}")
        };
        let gets = |program: &mut Program, most| {
            let all = program.reads(Begins::New, most);
            String::from_utf8(all).expect("letters")
        };
        for letter in *b"ab" {
            writes(program, Goes::AsPackets, letter, SHORT)
        }
        assert_eq!(program.pages(), 2, "nothing goes in behind a packet");
        // The program has no memory there, and the packet stays.
        let hole = PAGES * PAGE - 2;
        let mut its = program.memory(hole, SHORT);
        let reader = program.ends().reader;
        let refused = reader.read(program.at, program.me, &mut its, Begins::New, forever);
        assert_eq!(refused.bytes, 0, "the packet doesn't fit into its memory");
        assert_eq!(gets(program, FULL), "aaa", "one read takes one packet");
        writes(program, Goes::AsBytes, b'c', SHORT);
        assert_eq!(program.pages(), 2, "and no bytes do");
        assert_eq!(gets(program, 2), "bb");
        let next = gets(program, FULL);
        assert_eq!(next, "ccc", "what a read has no room for is lost");
        writes(program, Goes::AsBytes, b'd', SHORT);
        writes(program, Goes::AsPackets, b'e', SHORT);
        writes(program, Goes::AsBytes, b'f', SHORT);
        assert_eq!(program.pages(), 1, "they go in behind the bytes");
        assert_eq!(gets(program, FULL), "dddeeefff", "and are bytes too");
        // Each page of a long one is a packet.
        writes(program, Goes::AsPackets, b'g', PAGE + 1);
        assert_eq!(gets(program, FULL).len(), PAGE);
        assert_eq!(gets(program, FULL), "g")
    })
}
/// A page that was filled from a file takes nothing more. So a pipe with such pages is full sooner than its bytes say, as on Linux.
#[test]
fn a_short_write_stays_out_of_a_files_page() {
    on("a_short_write_stays_out_of_a_files_page", 1, |program| {
        let writer = program.ends().writer;
        let mut hand = writer.hand();
        let fill = |_: &mut At<'_, Top>, to: &Racy<'_>| {
            to.copy_from(b"f");
            Ok::<_, TakeError>(1)
        };
        hand.fills(program.at, 1, fill).expect("there is memory");
        let taken = writer.takes(program.at, program.me, &mut hand, None);
        let Taken { bytes, room } = taken.expect("there is room");
        assert_eq!((bytes, room), (1, Pages(ROOM - 1)));
        program.writes(Begins::New, b'a', 1);
        assert_eq!(program.pages(), 2, "it has a page of its own");
        program.writes(Begins::New, b'b', 1);
        assert_eq!(program.pages(), 2, "a write's page takes another one");
        assert_eq!(program.reads(Begins::New, FULL), b"fab")
    })
}

/// Two pipes have one page between them: once `tee` has shown it, and once a length has cut it in two. Whoever writes into either of them goes on behind
/// what that one has, and never changes what the other one has.
#[test]
fn nobody_writes_into_a_shared_page() {
    on("nobody_writes_into_a_shared_page", 1, |program| {
        for (stay, [stays, comes]) in [
            (Stay::There, [b"aaX", b"aaY"]),
            (Stay::Gone, [b"bbX", b"aaY"]),
        ] {
            let first = program.ends();
            program.has_a_pipe();
            let second = program.ends();
            let becomes = |program: &mut Program, ends: &Ends| {
                *program.ends.lock().unwrap() = Some(ends.clone())
            };
            becomes(program, &first);
            program.writes(Begins::New, b'a', 2);
            if stay == Stay::Gone {
                program.writes(Begins::New, b'b', 2)
            }
            assert_eq!(program.pages(), 1, "two short writes have one page");
            let what = (&*second.writer, 2, stay);
            let Moved { bytes, end } = first.reader.goes_into(program.at, program.me, what, None);
            assert!(bytes == 2 && matches!(end, End::Done), "{bytes}: {end:?}");
            // The first one still writes into its page.
            program.writes(Begins::New, b'X', 1);
            assert_eq!(program.pages(), 1, "what stays still grows: {stay:?}");
            becomes(program, &second);
            program.writes(Begins::New, b'Y', 1);
            assert_eq!(
                program.reads(Begins::New, FULL),
                comes,
                "what came: {stay:?}"
            );
            assert_eq!(program.pages(), 0);
            program.closes(Side::Readers);
            program.closes(Side::Writers);
            becomes(program, &first);
            assert_eq!(
                program.reads(Begins::New, FULL),
                stays,
                "what stayed: {stay:?}"
            )
        }
    })
}

/// A page has as many owners as may be counted. So a `tee` can't show it in one more pipe, and a splice can't cut it in two. Both say so at once, and the page
/// stays where it is. Bytes that have gone before that are an answer. As soon as somebody has let go of the page, it goes on.
#[test]
fn a_page_with_all_its_owners_is_an_end() {
    on("a_page_with_all_its_owners_is_an_end", 1, |program| {
        let first = program.ends();
        let [second, third] = [(); 2].map(|()| {
            program.has_a_pipe();
            program.ends()
        });
        let becomes =
            |program: &mut Program, ends: &Ends| *program.ends.lock().unwrap() = Some(ends.clone());
        let goes = |program: &mut Program, from: &Ends, to: &Ends, most, stay| {
            let what = (&*to.writer, most, stay);
            // It may wait, and nobody does anything meanwhile. So a second look at the same is one too many.
            let mut opened = 0;
            let goes_round = || {
                opened += 1;
                assert!(opened < 100, "nobody else may have it, and it goes round");
                false
            };
            let Moved { bytes, end } = Fake::during_if(Place::Opens, goes_round, || {
                (from.reader).goes_into(program.at, program.me, what, Some(Until::default()))
            });
            (bytes, end)
        };
        FakeCpu::has_few_owners(OwnerCount(2));
        becomes(program, &first);
        program.writes(Begins::New, b'a', 2);
        let went = goes(program, &first, &second, 2, Stay::There);
        assert!(matches!(went, (2, End::Done)), "two may have it: {went:?}");
        for (most, stay) in [(2, Stay::There), (1, Stay::Gone)] {
            let went = goes(program, &first, &third, most, stay);
            assert!(
                matches!(went, (0, End::NoPage)),
                "nobody else may have it: {went:?}"
            );
            becomes(program, &third);
            assert_eq!(program.pages(), 0, "nothing came: {stay:?}")
        }
        // A page that only this pipe has comes before it.
        becomes(program, &third);
        program.writes(Begins::New, b'b', PAGE);
        let went = goes(program, &first, &third, 2, Stay::Gone);
        assert!(
            matches!(went, (2, End::Done)),
            "a whole page moves: {went:?}"
        );
        let went = goes(program, &third, &first, PAGE + 1, Stay::Gone);
        assert!(
            matches!(went, (PAGE, End::Done)),
            "what went before that counts: {went:?}"
        );
        becomes(program, &second);
        program.reads(Begins::New, FULL);
        let went = goes(program, &third, &second, 1, Stay::Gone);
        assert!(
            matches!(went, (1, End::Done)),
            "somebody has let go of it: {went:?}"
        );
        for ends in [&first, &second, &third] {
            becomes(program, ends);
            program.reads(Begins::New, FULL);
        }
        for ends in [&first, &second] {
            becomes(program, ends);
            program.closes(Side::Readers);
            program.closes(Side::Writers)
        }
        becomes(program, &third)
    })
}

/// Packets go into another pipe, and a length cuts one of them in two. Both parts are packets, and so is what `tee` shows. Real Linux says so in the record
/// of `packets_between`.
#[test]
fn a_part_of_a_packet_is_one() {
    on("a_part_of_a_packet_is_one", 1, |program| {
        let reads_all = |program: &mut Program| {
            let mut all = Vec::new();
            while program.pages() > 0 {
                all.push(String::from_utf8(program.reads(Begins::New, FULL)).expect("letters"))
            }
            all
        };
        let first = program.ends();
        program.has_a_pipe();
        let second = program.ends();
        *program.ends.lock().unwrap() = Some(first.clone());
        for letter in *b"ab" {
            let done = program.writes_as(Begins::New, Goes::AsPackets, (letter, 3), 3);
            assert_eq!(done.bytes, 3)
        }
        // The pipes here have room for two pages. What comes twice would be one read if it were only bytes.
        let parts = [
            (4, Stay::Gone, 1, &["aaa", "b"][..]),
            (1, Stay::There, 2, &["b", "b"]),
        ];
        for (most, stay, times, comes) in parts {
            *program.ends.lock().unwrap() = Some(second.clone());
            for _ in 0..times {
                let what = (&*second.writer, most, stay);
                let Moved { bytes, end } =
                    (first.reader).goes_into(program.at, program.me, what, None);
                assert!(
                    bytes == most && matches!(end, End::Done),
                    "{bytes}: {end:?}"
                );
            }
            assert_eq!(reads_all(program), comes, "what came")
        }
        *program.ends.lock().unwrap() = Some(first);
        program.writes(Begins::New, b'd', 1);
        assert_eq!(reads_all(program), ["bb", "d"], "what stayed")
    })
}
