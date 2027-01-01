//! What crosses the wire: requests, replies, and the rings that carry their numbers.
//!
//! The ring is run here on real CPUs, which try only some of the orders that they may. `src/model.rs` tries
//! every one.
use carrick_bare::{AtLeast, Meeting};
use carrick_wire::{
    BadSlot, CpuRings, End, Gpa, HostError, How, JobId, News, Offer, Racy, Reply, Request, SLOTS,
    SlotId, SlotTable, Span, StartError, StreamId, Verb,
};
use std::{
    hint::black_box,
    mem::offset_of,
    sync::{
        atomic::{
            AtomicBool, AtomicU32, AtomicU64,
            Ordering::{Acquire, Relaxed, Release},
            fence,
        },
        mpsc,
    },
    thread,
    time::Duration,
};

/// Guest memory with a slot table at its start.
struct Memory(Vec<u8>);
impl Memory {
    const ALIGN: usize = align_of::<SlotTable>();
    /// All zero, as the guest gets it.
    fn new() -> Memory {
        Memory(vec![0; size_of::<SlotTable>() + Memory::ALIGN])
    }
    fn racy(&mut self) -> Racy<'_> {
        let at = self.0.as_ptr().align_offset(Memory::ALIGN);
        Racy::of(&mut self.0[at..at + size_of::<SlotTable>()])
    }
}
fn table<'a>(memory: &Racy<'a>) -> &'a SlotTable {
    memory.view(0).unwrap()
}

/// Which values a piece of a request may have.
#[derive(Clone, Copy, Debug)]
enum May {
    BeAnything,
    BeAnythingButZero,
    /// At least one byte, and at most 1 MiB.
    BeALength,
    Be(&'static [u32]),
}
use May::{Be, BeALength, BeAnything, BeAnythingButZero};
impl May {
    fn be(self, value: u32) -> bool {
        match self {
            BeAnything => true,
            BeAnythingButZero => value != 0,
            BeALength => (1..=0x10_0000).contains(&value),
            Be(values) => values.contains(&value),
        }
    }
}

const SPAN: Span = Span {
    at: Gpa(0x1_0000_2000),
    len: 5,
};
const THE_SPAN: [(usize, May); 3] = [(10, BeAnything), (11, BeAnything), (12, BeALength)];
const START_ERRORS: May = Be(&[1, 2, 3, 4, 5, 6, 7]);
const HOWS: May = Be(&[1, 2, 3, 4]);
/// At least one byte, and at most the ring.
const ROOMS: May = Be(&[1, 2, 3, 4, 5]);

/// Each kind of request, with the pieces that it uses. A piece is 32 bits: the operation, the stream,
/// two for each of four numbers, and four for each of three spans. All others are spare.
///
/// This says again, and in numbers, what `slot.rs` says in Rust. So it also holds the layout still.
fn requests() -> Vec<(Request, Vec<(usize, May)>)> {
    let stream = StreamId(7);
    let report = |news| Request::Report {
        job: JobId(9),
        news,
    };
    let with_span = |op, stream: &[(usize, May)]| [&[(0, op)], stream, &THE_SPAN].concat();
    let any = (1, BeAnything);
    vec![
        (
            Request::Open {
                stream,
                offer: Offer(3),
            },
            vec![(0, Be(&[1, 2])), any, (2, BeAnythingButZero)],
        ),
        // Its number looks like an offer.
        (
            Request::Close { stream, after: 9 },
            vec![(0, Be(&[1, 2])), any, (2, BeAnything)],
        ),
        // Its room is what a `Send` hasn't got, and it's never 0. So neither looks like the other.
        (
            Request::Recv {
                stream,
                ring: SPAN,
                first: 3 << 32 | 9,
                room: 1,
            },
            with_span(
                Be(&[3]),
                &[any, (2, BeAnything), (3, BeAnything), (4, ROOMS)],
            ),
        ),
        (
            Request::Send {
                stream,
                ring: SPAN,
                first: 3 << 32 | 9,
            },
            with_span(Be(&[4]), &[any, (2, BeAnything), (3, BeAnything)]),
        ),
        // And this one looks like that one, for stream 0.
        (
            Request::NextCommand { into: SPAN },
            with_span(Be(&[4, 5]), &[]),
        ),
        (
            report(News::Loaded),
            vec![(0, Be(&[6])), (2, BeAnything), (4, Be(&[1]))],
        ),
        (
            report(News::NotStarted(StartError::BadProgram)),
            vec![
                (0, Be(&[6])),
                (2, BeAnything),
                (4, Be(&[2, 3])),
                (6, START_ERRORS),
            ],
        ),
        (
            report(News::Ended(End {
                how: How::Faulted,
                code: 5,
            })),
            vec![
                (0, Be(&[6])),
                (2, BeAnything),
                (4, Be(&[3])),
                // Only a program that ends itself has a code.
                (6, Be(&[1, 2])),
                (8, BeAnything),
            ],
        ),
        (
            report(News::Ended(End {
                how: How::Killed,
                code: 0,
            })),
            vec![(0, Be(&[6])), (2, BeAnything), (4, Be(&[2, 3])), (6, HOWS)],
        ),
    ]
}

/// Whatever is in a slot, the host gets a request that says all of it, or none.
#[test]
fn every_malformed_slot_is_refused() {
    let mut memory = Memory::new();
    let racy = memory.racy();
    let slot = &table(&racy).slots[0];
    let pieces: [&AtomicU32; 22] = std::array::from_fn(|i| racy.view(4 * i).unwrap());
    let now = || pieces.map(|piece| piece.load(Relaxed));

    assert_eq!(slot.asked(), Err(BadSlot), "nobody has asked anything yet");
    // An earlier request that used every word.
    pieces.iter().for_each(|piece| piece.store(!0, Relaxed));
    // Some may have the number of another below, so this says which is whose.
    let numbers = [1, 2, 3, 4, 5, 6, 6, 6, 6];
    for ((request, uses), number) in requests().into_iter().zip(numbers) {
        let may = |piece| uses.iter().find(|used| used.0 == piece).map(|used| used.1);
        slot.ask(&request);
        assert_eq!(slot.asked(), Ok(request));
        let written = now();
        assert_eq!(written[0], number, "{request:?} has another number");
        for (i, value) in written.into_iter().enumerate() {
            let right = may(i).map_or(value == 0, |may| may.be(value));
            assert!(right, "{request:?} has {value:#x} in piece {i}");
        }

        // From the end, where most of the spare ones are.
        for (i, piece) in pieces.into_iter().enumerate().rev() {
            let some = (0..9).chain((3..32).map(|bit| 1 << bit));
            let some = some.chain([0x10_0001, !0]);
            for value in some {
                piece.store(value, Relaxed);
                let put = now();
                match (slot.asked(), may(i)) {
                    (Ok(got), None) => {
                        assert!(
                            value == 0,
                            "a spare word passes: {value:#x} in {i}, {got:?}"
                        );
                    }
                    (Ok(got), Some(may)) => {
                        assert!(may.be(value), "{value:#x} in piece {i} passes: {got:?}");
                        slot.ask(&got);
                        assert_eq!(now(), put, "{got:?} doesn't say all of it");
                    }
                    (Err(BadSlot), may) => {
                        let right = may.map_or(value != 0, |may| !may.be(value));
                        assert!(right, "{request:?} with {value:#x} in piece {i} is refused");
                    }
                }
            }
            slot.ask(&request);
            assert_eq!(now(), written, "something is left of another request");
        }
    }
}

/// Every case that crosses as a number comes back as itself, and no other number comes back.
#[test]
fn a_number_is_one_case_or_none() {
    fn cases<T: std::fmt::Debug>(numbered: fn(u32) -> Option<T>) -> Vec<String> {
        assert!((100..200).chain([!0]).all(|n| numbered(n).is_none()));
        let cases = (0..100).filter_map(|n| Some(format!("{n} {:?}", numbered(n)?)));
        cases.collect()
    }
    assert_eq!(
        cases(Verb::numbered),
        [
            "1 Launch",
            "2 Kill",
            "3 Stop",
            "4 WallClock",
            "5 Interrupt",
            "6 Finish"
        ]
    );
    assert_eq!(
        cases(How::numbered),
        ["1 Exited", "2 Faulted", "3 Killed", "4 OutOfMemory"]
    );
    assert_eq!(
        cases(StartError::numbered),
        [
            "1 NoMemory",
            "2 NoPersonality",
            "3 BadProgram",
            "4 Killed",
            "5 SharedPage",
            "6 NotFound",
            "7 BadMount"
        ]
    );
    assert_eq!(
        cases(HostError::numbered),
        [
            "1 Closed",
            "2 Denied",
            "3 Unsupported",
            "4 Unanswered",
            "5 Failed"
        ]
    );
}

#[test]
fn a_reply_says_how_much_and_why() {
    let mut memory = Memory::new();
    let racy = memory.racy();
    let slot = &table(&racy).slots[0];
    let error: &AtomicU32 = racy.view(96).unwrap();
    slot.ask(&Request::Recv {
        stream: StreamId(7),
        ring: SPAN,
        first: 0,
        room: 1,
    });
    let asked = slot.asked();
    let errors = (1..6).map(|n| Some(HostError::numbered(n).unwrap()));
    for (n, why) in errors.chain([None]).enumerate() {
        let reply = Reply {
            count: (n as u64) << 32 | 5,
            error: why,
        };
        slot.answer(reply);
        assert_eq!(slot.answered(), Ok(reply));
        assert_eq!(slot.asked(), asked, "a reply changes the request");
    }
    for unknown in [6, 7, 1 << 8, 1 << 31, !0] {
        error.store(unknown, Relaxed);
        assert_eq!(slot.answered(), Err(BadSlot), "error {unknown} is known");
    }
}

/// Another CPU changes the slot all the time, between a request and one that makes no sense. What has
/// been checked is what the host gets.
#[test]
fn a_slot_that_changes_while_it_is_read() {
    let mut memory = Memory::new();
    let racy = memory.racy();
    let slot = &table(&racy).slots[0];
    let len: &AtomicU64 = racy.view(48).unwrap();
    let request = Request::Send {
        stream: StreamId(7),
        ring: SPAN,
        first: 1,
    };
    slot.ask(&request);
    let over = AtomicBool::new(false);
    thread::scope(|s| {
        s.spawn(|| {
            while !over.load(Relaxed) {
                len.store(0, Relaxed);
                len.store(SPAN.len.into(), Relaxed);
            }
        });
        let (mut good, mut bad) = (0, 0);
        let wrong = loop {
            match slot.asked() {
                Ok(got) if got == request => good += 1,
                Ok(got) => break Some(got),
                Err(BadSlot) => bad += 1,
            }
            if good.min(bad) > 100_000 || good.max(bad) > 100_000_000 {
                break None;
            }
        };
        // Before anything can fail, or the other thread never ends.
        over.store(true, Relaxed);
        assert_eq!(wrong, None, "it was checked, and then it was read again");
        assert!(good.min(bad) > 0, "{good} good and {bad} bad ones");
    });
}

/// Byte by byte, once around a stream's ring and on.
#[test]
fn a_look_finds_what_was_written() {
    let mut memory = Memory::new();
    let racy = memory.racy();
    let slot = &table(&racy).slots[0];
    let at = Gpa(0x1_0000_2000);
    let ring = Span { at, len: 8 };
    let first = (1 << 32) - 3;
    let request = Request::Send {
        stream: StreamId(7),
        ring,
        first,
    };
    for taken in 0..20 {
        for more in 0..=8 {
            slot.wrote(first + taken + more);
            slot.ask(&request);
            assert_eq!(slot.asked(), Ok(request), "that is no part of the request");
            let start = (5 + taken) % 8;
            let piece = Span {
                at: Gpa(at.0 + start),
                len: more.min(8 - start) as u32,
            };
            assert_eq!(slot.waiting(ring, first + taken), Ok(piece));
        }
        for wrong in [9, 1 << 32, u64::MAX] {
            slot.wrote((first + taken).wrapping_add(wrong));
            assert_eq!(slot.waiting(ring, first + taken), Err(BadSlot), "{wrong}");
        }
    }
}

#[test]
fn a_ring_keeps_its_order_and_says_who_must_be_told() {
    let mut memory = Memory::new();
    let ring = &table(&memory.racy()).cpus[3].outbox;
    assert_eq!(ring.pop(), Ok(None));
    assert!(ring.push(SlotId(5)), "it had looked, and found nothing");
    assert!(!ring.push(SlotId(6)), "it has been told, and hasn't looked");
    assert_eq!(ring.pop(), Ok(Some(SlotId(5))));
    assert!(
        !ring.push(SlotId(5)),
        "there was still one that it hadn't seen"
    );
    assert_eq!(ring.pop(), Ok(Some(SlotId(6))));
    assert_eq!(ring.pop(), Ok(Some(SlotId(5))));
    assert!(
        ring.push(SlotId(7)),
        "it has seen all, and may have stopped"
    );
    assert_eq!(ring.pop(), Ok(Some(SlotId(7))));
    assert_eq!(ring.pop(), Ok(None));
}

/// Where the first CPU's outbox is: the tail, the head and the first place.
const OUTBOX: usize = SLOTS * 128;
/// Its two numbers, to set them as only a broken side would.
fn numbers<'a>(racy: &Racy<'a>) -> [&'a AtomicU32; 2] {
    [0, 128].map(|at| racy.view(OUTBOX + at).unwrap())
}

/// A ring has room for every slot at once, also while its numbers wrap.
#[test]
fn a_full_ring_loses_nothing_as_its_numbers_wrap() {
    let mut memory = Memory::new();
    let racy = memory.racy();
    let ring = &table(&racy).cpus[0].outbox;
    let before = 0u32.wrapping_sub(SLOTS as u32 / 2);
    let [tail, head] = numbers(&racy);
    tail.store(before, Relaxed);
    head.store(before, Relaxed);
    let backwards = || (0..SLOTS as u32).rev().map(SlotId);
    for slot in backwards() {
        let must_tell = ring.push(slot);
        assert_eq!(must_tell, slot.0 as usize == SLOTS - 1);
    }
    for slot in backwards() {
        assert_eq!(ring.pop(), Ok(Some(slot)));
    }
    assert_eq!(ring.pop(), Ok(None));
    let now = [tail, head].map(|number| number.load(Relaxed));
    assert_eq!(now, [SLOTS as u32 / 2; 2]);
}

/// Whoever gives up on a machine shows how many lie in each ring, so that has to be right for both, also while the numbers wrap.
#[test]
fn a_ring_says_how_many_nobody_has_taken() {
    let mut memory = Memory::new();
    let racy = memory.racy();
    let rings = &table(&racy).cpus[0];
    let replies = OUTBOX + offset_of!(CpuRings, replies);
    for (ring, at) in [(&rings.outbox, OUTBOX), (&rings.replies, replies)] {
        for before in [0, !0, 1 << 31] {
            for number in [at, at + 128] {
                let number: &AtomicU32 = racy.view(number).unwrap();
                number.store(before, Relaxed);
            }
            let mut waiting = vec![ring.waiting()];
            for slot in [SlotId(5), SlotId(6)] {
                let _ = ring.push(slot);
                waiting.push(ring.waiting())
            }
            for slot in [SlotId(5), SlotId(6)] {
                assert_eq!(ring.pop(), Ok(Some(slot)));
                waiting.push(ring.waiting())
            }
            let want = [0, 1, 2, 1, 0];
            assert_eq!(waiting, want, "nobody has taken them, from {before} on");
        }
    }
}

/// The other side can write what it likes. The worst that comes out is a slot that is there, or a refusal.
#[test]
fn a_ring_that_makes_no_sense_is_refused() {
    let mut memory = Memory::new();
    let racy = memory.racy();
    let ring = &table(&racy).cpus[0].outbox;
    let [tail, head] = numbers(&racy);
    let all = SLOTS as u32;
    for start in [0, 1, all - 1, all, 1 << 31, !0] {
        for ahead in [0, 1, all - 1, all, all + 1, 1 << 31, !0] {
            head.store(start, Relaxed);
            tail.store(start.wrapping_add(ahead), Relaxed);
            let want = match ahead {
                0 => Ok(None),
                n if n <= all => Ok(Some(SlotId(0))),
                _ => Err(BadSlot),
            };
            assert_eq!(ring.pop(), want, "{ahead} waiting after {start}");
        }
    }
    for number in [all, all + 1, 1 << 31, !0] {
        let _ = ring.push(SlotId(number));
        head.store(tail.load(Relaxed).wrapping_sub(1), Relaxed);
        assert_eq!(ring.pop(), Err(BadSlot), "there is no slot {number}");
    }
}

/// One side takes the last number and looks once more, while the other pushes the next one. Then the look
/// finds it, or the push says that somebody must be told. If neither happens, the number lies there and
/// everybody sleeps.
#[test]
fn a_push_beside_the_last_look() {
    const ROUNDS: u32 = 2 * HALF;
    const HALF: u32 = 500_000;
    /// So that the push comes a little later each time, from before the look until after it.
    fn wait(n: u32) {
        (0..n).for_each(|i| _ = black_box(i));
    }

    let mut memory = Memory::new();
    let ring = &table(&memory.racy()).cpus[2].replies;
    // By turns, one of them stays until the other has come. The one that comes goes on at once, so if they have only
    // one CPU, it's the first.
    let begins = [
        Meeting::new("a push goes with the last look"),
        Meeting::new("the last look goes with a push"),
    ];
    let ends = Meeting::new("both are done, and see what they have done");
    let told = AtomicBool::new(false);
    let [first, next] = [SlotId(1), SlotId(2)];
    let why = "without both, one of them always came first, and they never raced";
    let mut found = AtLeast::times(1, "the last look finds the push", why);
    let mut must_tell = AtLeast::times(1, "the push comes after the last look", why);
    let missed = thread::scope(|s| {
        s.spawn(|| {
            let (mut stays, mut comes) = (begins[0].stays(HALF), begins[1].comes(HALF));
            let mut ends = ends.comes(ROUNDS);
            for round in 0..ROUNDS {
                let _ = ring.push(first);
                // The other has to find this one, and a meeting orders nothing.
                fence(Release);
                if round % 2 == 0 {
                    stays.stay()
                } else {
                    comes.come()
                }
                // The other has to fetch what we wrote, so its last look comes later than our push would.
                wait(round / 2 % 512);
                told.store(ring.push(next), Relaxed);
                fence(Release);
                ends.come();
            }
        });
        let (mut comes, mut stays) = (begins[0].comes(HALF), begins[1].stays(HALF));
        let mut ends = ends.stays(ROUNDS);
        let mut missed = 0;
        for round in 0..ROUNDS {
            if round % 2 == 0 {
                comes.come()
            } else {
                stays.stay()
            }
            fence(Acquire);
            let (one, two) = (ring.pop(), ring.pop());
            ends.stay();
            fence(Acquire);
            let right = match two {
                Ok(None) => {
                    must_tell.saw();
                    missed += u32::from(!told.load(Relaxed));
                    ring.pop() == Ok(Some(next))
                }
                got => {
                    found.saw();
                    got == Ok(Some(next))
                }
            };
            missed += u32::from(!right || one != Ok(Some(first)));
        }
        missed
    });
    assert_eq!(
        missed, 0,
        "rounds of {ROUNDS} in which neither saw the other"
    );
}

/// Two threads that sleep whenever they find nothing, and that wake each other only if `push` says so.
/// If it once says the wrong thing, both of them sleep.
#[test]
fn requests_go_round_and_nobody_is_left_asleep() {
    const ROUNDS: u32 = 50_000;
    /// How many are out at once. With one, somebody looks for the last time in every round.
    const OUT: [u32; 3] = [1, 2, 5];
    /// A push takes far less than a microsecond.
    const NEVER: Duration = Duration::from_secs(20);

    let mut memory = Memory::new();
    let table = table(&memory.racy());
    let [requests, replies] = [&table.cpus[1].outbox, &table.cpus[1].replies];
    let request = |round: u32| Request::Recv {
        stream: StreamId(round),
        ring: Span {
            at: Gpa(u64::from(round) << 12),
            len: round | 1,
        },
        first: u64::from(round) << 20,
        room: 1,
    };
    for out in OUT {
        let (bell, host_wakes) = mpsc::channel();
        let (interrupt, guest_wakes) = mpsc::channel();
        thread::scope(|s| {
            s.spawn(move || {
                let mut taken = 0;
                while taken < ROUNDS {
                    let Some(id) = requests.pop().unwrap() else {
                        host_wakes
                            .recv_timeout(NEVER)
                            .expect("the host was left asleep");
                        continue;
                    };
                    let slot = &table.slots[id.0 as usize];
                    let Request::Recv { stream, ring, .. } = slot.asked().unwrap() else {
                        panic!("nobody asked for that");
                    };
                    assert_eq!(
                        slot.asked(),
                        Ok(request(stream.0)),
                        "an old request, or part of one"
                    );
                    slot.answer(Reply {
                        count: ring.at.0 + 1,
                        error: None,
                    });
                    if replies.push(id) {
                        interrupt.send(()).unwrap();
                    }
                    taken += 1;
                }
            });
            let ask = |id: SlotId, round| {
                table.slots[id.0 as usize].ask(&request(round));
                if requests.push(id) {
                    // It may have taken this one already, and gone home.
                    let _ = bell.send(());
                }
            };
            let mut asked_in = [0; 5];
            let mut asked = 0;
            for id in 0..out {
                asked_in[id as usize] = asked;
                ask(SlotId(id), asked);
                asked += 1;
            }
            let mut answered = 0;
            while answered < ROUNDS {
                let Some(id) = replies.pop().unwrap() else {
                    guest_wakes
                        .recv_timeout(NEVER)
                        .expect("the guest was left asleep");
                    continue;
                };
                let round = &mut asked_in[id.0 as usize];
                let want = Reply {
                    count: (u64::from(*round) << 12) + 1,
                    error: None,
                };
                assert_eq!(
                    table.slots[id.0 as usize].answered(),
                    Ok(want),
                    "an old reply"
                );
                answered += 1;
                if asked < ROUNDS {
                    *round = asked;
                    ask(id, asked);
                    asked += 1;
                }
            }
        });
    }
}
