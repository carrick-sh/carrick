//! The tests of `kernel/memory.rs` about a mapping that moves to another place, or gets longer where it is.
use crate::{
    cx::Cx,
    memory_tests::out,
    shared_tests::{alone, fork, glances, read, write},
    space_tests::{Active, READ, Space, WRITE, extend, first_in, map, range, relocate, unmap, va},
};
use carrick_arch::{Access, Arch, PAGE, UserVa, VaRange};
use carrick_bare::Meeting;
use carrick_ladder::one_each::{Cpu, OneEach, Place};
use carrick_mem::{Leaves, MapError, Ref, TouchError};
use carrick_wire::Count;
use core::{array::from_fn, sync::atomic::Ordering::Relaxed};

/// False if `test` isn't in this file.
pub fn row(cx: &mut Cx, test: &str) -> bool {
    match test {
        "a_move_costs_exactly_this" => alone(cx, a_move_costs_exactly_this),
        "a_child_keeps_what_its_parent_moves" => alone(cx, a_child_keeps_what_its_parent_moves),
        "a_move_to_the_next_pages" => alone(cx, a_move_to_the_next_pages),
        "a_longer_mapping_is_one" => alone(cx, a_longer_mapping_is_one),
        "a_touch_beside_a_move" => a_touch_beside_a_move(cx),
        "new_pages_stay_out_of_a_move" => new_pages_stay_out_of_a_move(cx),
        "moves_in_time" => moves_in_time(cx),
        _ => return false,
    }
    true
}

/// How many pages a list has, and a page table.
pub const BLOCK: usize = 512;
/// Where the tests have their pages: from the second 2 MiB on. All of it is in one 1 GiB, so a move brings no more than the last
/// page tables.
fn place(page: usize) -> UserVa {
    va(((BLOCK + page) * PAGE) as u64)
}
fn pages(first: usize, n: usize) -> VaRange {
    range(place(first), n)
}
/// What each page holds: its number at the old place, but never 0.
pub fn byte(page: usize) -> u8 {
    (page % 251) as u8 + 1
}
/// Each page of it is there, and holds its [`byte`].
pub fn fill(cx: &mut Cx, space: &Space, first: usize, n: usize) {
    for page in first..first + n {
        write(cx, space, place(page), byte(page)).expect("it may be written");
    }
}
/// Reads what was in these pages at `to` now. Says how many faults that took.
pub fn moved(cx: &mut Cx, space: &Space, first: usize, n: usize, to: usize) -> u64 {
    let faults = (0..n).map(|page| {
        let (is, faults) = read(cx, space, place(to + page)).expect("it may be read");
        assert_eq!(
            is,
            byte(first + page),
            "page {page} of a move is another one"
        );
        faults
    });
    faults.sum()
}
fn is_gone(cx: &mut Cx, space: &Space, page: usize) -> bool {
    matches!(read(cx, space, place(page)), Err(TouchError::Fault(_)))
}
const COUNTED: [Count; 5] = [
    Count::FrameOut,
    Count::PieceOut,
    Count::ListCopied,
    Count::PageCopied,
    Count::Flush,
];
fn counts() -> [u64; COUNTED.len()] {
    let all = OneEach::counts();
    COUNTED.map(|what| all[what as usize])
}

/// Four blocks of 2 MiB: the end of one, two whole ones, and the beginning of a fourth.
const FIRST: usize = 100;
const LEN: usize = (BLOCK - FIRST) + 2 * BLOCK + 64;
/// At the same place in 2 MiB a move takes a list for each end, and none for what is between them. Elsewhere it takes one for
/// each new block. No page is copied, and none is touched again afterwards: each has its entry. So for each new block there is a
/// page table too. Every CPU flushes once for all pages that go from one block to one other.
fn a_move_costs_exactly_this(cx: &mut Cx) {
    const FAR: usize = 8 * BLOCK;
    struct Costs {
        to: usize,
        is_child_there: bool,
        lists: u64,
        copied: u64,
        steps: u64,
    }
    let all = [
        Costs {
            to: FAR + FIRST,
            is_child_there: false,
            lists: 2,
            copied: 0,
            steps: 4,
        },
        Costs {
            to: FAR + FIRST + 7,
            is_child_there: false,
            lists: 4,
            copied: 0,
            steps: 7,
        },
        // Nobody may change a list that a child has too. So each that gives up single pages is copied.
        Costs {
            to: FAR + FIRST,
            is_child_there: true,
            lists: 2,
            copied: 2,
            steps: 4,
        },
        Costs {
            to: FAR + FIRST + 7,
            is_child_there: true,
            lists: 4,
            copied: 4,
            steps: 7,
        },
    ];
    for (n, costs) in all.into_iter().enumerate() {
        let space = Active::own(cx);
        map(cx, &space, Some(place(FIRST)), LEN, WRITE).expect("room");
        fill(cx, &space, FIRST, LEN);
        let child = costs.is_child_there.then(|| fork(cx, &space));
        cx.drain();
        let left = || {
            [
                out(Count::FrameOut, Count::FrameBack),
                out(Count::PieceOut, Count::PieceBack),
            ]
        };
        let (before, had) = (counts(), left());
        let (from, to) = (pages(FIRST, LEN), pages(costs.to, LEN));
        relocate(cx, &space, from, to, Leaves::Nothing).expect("room");
        let after = counts();
        const TABLES: u64 = 4;
        assert_eq!(
            from_fn(|n| after[n] - before[n]),
            [
                TABLES + costs.lists + costs.copied,
                // A place for each new block, one for the mapping, and one for the names of the new page tables.
                costs.lists + 2,
                costs.copied,
                0,
                costs.steps
            ],
            "what move {n} costs: frames, pieces of the heap, lists copied, pages copied, flushes"
        );
        cx.drain();
        // The old blocks have gone with their page tables. A child still has its lists, but for the two that moved as they are.
        let more = match child {
            None => 0,
            Some(_) => costs.lists,
        };
        assert_eq!(
            left(),
            [had[0] + more, had[1]],
            "what is out after move {n}"
        );
        let faults = moved(cx, &space, FIRST, LEN, costs.to);
        assert_eq!(faults, 0, "faults at the new place after move {n}");
        assert!(is_gone(cx, &space, FIRST) && is_gone(cx, &space, FIRST + LEN - 1));
        drop((space, child))
    }
}

/// A child has all pages that its parent moves, at the place where they were. What either of them writes, the other doesn't see.
/// And the place that the parent has left can be mapped again.
fn a_child_keeps_what_its_parent_moves(cx: &mut Cx) {
    const TO: [usize; 2] = [4 * BLOCK + FIRST, 4 * BLOCK];
    let some = [FIRST, BLOCK - 1, BLOCK, 2 * BLOCK, FIRST + LEN - 1];
    for to in TO {
        for leaves in [Leaves::Nothing, Leaves::Zeros] {
            let parent = Active::own(cx).leave();
            let child = Active::with(cx, &parent, |cx, space| {
                map(cx, space, Some(place(FIRST)), LEN, WRITE).expect("room");
                fill(cx, space, FIRST, LEN);
                let child = fork(cx, space);
                let (from, to) = (pages(FIRST, LEN), pages(to, LEN));
                relocate(cx, space, from, to, leaves).expect("room");
                child
            });
            let there = |page: usize| to + page - FIRST;
            for page in some {
                Active::with(cx, &parent, |cx, space| {
                    write(cx, space, place(there(page)), 252).expect("it may be written")
                });
                Active::with(cx, &child, |cx, space| {
                    let was = read(cx, space, place(page)).expect("it may be read").0;
                    assert_eq!(
                        was,
                        byte(page),
                        "a child sees what its parent wrote after a move"
                    );
                    write(cx, space, place(page), 253).expect("it may be written")
                });
            }
            Active::with(cx, &parent, |cx, space| {
                for page in some {
                    let is = read(cx, space, place(there(page)))
                        .expect("it may be read")
                        .0;
                    assert_eq!(is, 252, "a parent sees what its child wrote after a move");
                    let old = read(cx, space, place(page)).ok().map(|(is, _)| is);
                    let want = (leaves == Leaves::Zeros).then_some(0);
                    assert_eq!(old, want, "what a move has left")
                }
                map(cx, space, Some(place(FIRST)), LEN, READ).expect("room");
                let old = some.map(|page| read(cx, space, place(page)).expect("it may be read").0);
                assert_eq!(old, [0; 5], "a new mapping where one has moved away");
            });
            drop((parent, child));
            cx.drain()
        }
    }
}

/// The old place and the new one share a block of 2 MiB, or meet at one's end. So a block that a page has just left may get others.
fn a_move_to_the_next_pages(cx: &mut Cx) {
    const LEN: usize = 20;
    let places = [
        // In one block, up and down, side by side.
        (10, 30),
        (30, 10),
        (10, 10 + LEN),
        // The first page to go is the only one in its block. The last ones come there.
        (2 * BLOCK - 1, BLOCK - 5),
        // The same from above.
        (BLOCK - 5, 2 * BLOCK - LEN + 1),
        (BLOCK - LEN, BLOCK),
        (BLOCK, BLOCK - LEN),
    ];
    for (from, to) in places {
        let space = Active::own(cx);
        map(cx, &space, Some(place(from)), LEN, WRITE).expect("room");
        fill(cx, &space, from, LEN);
        relocate(
            cx,
            &space,
            pages(from, LEN),
            pages(to, LEN),
            Leaves::Nothing,
        )
        .expect("room");
        moved(cx, &space, from, LEN, to);
        let mapped = first_in(cx, &space, pages(0, 3 * BLOCK)).expect("it's mapped");
        assert_eq!(mapped.range, pages(to, LEN), "what is mapped")
    }
}

/// A mapping gets longer where it is, and is one with what was added. It's as if nobody had touched that part. Nothing may be in
/// the way.
fn a_longer_mapping_is_one(cx: &mut Cx) {
    let space = Active::own(cx);
    map(cx, &space, Some(place(0)), 10, WRITE).expect("room");
    fill(cx, &space, 0, 10);
    // A child has the list too, so these pages stay in it if there is no memory for one.
    let child = fork(cx, &space);
    unmap(cx, &space, pages(4, 6)).expect("room");
    assert_eq!(extend(cx, &space, pages(5, 1)), Err(MapError::Refused));
    assert_eq!(extend(cx, &space, pages(3, 2)), Err(MapError::Refused));
    extend(cx, &space, pages(4, 700)).expect("room");
    let all = first_in(cx, &space, pages(0, 2 * BLOCK)).expect("it's mapped");
    assert_eq!(all.range, pages(0, 704), "one mapping");
    assert!(all.is_touched);
    for page in [3, 4, 9, 10, 703] {
        let is = read(cx, &space, place(page)).expect("it may be read").0;
        assert_eq!(is, if page < 4 { byte(page) } else { 0 }, "page {page}")
    }
    assert!(is_gone(cx, &space, 704));
    // Something that isn't like it is in the way.
    map(cx, &space, Some(place(704)), 1, READ).expect("room");
    assert_eq!(extend(cx, &space, pages(704, 1)), Err(MapError::Refused));
    drop((space, child))
}

/// Whom a touch in the middle of a move is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Touches {
    /// A page that doesn't move, though it's in the same 2 MiB. It comes after the first step.
    Beside,
    /// A page that isn't there yet. It waits until it is.
    New,
    /// A page at the old place. It waits, and finds nothing.
    Old,
}
/// One CPU moves a mapping to a place where another one was. It is stopped as its first pages have lost their entries, and
/// another CPU touches a page. Nobody finds a hole at the new place, or a page of zeros.
///
/// Somebody has touched some pages of each step, and the first and the last of all. `random_moves_keep_every_byte` looks at every
/// page.
fn a_touch_beside_a_move(cx: &mut Cx) {
    static FIRST_STEP: Meeting = Meeting::new("a touch comes in the first step of a move");
    /// In the block of the first pages that move.
    const BESIDE: usize = 0;
    const TO: usize = 4 * BLOCK + 3;
    let mut mover = (cx.cpu.0 == 0).then(|| FIRST_STEP.stays(cx.rounds()));
    let mut other = (cx.cpu.0 == 1).then(|| FIRST_STEP.comes(cx.rounds()));
    /// Fewer than the shortest step has.
    const APART: usize = 31;
    let some = || (0..LEN).step_by(APART).chain([LEN - 1]);
    let flushes = || OneEach::counts()[Count::Flush as usize];
    let space = Active::shared(cx).leave();
    for round in 0..cx.rounds() as usize {
        let touches = [Touches::Beside, Touches::New, Touches::Old][round % 3];
        let (from, to) = (pages(FIRST, LEN), pages(TO, LEN));
        let mut child = None;
        if mover.is_some() {
            Active::with(cx, &space, |cx, space| {
                map(cx, space, Some(place(BESIDE)), 1, WRITE).expect("room");
                fill(cx, space, BESIDE, 1);
                map(cx, space, Some(from.start), LEN, WRITE).expect("room");
                for page in some() {
                    fill(cx, space, FIRST + page, 1)
                }
                map(cx, space, Some(to.start), LEN, READ).expect("room")
            });
            // Without a child, the page beside needs no copy, but only the right that it lost to the fork. So the touch gets it when it
            // first has the list.
            child = Some(fork(cx, &space)).filter(|_| touches != Touches::Beside);
            cx.drain()
        }
        cx.meet();
        let before = flushes();
        cx.meet();
        if let Some(first) = &mut mover {
            let there = Place::Counts(Count::Flush);
            let done = OneEach::during(
                there,
                || first.stay(),
                || relocate(cx, &space, from, to, Leaves::Nothing),
            );
            assert_eq!(done, Ok(()))
        } else if let Some(first) = &mut other {
            first.wait();
            let mut waited = false;
            let come = || {
                waited = true;
                first.come()
            };
            let mut steps = None;
            let mut has_it = || steps = Some(flushes() - before);
            // The last page that moves, so all of the move is still to come.
            let (at, access) = match touches {
                Touches::Beside => (place(BESIDE), Access::Write),
                Touches::New => (place(TO + LEN - 1), Access::Read),
                Touches::Old => (place(FIRST + LEN - 1), Access::Read),
            };
            // Not before it is in the line.
            let done = OneEach::during(Place::FallsAsleep, come, || {
                OneEach::during(Place::Counts(Count::RightBack), &mut has_it, || {
                    space.resolve(&mut cx.at, &cx.me, at, access)
                })
            });
            assert!(waited, "a touch comes in the middle of a step");
            let is_there = !matches!(done, Err(TouchError::Fault(_)));
            assert_eq!(is_there, touches != Touches::Old, "it met a move: {done:?}");
            if touches == Touches::Beside {
                assert_eq!(steps, Some(1), "steps that a touch has to wait for")
            }
        }
        cx.meet();
        if mover.is_some() {
            Active::with(cx, &space, |cx, space| {
                for page in some() {
                    moved(cx, space, FIRST + page, 1, TO + page);
                }
                assert!(is_gone(cx, space, FIRST + LEN - 1));
                unmap(cx, space, pages(0, 8 * BLOCK)).expect("room")
            });
            drop::<Option<Ref<Space>>>(child)
        }
        cx.drain();
        cx.meet();
        cx.round_done()
    }
}

/// What is mapped where a touch comes beside a move.
pub struct Around<'a> {
    pub maps: &'a dyn Fn(&mut Cx, &Space, VaRange),
    /// What a page of it holds until somebody writes to it.
    pub begins: &'a dyn Fn(usize) -> u8,
    /// The touch only reads.
    pub reads: bool,
}
/// So many pages are mapped, and the test takes them for numbers from 0 on. Those in the [`MIDDLE`] move away.
pub const MAPPED: usize = 3 * BLOCK;
/// The first one that moves, and how many do. They leave some of the first block where it is, and of the last one too.
const MIDDLE: (usize, usize) = (6, 2 * BLOCK + 2);
const MIDDLES_END: usize = MIDDLE.0 + MIDDLE.1;
/// Where the other one touches a page: before those that move, and behind them.
const BESIDE: [usize; 2] = [4, MIDDLES_END + 1];
/// Which pages somebody has written to before. The four that are right before the touch bring as many new ones. The first block and the
/// last one have pages that stay. Of those that move, each block has one, or only the second one has.
const BEFORE: [&[usize]; 2] = [
    &[
        0,
        1,
        2,
        3,
        MIDDLE.0,
        100,
        BLOCK + 100,
        MIDDLES_END - 1,
        2 * BLOCK + 100,
    ],
    &[0, 1, 2, 3, BLOCK + 100, 2 * BLOCK + 100],
];
#[derive(Clone, Copy, Debug)]
enum When {
    /// In the middle of this step. So it's in line, and comes right after that. Behind the last step nothing is left to move, but the
    /// mapping hasn't moved yet.
    Step(usize),
    /// When the move gives way for this time. Before its first step it does that too, while it gets ready.
    Pause(usize),
}
/// How many pages further on in its 2 MiB the new place begins, which of [`BEFORE`] are there, and when the other one comes.
const WHEN: [(usize, usize, When); 12] = [
    (0, 0, When::Step(0)),
    (0, 0, When::Step(1)),
    (0, 0, When::Step(2)),
    (0, 0, When::Pause(0)),
    (0, 1, When::Pause(0)),
    (3, 0, When::Step(0)),
    (3, 0, When::Step(1)),
    (3, 0, When::Step(2)),
    (3, 0, When::Pause(0)),
    (3, 0, When::Pause(1)),
    (3, 1, When::Pause(0)),
    (3, 1, When::Pause(1)),
];
/// So many rounds have each of them on both sides of what moves, and with the new place above the old one and below it.
pub const BESIDE_A_MOVE: u32 = 4 * WHEN.len() as u32;
/// One CPU moves the middle of a mapping away. In between, another CPU touches a page right beside that, which is in the same mapping and in
/// the same 2 MiB, and gets some more pages with it. None of them is one that moves. So the move goes on to its end, the old place is
/// empty, and at the new one each page is what it was.
pub fn beside_a_move(cx: &mut Cx, met: &'static Meeting, around: &Around<'_>) {
    let rounds = cx.rounds();
    let has_all = rounds >= BESIDE_A_MOVE || cfg!(miri);
    assert!(has_all, "too few rounds");
    let mut mover = (cx.cpu.0 == 0).then(|| met.stays(rounds));
    let mut other = (cx.cpu.0 == 1).then(|| met.comes(rounds));
    for round in 0..rounds as usize {
        let (shift, before, when) = WHEN[round / 4 % WHEN.len()];
        let (goes_up, touched) = (round & 1 != 0, BESIDE[round / 2 % 2]);
        let name = (goes_up, shift, touched, before, when);
        let (first, len) = MIDDLE;
        let (base, to) = if goes_up {
            (0, 4 * BLOCK)
        } else {
            (4 * BLOCK, 0)
        };
        let to = to + first + shift;
        // Where a page is after the move.
        let at = |page: usize| match page.checked_sub(first) {
            Some(n) if n < len => place(to + n),
            _ => place(base + page),
        };
        let space = Active::shared(cx);
        if mover.is_some() {
            (around.maps)(cx, &space, pages(base, MAPPED));
            for page in BEFORE[before] {
                let done = write(cx, &space, place(base + page), byte(*page));
                done.expect("it may be written");
            }
        }
        cx.meet();
        if let Some(met) = &mut mover {
            let (there, nth) = match when {
                When::Step(nth) => (Place::Counts(Count::Flush), nth),
                When::Pause(nth) => (Place::Pauses, nth),
            };
            let mut been = 0;
            let stays = || {
                if been == nth {
                    met.stay()
                }
                been += 1;
                false
            };
            let done = OneEach::during_if(there, stays, || {
                let from = pages(base + first, len);
                relocate(cx, &space, from, pages(to, len), Leaves::Nothing)
            });
            assert_eq!(done, Ok(()), "a move, {name:?}")
        } else if let Some(met) = &mut other {
            met.wait();
            let mut touch = || {
                if around.reads {
                    let is = read(cx, &space, at(touched)).expect("it may be read").0;
                    assert_eq!(is, (around.begins)(touched), "page {touched}, {name:?}")
                } else {
                    let done = write(cx, &space, at(touched), byte(touched));
                    done.expect("it may be written");
                }
            };
            if let When::Step(_) = when {
                let mut waits = false;
                let in_line = || {
                    waits = true;
                    met.come()
                };
                OneEach::during(Place::FallsAsleep, in_line, touch);
                assert!(waits, "it comes in the middle of a step, {name:?}")
            } else {
                touch();
                met.come()
            }
        }
        cx.meet();
        // The beginning and the end of what moves.
        let ends = || (first..first + 64).chain(MIDDLES_END - 64..MIDDLES_END);
        if cx.cpu.0 < 2 {
            let old = ends().find(|page| glances(place(base + page)).is_some());
            assert_eq!(old, None, "the old place is empty, {name:?}");
            if touched < first {
                let next = glances(at(touched + 1));
                assert_eq!(next, Some((around.begins)(touched + 1)), "what comes too")
            }
        }
        cx.meet();
        if mover.is_some() {
            let is_written =
                |page: &usize| BEFORE[before].contains(page) || *page == touched && !around.reads;
            for page in ends()
                .chain([touched, MIDDLES_END])
                .chain(BEFORE[before].iter().copied())
            {
                let is = read(cx, &space, at(page)).expect("it may be read").0;
                let was = if is_written(&page) {
                    byte(page)
                } else {
                    (around.begins)(page)
                };
                assert_eq!(is, was, "page {page} after a move, {name:?}")
            }
            unmap(cx, &space, pages(0, 8 * BLOCK)).expect("room")
        }
        cx.meet();
        drop(space);
        cx.drain();
        cx.meet();
        cx.round_done()
    }
}
fn new_pages_stay_out_of_a_move(cx: &mut Cx) {
    static MET: Meeting = Meeting::new("a touch brings new pages beside a move");
    let around = Around {
        maps: &|cx, space, all| {
            map(cx, space, Some(all.start), all.pages.0, WRITE).expect("room");
        },
        begins: &|_| 0,
        reads: false,
    };
    beside_a_move(cx, &MET, &around)
}

/// How long one CPU takes to move 32 MiB that somebody has touched, while the others have the space too: to the same place in 2 MiB,
/// and to another. The least of all rounds, in ticks for each 2 MiB.
fn moves_in_time(cx: &mut Cx) {
    const BLOCKS: usize = 16;
    let mut least = [u64::MAX; 2];
    for _ in 0..cx.rounds() {
        let space = Active::shared(cx);
        if cx.cpu.0 == 0 {
            let n = BLOCKS * BLOCK;
            map(cx, &space, Some(place(0)), n, WRITE).expect("room");
            fill(cx, &space, 0, n);
            let mut from = 0;
            for (to, least) in [2 * n, 4 * n + 1].into_iter().zip(&mut least) {
                let begin = Cpu::now();
                relocate(cx, &space, pages(from, n), pages(to, n), Leaves::Nothing).expect("room");
                *least = (*least).min((Cpu::now().0 - begin.0) / BLOCKS as u64);
                from = to
            }
        }
        cx.meet();
        drop(space);
        cx.drain();
        cx.meet();
        cx.round_done()
    }
    if cx.cpu.0 == 0 {
        for (out, least) in cx.shared.out[4..].iter().zip(least) {
            out.store(least, Relaxed)
        }
    }
}
