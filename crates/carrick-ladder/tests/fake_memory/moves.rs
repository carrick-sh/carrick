//! What only a fake CPU can force on a mapping that moves: anything at random, no memory at any request, and a kill or a touch at
//! any place in it.
use super::*;
use crate::{
    move_tests::{BLOCK, byte as numbered, fill, moved},
    space_tests::{extend, forget, relocate},
};
use carrick_mem::{Leaves, STEPS_IN_ONE_HOLD};

/// What a page is: whether anybody may write there, and its byte. Or nothing is mapped.
type Page = Option<(bool, u8)>;
/// Four blocks of 2 MiB.
const PAGES: usize = 4 * BLOCK;
/// Where one block meets the next, and where one turn of 64 pages does.
const EDGES: [usize; 14] = [
    0, 1, 63, 64, 300, 511, 512, 513, 1023, 1024, 1025, 1535, 1536, 2047,
];
fn some_page(cx: &mut Cx) -> usize {
    match cx.below(3) {
        0 => cx.below(PAGES),
        _ => EDGES[cx.below(EDGES.len())],
    }
}
/// Any pages of the four blocks: the first, and how many.
fn some_pages(cx: &mut Cx) -> (usize, usize) {
    let (a, b) = (some_page(cx), some_page(cx));
    (a.min(b), a.abs_diff(b) + 1)
}
fn here((first, n): (usize, usize)) -> VaRange {
    pages(first as u64, n)
}
/// Whether all of them are in one mapping.
fn are_one(has: &[Page]) -> bool {
    let may = |page: &Page| page.map(|(may, _)| may);
    may(&has[0]).is_some() && has.iter().all(|page| may(page) == may(&has[0]))
}
/// One random step in a space, beside the list of what it `has`. Gives back a child, if that was the step.
fn any_step(cx: &mut Cx, space: &Space, has: &mut [Page], new: u8) -> Option<Ref<Space>> {
    let some @ (first, n) = some_pages(cx);
    let these = first..first + n;
    let writes = cx.below(4) > 0;
    let rights = if writes { WRITE } else { READ };
    // Sometimes there is none at all, and sometimes it runs out later.
    let refuses = [Refuse::From(cx.below(5) as u32), Refuse::From(u32::MAX)];
    let refuses = refuses[cx.below(3).min(1)];
    let what = cx.below(22);
    // Where a mapping began or ended just now.
    let mut ends = vec![first, first + n];
    let mut child = None;
    match what {
        0 | 1 => {
            let map = |cx: &mut Cx| map(cx, space, Some(here(some).start), n, rights).map(drop);
            match refuses.during(|| map(cx)).0 {
                Ok(()) => has[these].fill(Some((writes, 0))),
                Err(why) => assert_eq!(why, MapError::NoMemory),
            }
        }
        2 | 3 => match refuses.during(|| unmap(cx, space, here(some))).0 {
            Ok(()) => has[these].fill(None),
            Err(why) => assert_eq!(why, MapError::NoMemory),
        },
        4 | 5 if has[these.clone()].iter().all(Option::is_some) => {
            let change = |cx: &mut Cx| protect(cx, space, here(some), Some(rights));
            match refuses.during(|| change(cx)).0 {
                Ok(()) => {
                    let these = has[these].iter_mut().flatten();
                    these.for_each(|(may, _)| *may = writes)
                }
                Err(why) => assert_eq!(why, MapError::NoMemory),
            }
        }
        6 => child = Some(shared_tests::fork(cx, space)),
        7 | 8 => {
            let below = first.checked_sub(1).and_then(|page| has[page]);
            let is_free = has[these.clone()].iter().all(Option::is_none);
            match (
                refuses.during(|| extend(cx, space, here(some))).0,
                below.filter(|_| is_free),
            ) {
                (Ok(()), Some((may, _))) => has[these].fill(Some((may, 0))),
                (Err(MapError::NoMemory), Some(_)) | (Err(MapError::Refused), None) => {}
                (done, _) => panic!("a mapping gets longer: {done:?}, below {below:?}"),
            }
        }
        9..=14 => {
            // To the same place in 2 MiB, or to any. Often it's longer there.
            let shift = [BLOCK * cx.below(4), some_page(cx)][cx.below(2)];
            let to = if cx.below(2) == 0 {
                (first + shift) % PAGES
            } else {
                shift
            };
            let len = (n + [0, cx.below(80)][cx.below(2)]).min(PAGES - to);
            let leaves = [Leaves::Nothing, Leaves::Zeros][cx.below(2)];
            ends.extend([to, to + n, to + len]);
            let apart = first + n <= to || to + len <= first;
            let may = apart && len >= n && are_one(&has[these.clone()]);
            let moves = |cx: &mut Cx| relocate(cx, space, here(some), here((to, len)), leaves);
            match refuses.during(|| moves(cx)).0 {
                Ok(()) => {
                    assert!(may, "a move that can't be: {some:?} to {to}, {len} long");
                    let was = has[these.clone()].to_vec();
                    let zeros = was[0].map(|(may, _)| (may, 0));
                    let left = zeros.filter(|_| leaves == Leaves::Zeros);
                    has[these].fill(left);
                    has[to..to + len].fill(zeros);
                    has[to..to + n].copy_from_slice(&was)
                }
                Err(MapError::Refused) => {
                    assert!(!may, "it refused: {some:?} to {to}, {len} long")
                }
                Err(MapError::NoMemory) => {
                    assert!(may);
                    if first_in(cx, space, here((to, len))).is_none() {
                        has[to..to + len].fill(None)
                    }
                }
                Err(MapError::Killed(_)) => panic!("nobody kills it"),
            }
        }
        15 | 16 => match refuses.during(|| forget(cx, space, here(some))).0 {
            Ok(()) => {
                let these = has[these].iter_mut().flatten();
                these.for_each(|(_, byte)| *byte = 0)
            }
            Err(why) => assert_eq!(why, MapError::NoMemory),
        },
        _ => {
            for _ in 0..1 + cx.below(6) {
                let page = some_page(cx);
                let at = pages(page as u64, 1).start;
                let wrote = shared_tests::write(cx, space, at, new).is_ok();
                let may = has[page].is_some_and(|(may, _)| may);
                assert_eq!(wrote, may, "a write to page {page} after step {what}");
                if may {
                    has[page] = Some((true, new))
                }
            }
        }
    }
    let ends = ends.into_iter().flat_map(|end| [end.wrapping_sub(1), end]);
    let mut look: BTreeSet<_> = ends.filter(|page| *page < PAGES).collect();
    look.extend((0..3).map(|_| cx.below(PAGES)));
    look.extend((0..PAGES).filter(|page| has[*page].is_some_and(|(_, byte)| byte > 0)));
    for page in look {
        assert_eq!(
            byte(cx, space, page as u64),
            has[page].map(|(_, byte)| byte),
            "page {page} after step {what}, {some:?}"
        )
    }
    child
}
/// Relatives do anything at all with what they have mapped, one after the other, and often there is no memory. Moves are in
/// between, to anywhere. Each page is always what a plain list says.
#[test]
fn random_moves_keep_every_byte() {
    alone("moves::random_moves_keep_every_byte", || {
        on(1, 64 << 20, 12, |cx| {
            for round in 0..cx.rounds() {
                let mut all = vec![(Active::own(cx).leave(), vec![None; PAGES])];
                for step in 0..if cfg!(miri) { 40 } else { 600 } {
                    let n = cx.below(all.len());
                    let (space, has) = &mut all[n];
                    let new = (step % 255 + 1) as u8;
                    let child = Active::with(cx, &space.clone(), |cx, space| {
                        any_step(cx, space, has, new)
                    });
                    if let Some(child) = child {
                        let has = has.clone();
                        all.push((child, has))
                    }
                    if all.len() > 4 {
                        all.swap_remove(cx.below(5));
                    }
                    cx.drain()
                }
                drop(all);
                nothing_is_out(cx, &format!("round {round}"));
                cx.round_done()
            }
        })
    })
}

/// Eight pages, on both sides of a block's end. They go to another place in 2 MiB, on both sides of an end too, and a child has all
/// lists. So every kind of memory is asked for: lists of its own, new ones, places for both, and page tables.
const FROM: (usize, usize) = (BLOCK - 3, 8);
const TO: (usize, usize) = (3 * BLOCK - 5, 10);
/// What was at the new place, in some of its pages.
const BEFORE: u8 = 252;
fn before_a_move(cx: &mut Cx) -> (Active, Ref<Space>) {
    let space = Active::own(cx);
    map(cx, &space, Some(here((0, 1)).start), BLOCK + 20, WRITE).expect("room");
    fill(cx, &space, FROM.0, FROM.1);
    map(cx, &space, Some(here(TO).start), 4, WRITE).expect("room");
    let wrote = shared_tests::write(cx, &space, here(TO).start, BEFORE);
    wrote.expect("it may be written");
    let child = shared_tests::fork(cx, &space);
    (space, child)
}
/// All pages are at one place, and none at the other.
fn are_all_at(cx: &mut Cx, space: &Space, to: Option<usize>, name: &str) {
    let first = to.unwrap_or(FROM.0);
    moved(cx, space, FROM.0, FROM.1, first);
    let gone = to.map_or(TO.0 + 4, |_| FROM.0);
    let there = byte(cx, space, gone as u64);
    assert_eq!(there, None, "{name}: a page is at both places")
}
/// Each frame that a move asks for is refused in turn, once alone and once with all that come after it, and so is each piece of the
/// heap. Then every page is where it was. Only a page table may be missing: that comes with the first touch.
#[test]
fn a_move_without_memory() {
    alone("moves::a_move_without_memory", || {
        once(16 << 20, |cx| {
            let mut hoard = Hoard(Default::default());
            let (mut refused, mut went) = (0, 0);
            let shorts = iter::once(None).chain((0..7).map(|size| Some((size, 0))));
            let kinds: [fn(u32) -> Refuse; 2] = [Refuse::Only, Refuse::From];
            for (short, kind) in shorts.flat_map(|short| kinds.map(|kind| (short, kind))) {
                for n in 0.. {
                    let (space, child) = before_a_move(cx);
                    hoard.leave(&mut cx.at, short);
                    let moves =
                        |cx: &mut Cx| relocate(cx, &space, here(FROM), here(TO), Leaves::Nothing);
                    let (done, no) = kind(n).during(|| moves(cx));
                    let name = format!("{:?}, pieces {short:?}: {done:?}", kind(n));
                    match done {
                        Ok(()) => {
                            are_all_at(cx, &space, Some(TO.0), &name);
                            went += u32::from(no)
                        }
                        Err(why) => {
                            assert!(no && why == MapError::NoMemory, "{name}");
                            refused += 1;
                            are_all_at(cx, &space, None, &name);
                            assert_eq!(moves(cx), Ok(()), "{name}, and again");
                            are_all_at(cx, &space, Some(TO.0), &name)
                        }
                    }
                    let child = Active::new(child);
                    moved(cx, &child, FROM.0, FROM.1, FROM.0);
                    let was = byte(cx, &child, TO.0 as u64);
                    assert_eq!(was, Some(BEFORE), "{name}: what a child had");
                    drop((space, child));
                    assert_eq!(finding(cx), Ok(()), "{name}");
                    if !no {
                        break;
                    }
                }
            }
            drop(hoard);
            nothing_is_out(cx, "all that");
            println!("{refused} moves had no memory, and {went} only none for a page table");
            assert!(refused > 10 && went > 0)
        })
    })
}

/// A move finds no memory after it has brought a block to the new place, where nothing was. That block goes again, so as much is in use
/// as before.
#[test]
fn a_move_that_gives_up_leaves_no_block() {
    alone("moves::a_move_that_gives_up_leaves_no_block", || {
        once(16 << 20, |cx| {
            let mut refused = 0;
            for n in 0.. {
                let space = Active::own(cx);
                map(cx, &space, Some(here((0, 1)).start), BLOCK + 20, WRITE).expect("room");
                fill(cx, &space, FROM.0, FROM.1);
                cx.drain();
                let before = left();
                let (done, no) = Refuse::Only(n)
                    .during(|| relocate(cx, &space, here(FROM), here(TO), Leaves::Nothing));
                cx.drain();
                if done.is_err() {
                    refused += 1;
                    assert_eq!(
                        left(),
                        before,
                        "in use after a move without memory, request {n}"
                    )
                }
                drop(space);
                if !no {
                    break;
                }
            }
            println!("{refused} moves had no memory");
            assert!(refused > 1, "one of them has brought a block before");
            nothing_is_out(cx, "all that")
        })
    })
}

/// The same for a long move, which has brought very many blocks by then. While they go again, the others have a turn after each.
#[test]
fn a_long_move_that_gives_up_gives_way() {
    const LEN: usize = 5 * BLOCK;
    alone("moves::a_long_move_that_gives_up_gives_way", || {
        once(32 << 20, |cx| {
            let mut most = 0;
            for n in 0.. {
                let space = Active::own(cx);
                map(cx, &space, Some(here((0, LEN)).start), LEN, WRITE).expect("room");
                (0..LEN)
                    .step_by(50)
                    .for_each(|page| fill(cx, &space, page, 1));
                let (is_refused, mut pauses) = (Cell::new(false), 0);
                let then = || pauses += usize::from(is_refused.get());
                let to = here((8 * BLOCK + 100, LEN));
                let (done, no) = at_each_pause(then, || {
                    Refuse::Only(n).during(|| {
                        let says = || {
                            is_refused.set(true);
                            false
                        };
                        Fake::during_if(Place::Refused, says, || {
                            relocate(cx, &space, here((0, LEN)), to, Leaves::Nothing)
                        })
                    })
                });
                if done.is_err() {
                    most = most.max(pauses)
                }
                drop(space);
                cx.drain();
                if !no {
                    break;
                }
            }
            assert_eq!(most, 5, "how often a move gives way while it gives up");
            nothing_is_out(cx, "all that")
        })
    })
}

/// A page goes from a list that a child has too, and there is no memory for a list of one's own. So it stays there, where nobody sees
/// it. A mapping that gets longer up to there begins with zeros all the same, and so does the end of one that moves there.
#[test]
fn nothing_old_is_seen_again() {
    /// Where the old page is: in the middle of a mapping that is one block long.
    const OLD: usize = 2 * BLOCK + 9;
    alone("moves::nothing_old_is_seen_again", || {
        once(16 << 20, |cx| {
            let old = |cx: &mut Cx| {
                let space = Active::own(cx);
                map(cx, &space, Some(here((2 * BLOCK, 1)).start), 30, WRITE).expect("room");
                fill(cx, &space, OLD, 1);
                let child = shared_tests::fork(cx, &space);
                (space, child)
            };
            // The list is refused, and nothing else is asked for.
            let (space, child) = old(cx);
            let (gone, no) =
                Refuse::From(0).during(|| unmap(cx, &space, here((2 * BLOCK + 5, 25))));
            assert_eq!((gone, no), (Ok(()), true));
            extend(cx, &space, here((2 * BLOCK + 5, 10))).expect("room");
            let is = byte(cx, &space, OLD as u64);
            assert_eq!(is, Some(0), "an old page in a mapping that got longer");
            drop((space, child));

            // The end of the new place is in the block of the old page, and reaches only over a part of what was mapped there.
            let from = here((0, BLOCK));
            let to = here((BLOCK + 5, BLOCK + 10));
            for n in 0.. {
                let (space, child) = old(cx);
                map(cx, &space, Some(from.start), BLOCK, WRITE).expect("room");
                fill(cx, &space, 0, 1);
                let (done, no) =
                    Refuse::Only(n).during(|| relocate(cx, &space, from, to, Leaves::Nothing));
                match done {
                    Ok(()) => {
                        let is = byte(cx, &space, OLD as u64);
                        assert_eq!(is, Some(0), "an old page after a move, request {n}")
                    }
                    Err(why) => assert_eq!((why, no), (MapError::NoMemory, true)),
                }
                drop((space, child));
                cx.drain();
                if !no {
                    break;
                }
            }
            nothing_is_out(cx, "all that")
        })
    })
}

/// The same old page in a block where only a page that nobody has touched is still mapped. That one moves away, so no mapping reaches into
/// the block any more. It goes, and as much is in use as if the old page had gone at once.
#[test]
fn a_block_that_nobody_reaches_goes() {
    const FIRST: usize = 2 * BLOCK;
    alone("moves::a_block_that_nobody_reaches_goes", || {
        once(16 << 20, |cx| {
            let mut in_use = |has_memory: bool| {
                let space = Active::own(cx);
                map(cx, &space, Some(here((FIRST, 1)).start), 2, WRITE).expect("room");
                fill(cx, &space, FIRST + 1, 1);
                let child = shared_tests::fork(cx, &space);
                let more = if has_memory { u32::MAX } else { 0 };
                let (gone, no) =
                    Refuse::From(more).during(|| unmap(cx, &space, here((FIRST + 1, 1))));
                assert_eq!((gone, no), (Ok(()), !has_memory));
                drop(child);
                let to = here((4 * BLOCK, 1));
                relocate(cx, &space, here((FIRST, 1)), to, Leaves::Nothing).expect("room");
                cx.drain();
                let in_use = left();
                drop(space);
                nothing_is_out(cx, "all that");
                in_use
            };
            let [with, without] = [true, false].map(&mut in_use);
            assert_eq!(without, with, "in use after the last mapping has gone")
        })
    })
}

/// A move and a forget go over 13 blocks, and each page there has been touched. That's more than one hold of a spinlock may take, and none
/// takes so much. Nor does any hold of the list of what is mapped, for which the program's other threads wait. A step is a page, an entry of a
/// page table or one of a map.
#[test]
fn no_hold_is_too_long() {
    const LEN: usize = 13 * BLOCK;
    const LIMIT: u64 = STEPS_IN_ONE_HOLD as u64;
    const _: () = assert!(LEN as u64 > LIMIT);
    fn few<R>(what: &str, does: impl FnOnce() -> R) -> R {
        let ((done, spins), sleeps) = Fake::longest_way(|| Fake::longest_hold(does));
        println!("{what} holds a spinlock for {spins} steps at most, and the list for {sleeps}");
        assert!(
            spins <= LIMIT && sleeps <= LIMIT,
            "too many steps in one hold of {what}: {spins}, and {sleeps} for the list"
        );
        done
    }
    alone("moves::no_hold_is_too_long", || {
        once(48 << 20, |cx| {
            let space = Active::own(cx);
            map(cx, &space, Some(here((0, LEN)).start), LEN, WRITE).expect("room");
            fill(cx, &space, 0, LEN);
            // Once as whole blocks, and once page by page.
            let places = [0, 14 * BLOCK, 28 * BLOCK + 5];
            for to in places.windows(2) {
                let [from, to] = [to[0], to[1]].map(|first| here((first, LEN)));
                let done = few("a move", || relocate(cx, &space, from, to, Leaves::Nothing));
                assert_eq!(done, Ok(()))
            }
            let done = few("a forget", || forget(cx, &space, here((places[2], LEN))));
            assert_eq!(done, Ok(()));
            assert_eq!(
                byte(cx, &space, places[2] as u64),
                Some(0),
                "it's forgotten"
            );
            drop(space);
            nothing_is_out(cx, "all that")
        })
    })
}

/// A thread is killed while it moves a long mapping, at places from the first to the last. Either every page is still where it was, or
/// every page has gone. If somebody else has the same memory, it never finds one half here and one there.
#[test]
fn a_kill_leaves_no_half_moved_mapping() {
    static KILLER: Killer = Killer::new("a kill comes in the middle of a move");
    const KILLS: u32 = if cfg!(miri) { 4 } else { 60 };
    const LEN: usize = 3 * BLOCK;
    const TO: usize = 5 * BLOCK;
    alone("moves::a_kill_leaves_no_half_moved_mapping", || {
        on(2, 32 << 20, 0, |cx| {
            if cx.cpu.0 == 1 {
                return KILLER.kills(cx, 2 * KILLS);
            }
            let victim = KILLER.victim(2 * KILLS);
            let some = || (0..LEN).step_by(61).chain([LEN - 1]);
            // At the same place in 2 MiB, and at another.
            for to in [TO + 100, TO] {
                let before = |cx: &mut Cx| {
                    let space = Active::own(cx);
                    map(cx, &space, Some(here((100, LEN)).start), LEN, WRITE).expect("room");
                    for page in some() {
                        fill(cx, &space, 100 + page, 1)
                    }
                    let child = shared_tests::fork(cx, &space);
                    (space, child)
                };
                let moves = |cx: &mut Cx, space: &Space| {
                    relocate(
                        cx,
                        space,
                        here((100, LEN)),
                        here((to, LEN)),
                        Leaves::Nothing,
                    )
                };
                let family = before(cx);
                let (done, looks) = at_look(u32::MAX, || (), || moves(cx, &family.0));
                assert_eq!(done, Ok(()));
                drop(family);
                let mut stopped = 0;
                for n in 0..KILLS {
                    let (space, child) = before(cx);
                    let at = looks * n / KILLS;
                    let (done, _) = victim.dies(cx, at, || (), |cx| moves(cx, &space));
                    let (is, not) = match done {
                        Ok(()) => (to, 100),
                        Err(MapError::Killed(_)) => (100, to),
                        Err(why) => panic!("there is enough: {why:?}"),
                    };
                    stopped += u32::from(is == 100);
                    let name = format!("a kill at {at} of {looks}");
                    let gone = first_in(cx, &space, here((not, LEN)));
                    assert_eq!(gone, None, "a mapping is at both places: {name}");
                    for page in some() {
                        let was = byte(cx, &space, (is + page) as u64);
                        assert_eq!(
                            was,
                            Some(numbered(100 + page)),
                            "a page got lost in the middle of a move: {name}"
                        )
                    }
                    drop((space, child));
                    cx.drain();
                    nothing_is_out(cx, &name)
                }
                println!("{stopped} of {KILLS} kills stopped a move of {looks} looks");
                assert!(stopped > 0, "no kill came in time");
                assert!(stopped < KILLS, "every kill came in time")
            }
        })
    })
}

/// What another CPU does with a page while a mapping moves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Does {
    ReadsNew,
    WritesNew,
    ReadsOld,
    WritesOld,
    /// To a page that stays, in the same block as the first ones that go.
    WritesBeside,
}
/// What the two CPUs are at.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Now {
    Moves,
    Touches,
    HasTouched,
    Over,
}
/// At each of the kernel's looks at a frame in turn, another CPU uses a page of the old place or of the new one. If it has to wait, the
/// move goes on. There is never a hole at the new place, and no write is lost.
#[test]
fn a_touch_at_any_look_of_a_move() {
    use self::Does::{ReadsNew, ReadsOld, WritesBeside, WritesNew, WritesOld};
    static ASKED: Mutex<Option<(Ref<Space>, Does)>> = Mutex::new(None);
    /// The byte that it found or wrote, and `None` if it couldn't.
    static FOUND: Mutex<Option<u8>> = Mutex::new(None);
    static TURN: Turns<Now> = Turns::from(Now::Moves);
    /// The other CPU writes this.
    const WROTE: u8 = 253;
    /// Which of the pages.
    const WHICH: usize = 6;
    const BESIDE: usize = BLOCK - 4;
    /// It may have been before the move or after it.
    fn touches(cx: &mut Cx, space: &Space, does: Does) -> Option<u8> {
        let at = |page: usize| pages(page as u64, 1).start;
        let write = |cx: &mut Cx, page| {
            let done = shared_tests::write(cx, space, at(page), WROTE);
            done.is_ok().then_some(WROTE)
        };
        let read = |cx: &mut Cx, page| {
            shared_tests::read(cx, space, at(page))
                .ok()
                .map(|(is, _)| is)
        };
        match does {
            ReadsNew => read(cx, TO.0 + WHICH),
            WritesNew => write(cx, TO.0 + WHICH),
            ReadsOld => read(cx, FROM.0 + WHICH),
            WritesOld => write(cx, FROM.0 + WHICH),
            WritesBeside => write(cx, BESIDE),
        }
    }
    alone("moves::a_touch_at_any_look_of_a_move", || {
        on(2, 16 << 20, 0, |cx| {
            if cx.cpu.0 == 1 {
                while TURN.until(|now| matches!(now, Now::Touches | Now::Over)) == Now::Touches {
                    let asked = ASKED.lock().expect("a panic ends the process").take();
                    let (space, does) = asked.expect("it was asked");
                    let goes_on = || TURN.goes_to(Now::Moves);
                    let found = OneEach::during(Place::FallsAsleep, goes_on, || {
                        Active::with(cx, &space, |cx, space| touches(cx, space, does))
                    });
                    *FOUND.lock().expect("a panic ends the process") = found;
                    drop(space);
                    cx.drain();
                    TURN.goes_to(Now::HasTouched)
                }
                return;
            }
            let (mut met, mut waited) = (0, 0);
            for does in [ReadsNew, WritesNew, ReadsOld, WritesOld, WritesBeside] {
                for n in 0.. {
                    let name = format!("{does:?} at look {n}");
                    let (space, child) = before_a_move(cx);
                    map(cx, &space, Some(here(TO).start), TO.1, WRITE).expect("room");
                    fill(cx, &space, BESIDE, 1);
                    let new =
                        shared_tests::write(cx, &space, here((TO.0 + WHICH, 1)).start, BEFORE);
                    new.expect("it may be written");
                    let space = space.leave();
                    *ASKED.lock().expect("a panic ends the process") = Some((space.clone(), does));
                    let came = Rc::new(Cell::new(None));
                    let comes = {
                        let came = came.clone();
                        move || {
                            // While it has the machine's memory, it can't wait for anybody who needs some.
                            let may = !OneEach::has_the_memory();
                            if may {
                                TURN.goes_to(Now::Touches);
                                came.set(Some(TURN.until(|now| now != Now::Touches)))
                            }
                        }
                    };
                    let (done, looks) = at_look(n, comes, || {
                        relocate(cx, &space, here(FROM), here(TO), Leaves::Nothing)
                    });
                    assert_eq!(done, Ok(()));
                    match came.get() {
                        None => TURN.goes_to(Now::Touches),
                        Some(now) => {
                            met += 1;
                            waited += u32::from(now == Now::Moves)
                        }
                    }
                    TURN.until(|now| now == Now::HasTouched);
                    TURN.goes_to(Now::Moves);
                    let found = FOUND.lock().expect("a panic ends the process").take();
                    let (is, beside) = Active::with(cx, &space, |cx, space| {
                        let new = byte(cx, space, (TO.0 + WHICH) as u64);
                        (new, byte(cx, space, BESIDE as u64))
                    });
                    let moved = Some(numbered(FROM.0 + WHICH));
                    let good = match does {
                        ReadsNew => (found == Some(BEFORE) || found == moved) && is == moved,
                        WritesNew => found == Some(WROTE) && (is == found || is == moved),
                        ReadsOld => (found == moved || found.is_none()) && is == moved,
                        // What it could still write went along.
                        WritesOld => is == found.or(moved),
                        WritesBeside => found == Some(WROTE) && beside == found && is == moved,
                    };
                    assert!(
                        good,
                        "it met a move: {name}, found {found:?}, and then {is:?}"
                    );
                    drop((space, child));
                    cx.drain();
                    nothing_is_out(cx, &name);
                    if n > looks {
                        break;
                    }
                }
            }
            TURN.goes_to(Now::Over);
            println!("{met} touches came in the middle, and {waited} of them had to wait");
            assert!(waited > 100, "only {waited} had to wait")
        })
    })
}
