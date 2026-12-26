//! Pages that came along with another one and that nobody has used: `space/unused.rs` of `carrick-mem`. They go back before anybody
//! hears that there is no memory.
use super::*;
use crate::space_tests::relocate;
use carrick_mem::{Leaves, Part};
use std::sync::atomic::AtomicBool;

/// In little memory, because the fake CPU looks at every page after each fault.
#[test]
fn whoever_needs_memory_gets_what_came_along() {
    alone("unused::whoever_needs_memory_gets_what_came_along", || {
        once(
            SMALL,
            new_pages_tests::whoever_needs_memory_gets_what_came_along,
        )
    })
}
#[test]
fn a_change_gets_what_came_along() {
    alone("unused::a_change_gets_what_came_along", || {
        once(SMALL, new_pages_tests::a_change_gets_what_came_along)
    })
}
#[test]
fn somebody_writes_as_a_page_goes() {
    alone("unused::somebody_writes_as_a_page_goes", || {
        on(2, SMALL, 3, |cx| {
            new_pages_tests::somebody_writes_as_a_page_goes(cx);
            cx.meet();
            if cx.cpu.0 == 0 {
                nothing_is_out(cx, "all that")
            }
            cx.meet()
        })
    })
}

/// So many pages came along in a space that has [`begun`] with this many.
const BEGUN: u64 = 9;
const CAME_ALONG: usize = 7;
/// Takes one frame after the other until there is none.
fn as_many_as_there_are(cx: &mut Cx) -> Vec<Counted<Fake>> {
    iter::from_fn(|| memory().frames.take(&mut cx.at).ok()).collect()
}
/// Three programs have pages that came along, and none of them runs just now. A fourth one gets those of all three.
#[test]
fn every_program_gives_them_back() {
    alone("unused::every_program_gives_them_back", || {
        once(SMALL, |cx| {
            let spaces = [(); 3].map(|()| begun(cx, BEGUN).leave());
            let others = all_frames(cx);
            let came = as_many_as_there_are(cx);
            assert_eq!(came.len(), 3 * CAME_ALONG, "pages that came back");
            for space in &spaces {
                Active::with(cx, space, |_, _| {
                    let there: Vec<_> = (0..16).map(glances).collect();
                    let wants: Vec<_> = (0..16).map(|page| (page < BEGUN).then_some(1)).collect();
                    assert_eq!(there, wants, "what the program has now")
                })
            }
            drop((spaces, others, came));
            nothing_is_out(cx, "all that")
        })
    })
}
fn glances(page: u64) -> Option<u8> {
    shared_tests::glances(pages(page, 1).start)
}
/// Which of these the program that runs here has.
fn has(pages: Range<u64>) -> impl Iterator<Item = u64> {
    pages.filter(|page| glances(*page).is_some())
}
/// A program and its child have the same pages, and some of them came along. While both live, none of those goes: it would bring no
/// memory. Once one of the two has ended, the other one's go, whichever it is. It's the same if the child has written to one of its
/// pages, and so has a list of its own.
#[test]
fn what_a_child_has_too_stays() {
    alone("unused::what_a_child_has_too_stays", || {
        once(SMALL, |cx| {
            for (own_list, parent_ends) in
                [(false, false), (false, true), (true, false), (true, true)]
            {
                let name = format!("own list: {own_list}, the parent ends: {parent_ends}");
                let parent = begun(cx, BEGUN);
                let child = shared_tests::fork(cx, &parent);
                let parent = parent.leave();
                Active::with(cx, &child, |cx, child| {
                    // Its page tables are there before memory runs out.
                    let was = shared_tests::read(cx, child, pages(12, 1).start);
                    assert_eq!(was.expect("it may be read").0, 0);
                    if own_list {
                        write(cx, child, pages(0, 1).start, 2).expect("it may be written");
                    }
                });
                let others = all_frames(cx);
                let before = left();
                let more = memory().frames.take(&mut cx.at);
                assert_eq!(
                    more.map(drop),
                    Err(NoMemory),
                    "there was memory, of pages that two have: {name}"
                );
                cx.drain();
                assert_eq!(left(), before, "something went: {name}");
                for space in [&parent, &child] {
                    Active::with(cx, space, |_, _| {
                        assert_eq!(glances(12), Some(0), "a page went for nothing: {name}")
                    })
                }
                let (stays, ends) = if parent_ends {
                    (child, parent)
                } else {
                    (parent, child)
                };
                drop(ends);
                cx.drain();
                let its_own = all_frames(cx);
                let came = as_many_as_there_are(cx);
                assert_eq!(came.len(), CAME_ALONG, "pages that came back: {name}");
                drop((stays, others, its_own, came));
                nothing_is_out(cx, &name)
            }
        })
    })
}
/// The pages of 2 MiB that bring all others along.
const BRING_ALL: [u64; 14] = [0, 1, 2, 4, 8, 16, 32, 64, 128, 192, 256, 320, 384, 448];
/// A thread that finds no memory looks at 512 pages that came along in one program. It gives its CPU away in the middle of that. If
/// it's killed, it ends after the 64 pages at hand. All that the program has written is there, wherever that was.
#[test]
fn a_kill_ends_a_look_within_a_turn() {
    static KILLER: Killer = Killer::new("a kill comes while somebody looks for unused pages");
    const KILLS: u32 = if cfg!(miri) { 2 } else { 40 };
    /// Each page is looked at twice, and each has four page tables on the way to its entry.
    const TURN: u32 = 64 * (2 + 4);
    /// A frame that goes back is looked at so often.
    const BACK: u32 = 3;
    alone("unused::a_kill_ends_a_look_within_a_turn", || {
        on(2, SMALL, 0, |cx| {
            if cx.cpu.0 == 1 {
                return KILLER.kills(cx, KILLS);
            }
            let before = |cx: &mut Cx| {
                let space = Active::own(cx);
                map(cx, &space, Some(pages(0, 1).start), 512, WRITE).expect("room");
                for page in BRING_ALL {
                    write(cx, &space, pages(page, 1).start, 3).expect("it may be written");
                }
                assert!(has(0..512).eq(0..512), "they came along");
                (space, all_frames(cx))
            };
            let looks_for_one = |cx: &mut Cx| memory().frames.take(&mut cx.at).map(drop);
            let both = before(cx);
            let mut pauses = 0;
            let (done, looks) = at_look(
                u32::MAX,
                || (),
                || at_each_pause(|| pauses += 1, || looks_for_one(cx)),
            );
            assert_eq!(done, Ok(()));
            assert_eq!(pauses, 2, "after 512 pages, and once more in the end");
            assert!(has(0..512).eq(BRING_ALL));
            drop(both);
            cx.drain();
            let victim = KILLER.victim(KILLS);
            let (mut most, mut all_stay) = (0, 0);
            for n in 0..KILLS {
                let (space, others) = before(cx);
                let at = looks / KILLS * n;
                let (_, more) = victim.dies(cx, at, || (), looks_for_one);
                most = most.max(more);
                let stay: Vec<_> = has(0..512).collect();
                let went = 512 - stay.len() as u32;
                assert!(
                    more <= TURN + BACK * went,
                    "{more} looks after a kill at {at} of {looks}, and {went} pages went"
                );
                all_stay += stay.len();
                assert!(stay.len() % 64 != 0 || stay.len() == 512, "{stay:?}");
                for page in BRING_ALL {
                    assert_eq!(glances(page), Some(3), "page {page}, a kill at {at}")
                }
                drop((space, others));
                cx.drain();
                nothing_is_out(cx, "a kill")
            }
            println!("at most {most} looks of {looks} after a kill, and {all_stay} pages stayed")
        })
    })
}
/// A program has touched one page here and there, and only its first pages came along. Whoever needs memory looks at all its blocks, and
/// gives its CPU away in the middle of that too.
#[test]
fn a_look_over_many_blocks_pauses() {
    /// Each takes 3 frames: a page, its list and its page table.
    const BLOCKS: u64 = 200;
    alone("unused::a_look_over_many_blocks_pauses", || {
        once(SMALL, |cx| {
            let space = Active::own(cx);
            let all = pages(0, 512 * BLOCKS as usize);
            map(cx, &space, Some(all.start), all.pages.0, WRITE).expect("room");
            let others = (1..BLOCKS).map(|block| 512 * block);
            for page in (0..BEGUN).chain(others) {
                write(cx, &space, pages(page, 1).start, 1).expect("it may be written");
            }
            let others = all_frames(cx);
            let mut pauses = 0;
            let one = at_each_pause(|| pauses += 1, || memory().frames.take(&mut cx.at));
            assert!(one.is_ok(), "there are {CAME_ALONG}");
            assert_eq!(pauses, 2, "once on its way, and once in the end");
            drop((one, others, space));
            nothing_is_out(cx, "a look over many blocks")
        })
    })
}
/// A fork finds no memory somewhere: for the child's space, or for a place in its lists, where it can't look for any itself. It gets a page
/// that came along, and goes on.
#[test]
fn a_fork_gets_what_came_along() {
    /// Each is a piece of the heap, and only [`Hoard::ENOUGH`] of them are free.
    const MAPPINGS: u64 = 120;
    alone("unused::a_fork_gets_what_came_along", || {
        once(SMALL, |cx| {
            // With none left it looks at once, and then there is enough for all of it. With a few it comes as far as the lists.
            for frames in 0..6 {
                let mut hoard = Hoard(Default::default());
                let space = begun(cx, BEGUN);
                for page in 0..MAPPINGS {
                    let rights = [READ, WRITE][page as usize % 2];
                    let at = pages(1000 + page, 1).start;
                    map(cx, &space, Some(at), 1, rights).expect("room");
                }
                hoard.leave(&mut cx.at, None);
                let mut others = all_frames(cx);
                drop(others.split_off(others.len() - frames));
                cx.drain();
                let child = space.duplicate(&mut cx.at, &cx.me, |_| Goes::Too);
                let Ok(child) = child else {
                    panic!("a fork was refused, with {frames} frames and {CAME_ALONG} unused pages")
                };
                Active::with(cx, &child, |cx, child| {
                    for page in 0..MAPPINGS {
                        let is = first_in(cx, child, pages(1000 + page, 1));
                        assert!(is.is_some(), "mapping {page} of the child")
                    }
                });
                drop((child, space, others, hoard));
                nothing_is_out(cx, "a fork")
            }
        })
    })
}
/// A touch would like 16 pages, finds no memory, and waits, because some is on its way. Then it gets 16. Each has an owner of its own,
/// so each goes back by itself.
#[test]
fn a_touch_in_line_gets_pages_and_no_run() {
    static BEGINS: AtomicU32 = AtomicU32::new(0);
    alone("unused::a_touch_in_line_gets_pages_and_no_run", || {
        on(2, SMALL, 0, |cx| {
            if cx.cpu.0 == 1 {
                let space = begun(cx, 16);
                // Whatever came back to this CPU meanwhile. The other one waits for that.
                cx.drain();
                cx.meet();
                while BEGINS.load(Acquire) == 0 {
                    thread::yield_now()
                }
                write(cx, &space, pages(16, 1).start, 1).expect("some was on its way");
                assert!(has(16..64).eq(16..32), "pages for one that waited");
                for page in 16..32 {
                    unmap(cx, &space, pages(page, 1)).expect("it's mapped");
                    cx.drain()
                }
                drop(space);
                cx.drain();
                cx.meet()
            } else {
                // A child that has never run has no page tables. So the first that comes back of it is all of its pages in one.
                let parent = Active::new(large(cx, 512));
                let gives = shared_tests::fork(cx, &parent);
                drop(parent);
                cx.meet();
                let all = all_frames(cx);
                // From here on they are on this CPU's list.
                drop(gives);
                BEGINS.store(1, Release);
                while !FakeCpu::sleeps(CpuId(1)) {
                    thread::yield_now()
                }
                cx.drain();
                cx.meet();
                drop(all);
                nothing_is_out(cx, "a touch that waited")
            }
            cx.meet()
        })
    })
}
/// A thread has 8 frames for a page that it needs and 7 that it would like. Before it puts them there, the program has a child, and
/// all other memory is gone. Now the thread needs a list of its own too, and gets it from what it would only have liked.
#[test]
fn a_touch_gives_back_what_it_may_not_need() {
    static BOTH: Meeting = Meeting::new("a fork comes while a touch has frames");
    alone("unused::a_touch_gives_back_what_it_may_not_need", || {
        on(2, SMALL, 0, |cx| {
            let space = (cx.cpu.0 == 0).then(|| begun(cx, 8).leave());
            let space = Active::new(space_tests::from_the_first(cx, space));
            let has = if cx.cpu.0 == 1 {
                let mut both = BOTH.stays(1);
                let has_frames = Place::Counts(Count::FrameOut);
                let at = pages(8, 1).start;
                OneEach::during(has_frames, || both.stay(), || write(cx, &space, at, 5))
                    .expect("it has the memory itself");
                assert_eq!(glances(8), Some(5));
                None
            } else {
                let mut both = BOTH.comes(1);
                both.wait();
                let child = shared_tests::fork(cx, &space);
                let all = all_frames(cx);
                both.come();
                Some((child, all))
            };
            cx.meet();
            drop((has, space));
            cx.drain();
            cx.meet();
            if cx.cpu.0 == 0 {
                nothing_is_out(cx, "a touch beside a fork")
            }
            cx.meet()
        })
    })
}
/// Two CPUs find no memory. One of them looks for pages that came along, and the other one waits until that is over. Then there is
/// memory for both.
#[test]
fn two_are_refused_at_once() {
    static BOTH: Meeting = Meeting::new("a second one needs memory while the first one looks");
    alone("unused::two_are_refused_at_once", || {
        on(2, SMALL, 0, |cx| {
            let one = |cx: &mut Cx| memory().frames.take(&mut cx.at).expect("there are 7");
            if cx.cpu.0 == 0 {
                let space = begun(cx, BEGUN);
                let others = all_frames(cx);
                let mut both = BOTH.stays(1);
                let entries_are_gone = Place::Counts(Count::Flush);
                let mine = OneEach::during(entries_are_gone, || both.stay(), || one(cx));
                cx.meet();
                let rest = as_many_as_there_are(cx);
                assert_eq!(rest.len(), CAME_ALONG - 2, "what is left for others");
                cx.meet();
                cx.meet();
                drop((mine, rest, others, space));
                nothing_is_out(cx, "both")
            } else {
                let mut both = BOTH.comes(1);
                both.wait();
                let mine = OneEach::during(Place::HasToWait, || both.come(), || one(cx));
                cx.meet();
                cx.meet();
                drop(mine);
                cx.drain();
                cx.meet()
            }
            cx.meet()
        })
    })
}
/// Somebody finds no memory, and no page that came along. Before it stands in line, some memory comes back, another program gets pages
/// that come along, and somebody takes the rest. So it looks once more, and gets one of those.
#[test]
fn whoever_has_looked_looks_again() {
    static BOTH: Meeting = Meeting::new("pages come along with others after a look for them");
    alone("unused::whoever_has_looked_looks_again", || {
        on(2, SMALL, 0, |cx| {
            if cx.cpu.0 == 1 {
                cx.drain();
                cx.meet();
                // Nobody has an unused page now, and the kernel knows that.
                assert_eq!(memory().frames.take(&mut cx.at).map(drop), Err(NoMemory));
                cx.meet();
                let mut both = BOTH.stays(1);
                let mut opens = 0;
                // The lock of the free frames: once to find none, and once more to hear that no page came along.
                let has_looked = || {
                    opens += 1;
                    let has_looked = opens == 2;
                    if has_looked {
                        both.stay()
                    }
                    has_looked
                };
                let one = OneEach::during_if(Place::Opens, has_looked, || {
                    memory().frames.take(&mut cx.at)
                });
                assert!(one.is_ok(), "it was refused, and there are {CAME_ALONG}");
                drop(one);
                cx.drain();
                cx.meet()
            } else {
                let space = begun(cx, 8);
                let others = all_frames(cx);
                cx.meet();
                cx.meet();
                let mut both = BOTH.comes(1);
                both.wait();
                drop(others);
                cx.drain();
                assert_eq!(brings(cx, &space, 8), 8, "there is enough memory");
                let others = all_frames(cx);
                both.come();
                cx.meet();
                drop((others, space));
                nothing_is_out(cx, "a second look")
            }
            cx.meet()
        })
    })
}
/// Somebody looks through one space, and has to wait for the next one's list. The first one's program ends meanwhile, and its memory comes
/// back at once. If that program was refused a page, everybody in line for memory waits for it. And a fork in line has a list, maybe the
/// one that is waited for here.
#[test]
fn a_look_has_one_space_at_a_time() {
    /// 1 once the older space's list is held, 2 once somebody waits for it, and 3 when the newer one has gone.
    static STEP: AtomicU32 = AtomicU32::new(0);
    /// Of the newer space, where a look begins.
    const PAGES: u64 = 16;
    fn comes_to(step: u32) {
        while STEP.load(Acquire) < step {
            thread::yield_now()
        }
    }
    alone("unused::a_look_has_one_space_at_a_time", || {
        on(3, SMALL, 0, |cx| {
            let second = (cx.cpu.0 == 0).then(|| begun(cx, BEGUN).leave());
            // Its program has used all that came along. Whoever looks finds that out.
            let first = (cx.cpu.0 == 0).then(|| begun(cx, PAGES).leave());
            let first = space_tests::from_the_first(cx, first);
            match cx.cpu.0 {
                0 => {
                    drop(first);
                    let second = Active::new(second.expect("this CPU has made it"));
                    let others = all_frames(cx);
                    cx.meet();
                    let is_held = || {
                        STEP.store(1, Release);
                        comes_to(3)
                    };
                    let entry_is_out = Place::Counts(Count::Flush);
                    OneEach::during(entry_is_out, is_held, || unmap(cx, &second, pages(0, 1)))
                        .expect("it's mapped");
                    cx.meet();
                    drop((others, second));
                    nothing_is_out(cx, "a look through two spaces")
                }
                1 => {
                    drop(first);
                    cx.drain();
                    cx.meet();
                    comes_to(1);
                    let waits = || STEP.store(2, Release);
                    let one = OneEach::during(Place::HasToWait, waits, || {
                        memory().frames.take(&mut cx.at)
                    });
                    drop(one.expect("some came along in the second"));
                    cx.drain();
                    cx.meet()
                }
                _ => {
                    cx.meet();
                    comes_to(2);
                    while !FakeCpu::sleeps(CpuId(1)) {
                        thread::yield_now()
                    }
                    let [frames, ..] = left();
                    drop(first);
                    cx.drain();
                    let [stay, ..] = left();
                    assert!(
                        stay + PAGES <= frames,
                        "a space that somebody has looked through keeps {stay} of {frames} frames"
                    );
                    STEP.store(3, Release);
                    cx.meet()
                }
            }
            cx.meet()
        })
    })
}
/// Pages that came along move away with their mapping, and whoever finds no memory gets them all the same: from another place in the
/// same turn, from another turn, and from another block.
#[test]
fn what_came_along_may_have_moved() {
    alone("unused::what_came_along_may_have_moved", || {
        once(SMALL, |cx| {
            for to in [32, 100, 512 + 70] {
                let space = begun(cx, BEGUN);
                relocate(cx, &space, pages(0, 16), pages(to, 16), Leaves::Nothing)
                    .expect("there is memory");
                let others = all_frames(cx);
                let came = as_many_as_there_are(cx);
                assert_eq!(came.len(), CAME_ALONG, "pages that moved to {to} first");
                let there: Vec<_> = has(to..to + 16).collect();
                let wants: Vec<_> = (to..to + BEGUN).collect();
                assert_eq!(there, wants, "what the program has now");
                drop((space.leave(), others, came));
                nothing_is_out(cx, "all that")
            }
        })
    })
}
/// A touch has 8 frames, and hasn't put them into its space yet. Somebody finds no memory just then, and nobody has an unused page.
/// Then the pages are there, and whoever needs memory next gets those that came along.
#[test]
fn pages_come_along_after_a_look() {
    static BOTH: Meeting = Meeting::new("a look comes while a touch has frames");
    alone("unused::pages_come_along_after_a_look", || {
        on(2, SMALL, 0, |cx| {
            if cx.cpu.0 == 1 {
                let space = begun(cx, 8);
                cx.drain();
                cx.meet();
                let mut both = BOTH.stays(1);
                let has_frames = Place::Counts(Count::FrameOut);
                let at = pages(8, 1).start;
                OneEach::during(has_frames, || both.stay(), || write(cx, &space, at, 1))
                    .expect("it has its memory");
                cx.drain();
                assert!(has(0..64).eq(0..16), "8 pages come together");
                cx.meet();
                cx.meet();
                assert!(has(0..64).eq(0..BEGUN), "what the program has now");
                drop(space);
                cx.drain();
                cx.meet()
            } else {
                cx.drain();
                cx.meet();
                let mut both = BOTH.comes(1);
                both.wait();
                let others = all_frames(cx);
                assert_eq!(memory().frames.take(&mut cx.at).map(drop), Err(NoMemory));
                both.come();
                cx.meet();
                let came = as_many_as_there_are(cx);
                assert_eq!(came.len(), CAME_ALONG, "pages that came after a look");
                cx.meet();
                cx.meet();
                drop((others, came));
                nothing_is_out(cx, "a look before the pages")
            }
            cx.meet()
        })
    })
}
/// Where the last pages of a [`long`] space are.
const FAR: u64 = 512 * 200;
/// A space with one page in each of so many blocks that a look for unused ones gives way once before it comes to the last block. There
/// so many have been touched in order. In front of the first page there is room.
fn long(cx: &mut Cx, there: u64) -> Active {
    let space = Active::own(cx);
    let all = pages(0, FAR as usize + 512);
    map(cx, &space, Some(all.start), all.pages.0, WRITE).expect("room");
    let others = (0..FAR).step_by(512).map(|block| block + 100);
    for page in others.chain(FAR..FAR + there) {
        write(cx, &space, pages(page, 1).start, 1).expect("it may be written");
    }
    space
}
/// So many pages move from one place to the other.
fn moves(cx: &mut Cx, space: &Space, n: usize, [from, to]: [u64; 2]) {
    let done = relocate(cx, space, pages(from, n), pages(to, n), Leaves::Nothing);
    done.expect("it needs no memory")
}
/// The one that comes does so once, as `body` gives way for the first time.
fn at_first_pause<R>(both: &Meeting, body: impl FnOnce() -> R) -> R {
    let mut both = both.stays(1);
    at_each_of(1, || both.stay(), body)
}
/// Calls `then` each of the first `n` times that `body` gives way.
fn at_each_of<R>(n: u32, mut then: impl FnMut(), body: impl FnOnce() -> R) -> R {
    let mut pauses = 0;
    let counts = || {
        pauses += 1;
        if pauses <= n {
            then()
        }
    };
    at_each_pause(counts, body)
}
/// Somebody looks for unused pages, and gives way in the middle of a space. Just then its program moves some to where the look has been.
/// Whoever needs memory gets them all the same.
#[test]
fn pages_move_past_a_look() {
    static BOTH: Meeting = Meeting::new("a move comes in the middle of a look");
    alone("unused::pages_move_past_a_look", || {
        on(2, SMALL, 0, |cx| {
            if cx.cpu.0 == 1 {
                let space = long(cx, BEGUN);
                cx.drain();
                cx.meet();
                let mut both = BOTH.comes(1);
                both.wait();
                moves(cx, &space, 16, [FAR, 0]);
                cx.drain();
                both.come();
                cx.meet();
                let there: Vec<_> = has(0..16).collect();
                let wants: Vec<_> = (0..BEGUN).collect();
                assert_eq!(there, wants, "pages that moved past a look");
                drop(space);
                cx.drain();
                cx.meet()
            } else {
                cx.drain();
                cx.meet();
                let others = all_frames(cx);
                let came = at_first_pause(&BOTH, || as_many_as_there_are(cx));
                cx.meet();
                cx.meet();
                drop((others, came));
                nothing_is_out(cx, "a move beside a look")
            }
            cx.meet()
        })
    })
}
/// Somebody looks for unused pages, each time that a move gives way. Some of them are at the old place then, and others are at the new one or
/// don't move at all. All of them go back, and the move goes on to its end. Every page that the program has used is at the new place.
#[test]
fn a_look_beside_a_move() {
    const BLOCK: u64 = 512;
    /// It begins in the first of three blocks and ends in the last one. Each of them has pages that came along.
    const FROM: (u64, usize) = (6, 2 * BLOCK as usize + 12);
    static BOTH: Meeting = Meeting::new("a look comes in the middle of a move");
    // How many pages further on in its block the new place begins, and how often the move gives way before.
    const WHEN: [(u64, u32); 3] = [(0, 0), (3, 0), (3, 1)];
    alone("unused::a_look_beside_a_move", || {
        on(2, 8 << 20, 0, |cx| {
            let mut stays = (cx.cpu.0 == 1).then(|| BOTH.stays(3));
            let mut comes = (cx.cpu.0 == 0).then(|| BOTH.comes(3));
            for (shift, before) in WHEN {
                let to = 4 * BLOCK + FROM.0 + shift;
                if let Some(both) = &mut stays {
                    let space = Active::own(cx);
                    map(cx, &space, Some(pages(0, 1).start), 3 * 512, WRITE).expect("room");
                    let used =
                        || (0..3).flat_map(|block| (0..BEGUN).map(move |n| block * BLOCK + n));
                    for page in used() {
                        write(cx, &space, pages(page, 1).start, 1).expect("it may be written");
                    }
                    cx.drain();
                    cx.meet();
                    let mut pauses = 0;
                    let stay = || {
                        if pauses == before {
                            both.stay()
                        }
                        pauses += 1
                    };
                    let [old, new] = [FROM.0, to].map(|first| pages(first, FROM.1));
                    let done =
                        at_each_pause(stay, || relocate(cx, &space, old, new, Leaves::Nothing));
                    assert_eq!(done, Ok(()));
                    let moves = |page: &u64| (FROM.0..FROM.0 + FROM.1 as u64).contains(page);
                    let is_at = |page: u64| {
                        if moves(&page) {
                            page - FROM.0 + to
                        } else {
                            page
                        }
                    };
                    let mut wants: Vec<_> = used().map(is_at).collect();
                    wants.sort_unstable();
                    // A page without an entry comes back with a touch, and one that isn't there would be zeros.
                    let there = |page: &u64| byte(cx, &space, *page).is_some_and(|byte| byte == 1);
                    let there: Vec<_> = (0..8 * BLOCK).filter(there).collect();
                    assert_eq!(there, wants, "what the program has used");
                    drop(space);
                    cx.drain();
                    cx.meet()
                } else if let Some(both) = &mut comes {
                    cx.drain();
                    cx.meet();
                    both.wait();
                    let others = all_frames(cx);
                    let came = as_many_as_there_are(cx);
                    let went = came.len();
                    drop((others, came));
                    cx.drain();
                    both.come();
                    assert_eq!(went, 3 * CAME_ALONG, "pages that came back");
                    cx.meet();
                    nothing_is_out(cx, "a look beside a move")
                }
                cx.meet()
            }
        })
    })
}
/// A program and its child have the same pages, and some of them came along. The child has written to these pages. So for the blocks
/// around those, each of the two has a list of its own.
fn long_with_a_child(cx: &mut Cx, writes: &[u64]) -> (Active, Ref<Space>) {
    let parent = long(cx, BEGUN);
    let child = shared_tests::fork(cx, &parent);
    let parent = parent.leave();
    Active::with(cx, &child, |cx, child| {
        for page in writes {
            write(cx, child, pages(*page, 1).start, 2).expect("it may be written");
        }
    });
    cx.drain();
    (Active::new(parent), child)
}
/// The same with pages that a child has too. Whoever looks comes to the child first, and the child moves its pages past him. Then he comes
/// to the parent, and it does the same. He has seen none of them. Now the child unmaps its own, so the parent's could go back.
#[test]
fn pages_of_two_move_past_a_look() {
    static BOTH: Meeting = Meeting::new("a move and an end come in the middle of a look");
    alone("unused::pages_of_two_move_past_a_look", || {
        on(2, SMALL, 0, |cx| {
            if cx.cpu.0 == 1 {
                // One page of each stays where the others were, and with it a list and a page table. So no memory comes back but the pages.
                let stays = FAR + 100;
                let (parent, child) = long_with_a_child(cx, &[100, FAR, stays]);
                write(cx, &parent, pages(stays, 1).start, 1).expect("it may be written");
                cx.drain();
                cx.meet();
                let mut both = BOTH.comes(2);
                both.wait();
                let parent = parent.leave();
                Active::with(cx, &child, |cx, child| moves(cx, child, 16, [FAR, 0]));
                cx.drain();
                both.come();
                both.wait();
                let parent = Active::new(parent);
                moves(cx, &parent, 16, [FAR, 0]);
                unmap(cx, &child, pages(BEGUN, CAME_ALONG)).expect("it's mapped");
                cx.drain();
                both.come();
                cx.meet();
                let there: Vec<_> = has(0..16).collect();
                let wants: Vec<_> = (0..BEGUN).collect();
                assert_eq!(
                    there, wants,
                    "pages that moved past a look, and had two owners"
                );
                drop((parent, child));
                cx.drain();
                cx.meet()
            } else {
                cx.drain();
                cx.meet();
                let others = all_frames(cx);
                let mut both = BOTH.stays(2);
                let came = at_each_of(2, || both.stay(), || as_many_as_there_are(cx));
                cx.meet();
                cx.meet();
                drop((others, came));
                nothing_is_out(cx, "two moves and an end beside a look")
            }
            cx.meet()
        })
    })
}
/// A program moves pages to and fro that a child has too: some of a block, or all of it with its list. They can't go back, wherever they
/// are. So whoever needs memory looks once, and is refused. If he looked again because of each move, he would do so as long as the
/// program goes on.
#[test]
fn nobody_looks_again_for_pages_of_two() {
    static BOTH: Meeting = Meeting::new("pages of two move in the middle of a look");
    /// One in each of the two spaces.
    const PAUSES: u32 = 2;
    /// How many pages go where, and which the child has written to before.
    const WAYS: [(usize, u64, &[u64]); 2] = [(16, 0, &[100, FAR]), (512, FAR + 1024, &[])];
    alone("unused::nobody_looks_again_for_pages_of_two", || {
        on(2, SMALL, 0, |cx| {
            let all = PAUSES * WAYS.len() as u32;
            let mut comes = (cx.cpu.0 == 1).then(|| BOTH.comes(all));
            let mut stays = (cx.cpu.0 == 0).then(|| BOTH.stays(all));
            for (n, there, writes) in WAYS {
                if let Some(both) = &mut comes {
                    let (parent, child) = long_with_a_child(cx, writes);
                    // It's the child that moves them. If it hasn't written, it has no page table that could come back.
                    let (parent, child) = (parent.leave(), Active::new(child));
                    cx.meet();
                    for way in [[FAR, there], [there, FAR]] {
                        both.wait();
                        moves(cx, &child, n, way);
                        cx.drain();
                        both.come()
                    }
                    cx.meet();
                    drop((parent, child));
                    cx.drain();
                    cx.meet()
                }
                if let Some(both) = &mut stays {
                    cx.drain();
                    cx.meet();
                    let others = all_frames(cx);
                    let mut pauses = 0;
                    let looks_on = || {
                        pauses += 1;
                        assert!(
                            pauses <= PAUSES,
                            "it looks again, for pages that can't go back: {n} at once"
                        );
                        both.stay()
                    };
                    let one = at_each_pause(looks_on, || memory().frames.take(&mut cx.at));
                    assert_eq!(one.map(drop), Err(NoMemory), "two have each of them");
                    cx.meet();
                    cx.meet();
                    drop(others);
                    nothing_is_out(cx, "moves beside a look")
                }
                cx.meet()
            }
        })
    })
}
/// Nobody has an unused page, and somebody has found that out. Whoever is refused after that hears it at once, however large the programs
/// are. That is so until pages come along again.
#[test]
fn whoever_is_refused_again_doesnt_look() {
    alone("unused::whoever_is_refused_again_doesnt_look", || {
        once(SMALL, |cx| {
            let space = long(cx, 16);
            let mut others = all_frames(cx);
            let looks = |cx: &mut Cx| {
                let mut pauses = 0;
                let one = at_each_pause(|| pauses += 1, || memory().frames.take(&mut cx.at));
                (one.is_ok(), pauses)
            };
            assert_eq!(looks(cx), (false, 1), "the program has used them all");
            assert_eq!(
                looks(cx),
                (false, 0),
                "nothing has come since the last look"
            );
            others.truncate(others.len() / 2);
            cx.drain();
            for page in FAR + 16..FAR + 16 + BEGUN {
                write(cx, &space, pages(page, 1).start, 1).expect("there is memory");
            }
            let rest = all_frames(cx);
            // It gives way once more in the end, and with that they are there for others.
            assert_eq!(looks(cx), (true, 2), "more have come along");
            drop((space, others, rest));
            nothing_is_out(cx, "three looks")
        })
    })
}
/// How a child lets go of pages that came along with others and that its parent has too. No memory comes back with any of these, so all
/// that whoever looks for memory can get is those pages: they are only the parent's now.
#[derive(Clone, Copy, Debug)]
enum LetsGo {
    /// Both have one list, and the child unmaps all that is in it.
    CommonList,
    /// Each has a list of its own, and the child unmaps the pages.
    SinglePages,
    /// The child has unmapped the pages while there was no memory. So they are still in the list that both have. Now it needs one of its
    /// own, because it moves another page.
    StaleList,
}
impl LetsGo {
    const ALL: [LetsGo; 3] = [LetsGo::CommonList, LetsGo::SinglePages, LetsGo::StaleList];
    /// The two spaces, and the frames that the child still needs.
    fn begins(self, cx: &mut Cx) -> (Ref<Space>, Ref<Space>, Vec<Counted<Fake>>) {
        let parent = long(cx, 0);
        for page in 0..BEGUN {
            write(cx, &parent, pages(page, 1).start, 1).expect("it may be written");
        }
        let child = shared_tests::fork(cx, &parent);
        let parent = parent.leave();
        let mut needs = Vec::new();
        Active::with(cx, &child, |cx, child| match self {
            LetsGo::CommonList => {}
            LetsGo::SinglePages => {
                write(cx, child, pages(0, 1).start, 2).expect("it may be written");
            }
            LetsGo::StaleList => {
                shared_tests::read(cx, child, pages(3, 1).start).expect("it may be read");
                let shrinks = || unmap(cx, child, pages(BEGUN, 64));
                let (done, _) = Refuse::From(0).during(shrinks);
                assert_eq!(done, Ok(()), "whoever gives pages back is never refused");
                needs.push(memory().frames.take(&mut cx.at).expect("there is memory"))
            }
        });
        (parent, child, needs)
    }
    /// The other CPU goes on as soon as the pages are only the parent's: `come`. `has_answer` says whether it knows that there is no memory.
    fn does(
        self,
        cx: &mut Cx,
        child: &Ref<Space>,
        mut come: impl FnMut(),
        has_answer: impl Fn() -> bool,
    ) {
        let [frames, ..] = left();
        let mut goes_on = || {
            let [now, ..] = left();
            assert!(
                now >= frames,
                "it gave memory back, and this test has to do without: {self:?}"
            );
            come()
        };
        match self {
            LetsGo::CommonList => unmap(cx, child, pages(0, 512)).expect("it's mapped"),
            LetsGo::SinglePages => unmap(cx, child, pages(BEGUN, CAME_ALONG)).expect("it's mapped"),
            LetsGo::StaleList => {
                // By now it has its own list, and nothing has gone back yet. So the other one has to wait.
                let entry_is_out = Place::Counts(Count::Flush);
                let in_the_middle = || {
                    goes_on();
                    while !FakeCpu::sleeps(CpuId(0)) && !has_answer() {
                        thread::yield_now()
                    }
                };
                return Active::with(cx, child, |cx, child| {
                    OneEach::during(entry_is_out, in_the_middle, || {
                        moves(cx, child, 1, [3, 300])
                    })
                });
            }
        }
        cx.drain();
        goes_on()
    }
}
/// Somebody looks for unused pages, and has met some that two programs have. Before the look is over, one of the two lets go of them. So they
/// could go back now, and whoever looks gets them. That goes too for somebody who has been refused, and asks once more.
#[test]
fn pages_of_two_become_ones_own() {
    static BOTH: Meeting = Meeting::new("one of two lets go in the middle of a look");
    static HAS_ANSWER: AtomicBool = AtomicBool::new(false);
    alone("unused::pages_of_two_become_ones_own", || {
        on(2, SMALL, 0, |cx| {
            let all = LetsGo::ALL.len() as u32;
            let mut comes = (cx.cpu.0 == 1).then(|| BOTH.comes(all));
            let mut stays = (cx.cpu.0 == 0).then(|| BOTH.stays(all));
            for lets_go in LetsGo::ALL {
                if let Some(both) = &mut comes {
                    let (parent, child, needs) = lets_go.begins(cx);
                    cx.drain();
                    cx.meet();
                    both.wait();
                    drop(needs);
                    cx.drain();
                    lets_go.does(cx, &child, || both.come(), || HAS_ANSWER.load(Acquire));
                    cx.drain();
                    cx.meet();
                    drop((parent, child));
                    cx.drain();
                    cx.meet()
                }
                if let Some(both) = &mut stays {
                    cx.drain();
                    cx.meet();
                    let others = all_frames(cx);
                    let one = memory().frames.take(&mut cx.at);
                    assert_eq!(one.map(drop), Err(NoMemory), "two have them");
                    // It gives way once in each space. In the second one it has seen all the pages by then, and that two have them.
                    let mut pauses = 0;
                    let in_the_second = || {
                        pauses += 1;
                        if pauses == 2 {
                            both.stay()
                        }
                    };
                    let one = at_each_pause(in_the_second, || memory().frames.take(&mut cx.at));
                    HAS_ANSWER.store(true, Release);
                    assert!(
                        one.is_ok(),
                        "it was refused, and {CAME_ALONG} pages could go back: {lets_go:?}"
                    );
                    let more = as_many_as_there_are(cx);
                    assert_eq!(
                        more.len(),
                        CAME_ALONG - 1,
                        "what is left for others: {lets_go:?}"
                    );
                    cx.meet();
                    HAS_ANSWER.store(false, Release);
                    cx.meet();
                    drop((others, one, more));
                    nothing_is_out(cx, "one of two lets go beside a look")
                }
                cx.meet()
            }
        })
    })
}
/// A program and its child have pages that came along with others, and the program has used them all by now. Somebody looks for memory, and
/// the child lets go before the look comes to them. The look has met none that two have, so it's enough to look once.
#[test]
fn nobody_looks_again_for_what_he_has_met_alone() {
    static BOTH: Meeting = Meeting::new("one of two lets go before a look comes there");
    alone(
        "unused::nobody_looks_again_for_what_he_has_met_alone",
        || {
            on(2, SMALL, 0, |cx| {
                if cx.cpu.0 == 1 {
                    let parent = long(cx, 16);
                    let child = shared_tests::fork(cx, &parent);
                    cx.drain();
                    cx.meet();
                    let mut both = BOTH.comes(1);
                    both.wait();
                    unmap(cx, &child, pages(FAR, 512)).expect("it's mapped");
                    cx.drain();
                    both.come();
                    cx.meet();
                    drop((parent, child));
                    cx.drain();
                    cx.meet()
                } else {
                    cx.drain();
                    cx.meet();
                    let others = all_frames(cx);
                    let mut both = Some(BOTH.stays(1));
                    let mut pauses = 0;
                    let looks_on = || {
                        pauses += 1;
                        if let Some(mut both) = both.take() {
                            both.stay()
                        }
                    };
                    let one = at_each_pause(looks_on, || memory().frames.take(&mut cx.at));
                    assert_eq!(
                        one.map(drop),
                        Err(NoMemory),
                        "the program has used them all"
                    );
                    assert_eq!(
                        pauses, 2,
                        "it looks again, for pages that it has met: one pause for each space"
                    );
                    cx.meet();
                    cx.meet();
                    drop(others);
                    nothing_is_out(cx, "an end before a look comes")
                }
                cx.meet()
            })
        },
    )
}
/// A program with many blocks has pages in the first one that came along. A fork finds no memory for one of the later blocks, and gets those
/// pages, as if they had been free all the time. So by then it hasn't shared them with its own child.
#[test]
fn a_fork_never_meets_its_own_half() {
    /// So a child needs three pages of the heap for their places, and two others.
    const BLOCKS: u64 = 130;
    fn forks(cx: &mut Cx, came_along: bool, free: usize) -> bool {
        let space = Active::own(cx);
        map(
            cx,
            &space,
            Some(pages(0, 1).start),
            512 * BLOCKS as usize,
            WRITE,
        )
        .expect("room");
        for block in 1..BLOCKS {
            write(cx, &space, pages(512 * block, 1).start, 1).expect("it may be written");
        }
        // From here on, whoever needs a piece of the heap needs a page for it.
        let all = all_frames(cx);
        let mut pieces = Vec::new();
        for shift in 0..6 {
            let bytes = &[0; PAGE][..64 << shift];
            pieces.extend(iter::from_fn(|| Bytes::<Fake>::new(&mut cx.at, bytes).ok()));
        }
        drop(all);
        cx.drain();
        for page in 0..BEGUN {
            write(cx, &space, pages(page, 1).start, 1).expect("it may be written");
        }
        let mut others = all_frames(cx);
        others.truncate(others.len() - free);
        cx.drain();
        if !came_along {
            space_tests::forget(cx, &space, pages(BEGUN, CAME_ALONG)).expect("it's mapped");
            cx.drain()
        }
        let child = space.duplicate(&mut cx.at, &cx.me, |_| Goes::Too);
        let is_there = child.is_ok();
        drop((child, others, pieces, space));
        cx.drain();
        is_there
    }
    alone("unused::a_fork_never_meets_its_own_half", || {
        once(16 << 20, |cx| {
            assert!(forks(cx, false, 0), "{CAME_ALONG} free ones are enough");
            // It lacks the first one, the next one, and so on.
            for free in 0..CAME_ALONG {
                assert!(
                    forks(cx, true, free),
                    "a fork was refused, with {free} free pages and {CAME_ALONG} that nobody has used"
                )
            }
            nothing_is_out(cx, "all those forks")
        })
    })
}
/// Nobody looks for memory. So a fork shares what came along like all other pages, and takes as many steps as if the program had used them.
#[test]
fn a_fork_leaves_unused_pages_alone() {
    alone("unused::a_fork_leaves_unused_pages_alone", || {
        once(SMALL, |cx| {
            let steps = [BEGUN, 16].map(|touched| {
                let space = begun(cx, touched);
                let (child, steps) = OneEach::steps_of(|| shared_tests::fork(cx, &space));
                assert!(
                    has(0..16).eq(0..16),
                    "a fork gave pages back, and nobody wants them"
                );
                drop((child, space));
                steps
            });
            let [with_unused, all_used] = steps;
            assert_eq!(with_unused, all_used, "the steps of a fork");
            nothing_is_out(cx, "two forks")
        })
    })
}
/// How a program goes on having children.
#[derive(Clone, Copy, Debug)]
enum HasChildren {
    /// It hasn't used the pages that came along. A child ends, and then the next one comes. So for a moment they are the program's own.
    AfterTheLast,
    /// The same, but the program has used them by now, and nobody has noticed that.
    AndUsesThem,
    /// The next one comes while all the others are there.
    BesideTheLast,
}
impl HasChildren {
    const ALL: [HasChildren; 3] = [
        HasChildren::BesideTheLast,
        HasChildren::AfterTheLast,
        HasChildren::AndUsesThem,
    ];
    /// A turn of the program. Whatever comes back with it is there for others, except what it had put aside for its children.
    fn goes_on(
        self,
        cx: &mut Cx,
        parent: &Space,
        children: &mut Vec<Ref<Space>>,
        aside: &mut Vec<Counted<Fake>>,
    ) {
        if let HasChildren::BesideTheLast = self {
            aside.clear();
            cx.drain();
            children.push(shared_tests::fork(cx, parent));
            *aside = all_frames(cx);
            return;
        }
        if let Some(last) = children.pop() {
            let [frames, ..] = left();
            drop(last);
            cx.drain();
            let [now, ..] = left();
            if now == frames {
                // Somebody looks through it just now. Its memory comes back after that.
                return;
            }
        }
        children.push(shared_tests::fork(cx, parent));
        cx.drain()
    }
}
/// A program goes on having children, and has pages that came along with others. So each child has them too. Somebody looks for memory, and
/// each time that he gives way the program goes on with that. If it hasn't used the pages, he gets them as soon as they are its own, and
/// else he's refused. Both come soon: it never depends on when the next child comes.
#[test]
fn a_look_ends_beside_a_loop_of_forks() {
    /// Odd as long as somebody waits for the next turn.
    static TURN: AtomicU32 = AtomicU32::new(0);
    static IS_OVER: AtomicBool = AtomicBool::new(false);
    /// Each look has one in each of the two spaces.
    const PAUSES: u32 = 4;
    /// A child needs a few pages for its lists, and one page table.
    const FOR_A_CHILD: u32 = 16;
    alone("unused::a_look_ends_beside_a_loop_of_forks", || {
        on(2, SMALL, 0, |cx| {
            for how in HasChildren::ALL {
                let has_used = !matches!(how, HasChildren::AfterTheLast);
                if cx.cpu.0 == 1 {
                    let parent = long(cx, 0);
                    for page in 0..if has_used { 16 } else { BEGUN } {
                        write(cx, &parent, pages(page, 1).start, 1).expect("it may be written");
                    }
                    let mut children = vec![shared_tests::fork(cx, &parent)];
                    let mut aside = Vec::new();
                    if let HasChildren::BesideTheLast = how {
                        for _ in 0..PAUSES * FOR_A_CHILD {
                            aside.push(memory().frames.take(&mut cx.at).expect("there is memory"))
                        }
                    }
                    cx.drain();
                    cx.meet();
                    while !IS_OVER.load(Acquire) {
                        if TURN.load(Acquire).is_multiple_of(2) {
                            thread::yield_now();
                            continue;
                        }
                        how.goes_on(cx, &parent, &mut children, &mut aside);
                        TURN.fetch_add(1, Release);
                    }
                    cx.meet();
                    drop((parent, children, aside));
                    cx.drain();
                    cx.meet()
                } else {
                    cx.drain();
                    cx.meet();
                    let others = all_frames(cx);
                    let mut pauses = 0;
                    let goes_on = || {
                        pauses += 1;
                        assert!(
                            pauses <= PAUSES,
                            "it goes on looking as long as a program has children: {how:?}"
                        );
                        let turn = TURN.fetch_add(1, Release) + 2;
                        while TURN.load(Acquire) < turn {
                            thread::yield_now()
                        }
                    };
                    let one = at_each_pause(goes_on, || memory().frames.take(&mut cx.at));
                    assert_eq!(one.is_ok(), !has_used, "whether it gets a page: {how:?}");
                    IS_OVER.store(true, Release);
                    cx.meet();
                    cx.meet();
                    IS_OVER.store(false, Release);
                    drop((one, others));
                    nothing_is_out(cx, "a look beside a loop of forks")
                }
                cx.meet()
            }
        })
    })
}
/// A fork is on its way, and its child has nothing yet. Somebody looks through the child, and then through a third program. Meanwhile the
/// child gets the parent's pages, and the parent lets go of them. So the look finds none there either, and they are in a space where it has
/// been.
#[test]
fn a_child_gets_its_pages_past_a_look() {
    static BEGINS: Meeting = Meeting::new("a look begins in the middle of a fork");
    static ENDS: Meeting = Meeting::new("a fork ends in the middle of a look");
    alone("unused::a_child_gets_its_pages_past_a_look", || {
        on(2, SMALL, 0, |cx| {
            if cx.cpu.0 == 1 {
                let parent = begun(cx, BEGUN);
                let parent = parent.leave();
                let third = long(cx, 0);
                let mut aside = Vec::new();
                for _ in 0..32 {
                    aside.push(memory().frames.take(&mut cx.at).expect("there is memory"))
                }
                cx.drain();
                cx.meet();
                let (mut begins, mut ends) = (Some(BEGINS.stays(1)), ENDS.comes(1));
                let goes = |_: &Part| {
                    if let Some(mut begins) = begins.take() {
                        begins.stay();
                        ends.wait();
                        aside.clear()
                    }
                    Goes::Too
                };
                let child = parent.duplicate(&mut cx.at, &cx.me, goes);
                let child = child
                    .map_err(|_| "it was refused")
                    .expect("there is memory");
                unmap(cx, &parent, pages(0, 512)).expect("it's mapped");
                let rest = all_frames(cx);
                ends.come();
                cx.meet();
                drop((parent, third, child, rest));
                cx.drain();
                cx.meet()
            } else {
                cx.drain();
                cx.meet();
                let mut begins = BEGINS.comes(1);
                begins.wait();
                let others = all_frames(cx);
                let mut ends = Some(ENDS.stays(1));
                let both = || {
                    if let Some(mut ends) = ends.take() {
                        begins.come();
                        ends.stay()
                    }
                };
                let one = at_each_pause(both, || memory().frames.take(&mut cx.at));
                assert!(
                    one.is_ok(),
                    "it was refused, and a child has {CAME_ALONG} pages that could go back"
                );
                let more = as_many_as_there_are(cx);
                assert_eq!(more.len(), CAME_ALONG - 1, "what is left for others");
                cx.meet();
                cx.meet();
                drop((others, one, more));
                nothing_is_out(cx, "a fork beside a look")
            }
            cx.meet()
        })
    })
}
/// Somebody looks for unused pages in a program's space, and the program ends. So only the look still has the space, and all that is in it
/// comes back once the look is through. Whoever needs memory meanwhile waits for that.
#[test]
fn a_program_ends_in_the_middle_of_a_look() {
    static ENDS: Meeting = Meeting::new("a program ends in the middle of a look");
    alone("unused::a_program_ends_in_the_middle_of_a_look", || {
        on(2, SMALL, 0, |cx| {
            if cx.cpu.0 == 1 {
                let space = long(cx, 16).leave();
                cx.drain();
                cx.meet();
                let mut ends = ENDS.comes(1);
                ends.wait();
                drop(space);
                cx.drain();
                let one = OneEach::during(
                    Place::Sleeps,
                    || ends.come(),
                    || memory().frames.take(&mut cx.at),
                );
                assert!(one.is_ok(), "it was refused, and a program has just ended");
                cx.meet();
                drop(one);
                cx.drain();
                cx.meet()
            } else {
                cx.drain();
                cx.meet();
                let others = all_frames(cx);
                let one = at_first_pause(&ENDS, || memory().frames.take(&mut cx.at));
                assert!(one.is_ok(), "whoever looked gets some of it too");
                cx.meet();
                cx.meet();
                drop((others, one));
                nothing_is_out(cx, "an end beside a look")
            }
            cx.meet()
        })
    })
}
/// A move first clears its new place, and needs a list for that. There is no memory but what came along with others in the same space. So
/// somebody looks through this very space, which says already that a move is on its way.
#[test]
fn a_look_before_a_move() {
    alone("unused::a_look_before_a_move", || {
        once(SMALL, |cx| {
            let space = Active::own(cx);
            let [from, to, other] = [0, 1024, 2048];
            // Only what has been written stays, because a page that was only read is zeros.
            let uses = |cx: &mut Cx, first: u64, n| {
                map(cx, &space, Some(pages(first, 1).start), 64, WRITE).expect("room");
                for page in first..first + n {
                    write(cx, &space, pages(page, 1).start, 1).expect("it may be written");
                }
            };
            for first in [from, to] {
                uses(cx, first, 32);
            }
            let child = shared_tests::fork(cx, &space);
            // Of the pages of these two blocks, the child has each too.
            uses(cx, other, BEGUN);
            let others = all_frames(cx);
            let done = relocate(
                cx,
                &space,
                pages(from + 4, 8),
                pages(to + 8, 8),
                Leaves::Nothing,
            );
            assert_eq!(done, Ok(()), "there are {CAME_ALONG} unused pages");
            assert!(
                has(other..other + 64).eq(other..other + BEGUN),
                "they went back"
            );
            assert!(has(from..from + 64).eq((from..from + 4).chain(from + 12..from + 32)));
            assert!(has(to..to + 64).eq(to..to + 32));
            drop((space, child, others));
            nothing_is_out(cx, "a look before a move")
        })
    })
}
/// A fork finds no memory for a place in a list, and another CPU is waiting for the fork's space to look for some there. That one finds
/// all the pages that came along, takes one, and leaves the others. By the time that the fork looks there is no such page any more, but
/// there are free frames.
#[test]
fn a_fork_goes_on_with_what_another_one_found() {
    /// Each is a piece of the heap.
    const MAPPINGS: u64 = 120;
    static LOOKS: Meeting = Meeting::new("somebody waits for the space of a fork");
    static FOUND: Meeting = Meeting::new("somebody has found the unused pages of a fork");
    alone("unused::a_fork_goes_on_with_what_another_one_found", || {
        on(2, SMALL, 0, |cx| {
            if cx.cpu.0 == 0 {
                let mut hoard = Hoard(Default::default());
                let space = begun(cx, BEGUN);
                for page in 0..MAPPINGS {
                    let rights = [READ, WRITE][page as usize % 2];
                    let at = pages(1000 + page, 1).start;
                    map(cx, &space, Some(at), 1, rights).expect("room");
                }
                hoard.leave(&mut cx.at, None);
                // Enough for the space, but not for all that is mapped.
                let bytes = |shift| Bytes::<Fake>::new(&mut cx.at, &[0; PAGE][..64usize << shift]);
                let sizes = (0..3).flat_map(|shift| [shift; 50]);
                let pieces: Vec<_> = sizes.map(bytes).collect();
                assert!(pieces.iter().all(Result::is_ok), "there is memory");
                let mut others = all_frames(cx);
                drop(others.pop());
                cx.drain();
                cx.meet();
                let (mut looks, mut found) = (Some(LOOKS.stays(1)), Some(FOUND.stays(1)));
                let has_begun = Cell::new(false);
                let has_let_go = || {
                    let is_it = has_begun.get();
                    if is_it && let Some(mut found) = found.take() {
                        found.stay()
                    }
                    is_it
                };
                let goes = |_: &Part| {
                    if let Some(mut looks) = looks.take() {
                        has_begun.set(true);
                        looks.stay()
                    }
                    Goes::Too
                };
                let child = OneEach::during_if(Place::LetsGo, has_let_go, || {
                    space.duplicate(&mut cx.at, &cx.me, goes)
                });
                let free = memory().frames.free(&mut cx.at.lend());
                assert!(child.is_ok(), "a fork was refused, and {free:?} are free");
                cx.meet();
                drop((child, others, pieces, hoard, space));
                cx.drain();
                cx.meet();
                nothing_is_out(cx, "a fork beside a look")
            } else {
                cx.drain();
                cx.meet();
                let mut looks = LOOKS.comes(1);
                looks.wait();
                let one = OneEach::during(
                    Place::Sleeps,
                    || looks.come(),
                    || memory().frames.take(&mut cx.at),
                );
                assert!(one.is_ok(), "there are {CAME_ALONG}");
                let mut found = FOUND.comes(1);
                found.wait();
                found.come();
                cx.meet();
                drop(one);
                cx.drain();
                cx.meet()
            }
            cx.meet()
        })
    })
}
/// Two CPUs look for unused pages, and find none. While the first one gives way, the second one is done, stands in line, and gets a frame
/// that comes back. Then pages come along again, just as often as before. The first one hears of them.
#[test]
fn a_look_ends_long_after_another() {
    static BOTH: Meeting = Meeting::new("a whole look, and new pages, in the middle of a look");
    static STANDS: Meeting = Meeting::new("whoever has looked second stands in line");
    alone("unused::a_look_ends_long_after_another", || {
        on(3, SMALL, 0, |cx| {
            if cx.cpu.0 == 2 {
                let one = memory().frames.take(&mut cx.at);
                cx.drain();
                cx.meet();
                cx.meet();
                cx.meet();
                STANDS.stays(1).stay();
                drop(one);
                cx.drain();
                cx.meet();
                cx.meet()
            } else if cx.cpu.0 == 1 {
                cx.meet();
                // It's newer than the other one's space, so that look has been here already.
                let space = Active::own(cx);
                map(cx, &space, Some(pages(0, 1).start), 64, WRITE).expect("room");
                let frame = |_| memory().frames.take(&mut cx.at).expect("there is memory");
                let some: Vec<_> = (0..100).map(frame).collect();
                cx.drain();
                cx.meet();
                cx.meet();
                let mut both = BOTH.comes(1);
                both.wait();
                let mut stands = STANDS.comes(1);
                stands.wait();
                let one = OneEach::during(
                    Place::Sleeps,
                    || stands.come(),
                    || memory().frames.take(&mut cx.at),
                );
                assert!(one.is_ok(), "it has the one that came back");
                drop((one, some));
                cx.drain();
                touch(cx, &space, pages(0, BEGUN as usize));
                assert!(has(0..64).eq(0..16), "there is enough memory");
                let others = all_frames(cx);
                both.come();
                cx.meet();
                drop((space, others));
                cx.drain();
                cx.meet()
            } else {
                // As many touches bring others as in the other space, and the program has used all of them.
                let space = long(cx, 16);
                cx.meet();
                cx.meet();
                let others = all_frames(cx);
                cx.meet();
                let one = at_first_pause(&BOTH, || memory().frames.take(&mut cx.at));
                assert!(one.is_ok(), "it was refused, and there are {CAME_ALONG}");
                cx.meet();
                cx.meet();
                drop((one, space, others));
                nothing_is_out(cx, "two looks")
            }
            cx.meet()
        })
    })
}
/// A look beside a change of rights flushes for itself.
#[test]
fn a_look_beside_a_change_of_rights_flushes() {
    static BOTH: Meeting = Meeting::new("a look comes in the middle of a change of rights");
    alone("unused::a_look_beside_a_change_of_rights_flushes", || {
        on(2, 16 << 20, 0, |cx| {
            let made = (cx.cpu.0 == 0).then(|| {
                let space = Active::own(cx);
                map(cx, &space, Some(pages(0, 1).start), 1024, WRITE).expect("room");
                for page in BRING_ALL.into_iter().chain([512]) {
                    write(cx, &space, pages(page, 1).start, 3).expect("it may be written");
                }
                space.leave()
            });
            let space = Active::new(space_tests::from_the_first(cx, made));
            assert!(has(0..512).eq(0..512), "they came along");
            cx.drain();
            cx.meet();
            if cx.cpu.0 == 0 {
                let changes = || protect(cx, &space, pages(0, 1024), None);
                at_first_pause(&BOTH, changes).expect("it needs no memory");
                cx.meet();
                drop(space);
                cx.drain();
                cx.meet()
            } else {
                let mut both = BOTH.comes(1);
                both.wait();
                let others = all_frames(cx);
                let came = as_many_as_there_are(cx);
                assert_eq!(came.len(), 512 - BRING_ALL.len(), "pages that came back");
                let is_its_own = |page| BRING_ALL.contains(&page);
                assert!(has(0..512).all(is_its_own), "a page is still there");
                both.come();
                cx.meet();
                drop((space, others, came));
                cx.drain();
                cx.meet();
                nothing_is_out(cx, "a look beside a change of rights")
            }
            cx.meet()
        })
    })
}
