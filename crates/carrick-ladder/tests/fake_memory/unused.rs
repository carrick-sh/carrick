//! Pages that came along with another one and that nobody has used: `space/unused.rs` of `carrick-mem`. They go back before anybody
//! hears that there is no memory.
use super::*;
use crate::space_tests::relocate;
use carrick_mem::{Leaves, NoFork, Part};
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
#[test]
fn somebody_writes_as_a_fork_settles() {
    alone("unused::somebody_writes_as_a_fork_settles", || {
        on(2, SMALL, 3, |cx| {
            new_pages_tests::somebody_writes_as_a_fork_settles(cx);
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
/// A program and its child live, and the program hasn't used all that came along with its pages. Whoever needs memory gets as much as if
/// nothing had come along: a fork gives back what is still zeros, before the child gets anything. What the program has used is there for
/// both. It's the same if the child has written to one of its pages, and so has a list of its own, and if there is one more child.
#[test]
fn a_fork_leaves_no_unused_page() {
    /// It came along, and the program has used it since.
    const USED: u64 = 12;
    const ITS_OWN: [(bool, usize); 3] = [(false, 1), (true, 1), (true, 2)];
    alone("unused::a_fork_leaves_no_unused_page", || {
        once(SMALL, |cx| {
            for (own_list, children) in ITS_OWN {
                let name = format!("own list: {own_list}, children: {children}");
                let gets = [false, true].map(|came_along| {
                    let parent = begun(cx, BEGUN);
                    write(cx, &parent, pages(USED, 1).start, 5).expect("it came along");
                    if !came_along {
                        for (first, n) in [(BEGUN, USED - BEGUN), (USED + 1, 15 - USED)] {
                            space_tests::forget(cx, &parent, pages(first, n as usize))
                                .expect("it's mapped")
                        }
                    }
                    let parent = parent.leave();
                    let forks = |_| {
                        let child = Active::with(cx, &parent, shared_tests::fork);
                        Active::with(cx, &child, |cx, child| {
                            let there = [USED, USED + 1].map(|page| byte(cx, child, page));
                            assert_eq!(there, [Some(5), Some(0)], "what a child has: {name}");
                            if own_list {
                                write(cx, child, pages(0, 1).start, 2).expect("it may be written");
                            }
                        });
                        child
                    };
                    let children: Vec<_> = (0..children).map(forks).collect();
                    cx.drain();
                    let others = as_many_as_there_are(cx);
                    let gets = others.len();
                    drop(others);
                    cx.drain();
                    let there: Vec<_> = Active::with(cx, &parent, |_, _| has(0..16).collect());
                    drop((children, parent));
                    nothing_is_out(cx, &name);
                    (gets, there)
                });
                let [(alone, there), (along, there_too)] = gets;
                assert_eq!(
                    along, alone,
                    "frames for others while a program and its child live, if pages came along: {name}"
                );
                let wants: Vec<_> = (0..BEGUN).chain([USED]).collect();
                assert_eq!(
                    [there, there_too],
                    [wants.clone(), wants],
                    "what the program has now: {name}"
                )
            }
        })
    })
}
/// A child doesn't get every mapping. What came along in the others stays where it is: the program is still the only one who has it, and
/// whoever needs memory gets it later.
#[test]
fn a_fork_leaves_alone_what_stays() {
    alone("unused::a_fork_leaves_alone_what_stays", || {
        once(SMALL, |cx| {
            let space = begun(cx, BEGUN);
            let child = space.duplicate(&mut cx.at, &cx.me, |_| Goes::StaysHere);
            let child = child.map_err(|_| "refused").expect("there is memory");
            assert!(has(0..16).eq(0..16), "the child has none of them");
            let others = all_frames(cx);
            let came = as_many_as_there_are(cx);
            assert_eq!(came.len(), CAME_ALONG, "pages that came back");
            drop((child, space, others, came));
            nothing_is_out(cx, "a child without memory")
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
/// So many blocks, and in each of them these pages have been written. All others came along.
const MANY: u64 = 3;
fn is_used(page: &u64) -> bool {
    BRING_ALL.contains(&(page % 512))
}
/// Three times 2 MiB, in which nobody has used most of the pages.
fn with_many_unused(cx: &mut Cx) -> Active {
    let space = Active::own(cx);
    let all = pages(0, 512 * MANY as usize);
    map(cx, &space, Some(all.start), all.pages.0, WRITE).expect("room");
    for page in (0..512 * MANY).filter(is_used) {
        write(cx, &space, pages(page, 1).start, 3).expect("it may be written");
    }
    assert!(has(0..512 * MANY).eq(0..512 * MANY), "they came along");
    space
}
/// All that the program had is there, and it can write to each of its pages: to those that it has used and to others, to those that have
/// gone and to those that no fork has come to.
fn writes_to_all(cx: &mut Cx, space: &Space, after: &str) {
    let all = || 0..512 * MANY;
    for page in all().filter(is_used) {
        assert_eq!(byte(cx, space, page), Some(3), "page {page} after {after}")
    }
    for page in all().filter(is_used).chain(all().skip(3).step_by(37)) {
        let done = write(cx, space, pages(page, 1).start, 7);
        done.expect("the program can write to all of its pages");
        assert_eq!(glances(page), Some(7), "page {page} after {after}")
    }
}
/// A fork is refused some memory, each time another piece. By then it has given back what came along in some blocks, or in all. Nothing is
/// left of the child, and the program has all of its pages.
#[test]
fn a_refused_fork_that_has_settled() {
    alone("unused::a_refused_fork_that_has_settled", || {
        once(16 << 20, |cx| {
            let refused = each_refused(cx, |cx, refuse, now| {
                let space = with_many_unused(cx);
                now(cx);
                let forks = || space.duplicate(&mut cx.at, &cx.me, |_| Goes::Too);
                let (child, no) = refuse.during(forks);
                assert_eq!(child.is_err(), no, "a fork without some memory");
                drop(child);
                cx.drain();
                writes_to_all(cx, &space, "a refused fork");
                drop(space);
                cx.drain();
                no
            });
            println!("frames and pieces of the heap that were refused: {refused:?}");
            assert!(
                refused.iter().sum::<usize>() > MANY as usize,
                "a place for each block"
            )
        })
    })
}
/// A fork gives back 1,494 pages that came along, and lets go of the space's list after each turn of 64. If the program has used them all, it
/// does so after 512. So whoever waits for that, or for the CPU, waits no longer. It looks at each only once: the next fork takes as many
/// steps as if nothing had come along.
#[test]
fn a_fork_settles_in_turns() {
    alone("unused::a_fork_settles_in_turns", || {
        once(16 << 20, |cx| {
            let mut pauses = 0;
            let forks = [true, false].map(|came_along| {
                let space = with_many_unused(cx);
                if !came_along {
                    for page in (0..512 * MANY).filter(|page| !is_used(page)) {
                        write(cx, &space, pages(page, 1).start, 3).expect("it's there");
                    }
                }
                let count = |cx: &mut Cx, space: &Space| {
                    let mut pauses = 0;
                    let child = at_each_pause(|| pauses += 1, || shared_tests::fork(cx, space));
                    drop(child);
                    pauses
                };
                let first = count(cx, &space);
                pauses = first;
                let least = MANY as u32 * if came_along { 512 / 64 } else { 1 };
                assert!(
                    first >= least,
                    "holds of a fork that settles: {first}, and at least {least}. Came along: {came_along}"
                );
                let there = |page: &u64| !came_along || is_used(page);
                assert!(
                    has(0..512 * MANY).eq((0..512 * MANY).filter(there)),
                    "what the program has after a fork"
                );
                cx.drain();
                let writes = |cx: &mut Cx, space: &Space| {
                    for block in 0..MANY {
                        write(cx, space, pages(512 * block, 1).start, 4).expect("it's there");
                    }
                };
                writes(cx, &space);
                let (child, steps) = OneEach::steps_of(|| shared_tests::fork(cx, &space));
                drop(child);
                cx.drain();
                writes(cx, &space);
                let second = count(cx, &space);
                drop(space);
                nothing_is_out(cx, "two forks");
                (second, steps)
            });
            assert_eq!(forks[0], forks[1], "holds and steps of the second fork");
            println!("{pauses} holds of the first fork, and {forks:?} of the second")
        })
    })
}
/// Somebody kills a thread while it forks a program with many pages that nobody has used. It ends within a turn. The child is nowhere, and
/// some of the pages have gone back. The program can write to each of its pages all the same: to those that it had used and to the others.
#[test]
fn a_kill_ends_a_fork_that_settles() {
    static KILLER: Killer = Killer::new("a kill comes while a fork looks for unused pages");
    const KILLS: u32 = if cfg!(miri) { 2 } else { 40 };
    /// Each page is looked at twice, and each has four page tables on the way to its entry. Then the child goes, with its lists.
    const TURN: u32 = 64 * (2 + 4) + 5 + 4 * MANY as u32;
    /// A frame that goes back is looked at so often.
    const BACK: u32 = 3;
    alone("unused::a_kill_ends_a_fork_that_settles", || {
        on(2, 16 << 20, 0, |cx| {
            if cx.cpu.0 == 1 {
                return KILLER.kills(cx, KILLS);
            }
            let forks =
                |cx: &mut Cx, space: &Space| space.duplicate(&mut cx.at, &cx.me, |_| Goes::Too);
            // Twice, because the first fork finds memory that nobody has had, and looks at less or more of it.
            let [_, looks] = [(); 2].map(|()| {
                let space = with_many_unused(cx);
                let (child, looks) = at_look(u32::MAX, || (), || forks(cx, &space));
                assert!(child.is_ok(), "there is memory");
                drop((child, space));
                cx.drain();
                looks
            });
            let victim = KILLER.victim(KILLS);
            let mut most = 0;
            for n in 0..KILLS {
                let space = with_many_unused(cx);
                let at = looks / KILLS * n;
                let (child, more) = victim.dies(cx, at, || (), |cx| forks(cx, &space));
                let went = 512 * MANY as u32 - has(0..512 * MANY).count() as u32;
                assert!(
                    more <= TURN + BACK * went,
                    "a fork went on for {more} looks after a kill at {at} of {looks}, and {went} pages went"
                );
                most = most.max(more);
                assert!(
                    matches!(child, Err(NoFork::Killed(_))),
                    "a child is there after a kill at {at} of {looks}"
                );
                drop(child);
                cx.drain();
                writes_to_all(cx, &space, &format!("a kill at {at}"));
                drop(space);
                cx.drain();
                nothing_is_out(cx, "a kill")
            }
            println!("at most {most} looks of {looks} after a kill")
        })
    })
}
/// A fork has just given back what came along in one turn, and lets go of the space's list. Another thread of the program touches one of
/// those pages. It waits until the fork is over, and then the page is the program's own. So a fork has an end, whatever the others do.
#[test]
fn a_touch_waits_for_a_fork_that_settles() {
    static BOTH: Meeting = Meeting::new("a touch comes after the first turn of a fork");
    const AT: u64 = 3;
    alone("unused::a_touch_waits_for_a_fork_that_settles", || {
        on(2, 16 << 20, 0, |cx| {
            let space = (cx.cpu.0 == 0).then(|| with_many_unused(cx).leave());
            let space = Active::new(space_tests::from_the_first(cx, space));
            cx.meet();
            if cx.cpu.0 == 0 {
                let child = at_first_pause(&BOTH, || shared_tests::fork(cx, &space));
                cx.meet();
                Active::with(cx, &child, |cx, child| {
                    let has = byte(cx, child, AT);
                    assert_eq!(
                        has,
                        Some(0),
                        "a child has a page that came in the middle of its fork"
                    )
                });
                assert_eq!(byte(cx, &space, AT), Some(5), "the program has its write");
                cx.meet();
                drop((child, space));
                cx.drain();
                cx.meet();
                nothing_is_out(cx, "a touch beside a fork")
            } else {
                let both = BOTH.comes(1);
                both.wait();
                assert_eq!(glances(AT), None, "it has just gone back");
                let mut both = Some(both);
                let mut come = || {
                    if let Some(mut both) = both.take() {
                        both.come()
                    }
                };
                let at = pages(AT, 1).start;
                let wrote =
                    OneEach::during(Place::HasToWait, &mut come, || write(cx, &space, at, 5));
                come();
                wrote.expect("it may be written");
                cx.meet();
                cx.meet();
                drop(space);
                cx.drain();
                cx.meet()
            }
            cx.meet()
        })
    })
}
/// A program has written one byte in a page that came along, wherever that is. The page stays, and the byte is there.
#[test]
fn one_byte_is_enough() {
    alone("unused::one_byte_is_enough", || {
        once(SMALL, |cx| {
            // The first words and the last ones, and some of all others.
            let bytes = (0..24)
                .chain((24..PAGE - 24).step_by(97))
                .chain(PAGE - 24..PAGE);
            let bytes: Vec<_> = bytes.collect();
            for some in bytes.chunks(CAME_ALONG) {
                let space = begun(cx, BEGUN);
                let places = || (BEGUN..).zip(some);
                for (page, byte) in places() {
                    let at = va(pages(page, 1).start.get() + *byte as u64);
                    write(cx, &space, at, 9).expect("it came along");
                }
                let others = as_many_as_there_are(cx);
                for (page, byte) in places() {
                    let at = va(pages(page, 1).start.get() + *byte as u64);
                    assert_eq!(
                        shared_tests::glances(at),
                        Some(9),
                        "byte {byte} of a page is lost"
                    )
                }
                drop((others, space));
                nothing_is_out(cx, "a look at used pages")
            }
        })
    })
}
/// A program goes on having children while all the others are there, and somebody looks for memory. Each time that he gives way there is
/// one more space. He goes through those that were there as he began, and then he's refused.
#[test]
fn a_look_ends_beside_a_loop_of_forks() {
    /// Odd as long as somebody waits for the next turn.
    static TURN: AtomicU32 = AtomicU32::new(0);
    static IS_OVER: AtomicBool = AtomicBool::new(false);
    /// One in each of the two spaces.
    const PAUSES: u32 = 2;
    /// A child needs a few pages for its lists, and one page table.
    const FOR_A_CHILD: u32 = 16;
    alone("unused::a_look_ends_beside_a_loop_of_forks", || {
        on(2, SMALL, 0, |cx| {
            if cx.cpu.0 == 1 {
                let parent = long(cx, 0);
                touch(cx, &parent, pages(0, 16));
                let mut children = vec![shared_tests::fork(cx, &parent)];
                let mut aside = Vec::new();
                for _ in 0..2 * PAUSES * FOR_A_CHILD {
                    aside.push(memory().frames.take(&mut cx.at).expect("there is memory"))
                }
                cx.drain();
                cx.meet();
                while !IS_OVER.load(Acquire) {
                    if TURN.load(Acquire).is_multiple_of(2) {
                        thread::yield_now();
                        continue;
                    }
                    // Whatever comes back is for the child, and nobody else.
                    aside.clear();
                    cx.drain();
                    children.push(shared_tests::fork(cx, &parent));
                    aside = all_frames(cx);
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
                        "it goes on looking as long as a program has children"
                    );
                    let turn = TURN.fetch_add(1, Release) + 2;
                    while TURN.load(Acquire) < turn {
                        thread::yield_now()
                    }
                };
                let one = at_each_pause(goes_on, || memory().frames.take(&mut cx.at));
                assert_eq!(one.map(drop), Err(NoMemory), "nobody has an unused page");
                IS_OVER.store(true, Release);
                cx.meet();
                cx.meet();
                drop(others);
                nothing_is_out(cx, "a look beside a loop of forks")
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
/// When memory runs out while an idle CPU has a stock batch in flight, the requester waits in
/// `Line` for the batch before looking for unused pages, so speculative unused pages stay mapped.
#[test]
fn waits_for_in_flight_stock_before_taking_unused_pages() {
    static STEP: Steps = Steps::new();
    alone(
        "unused::waits_for_in_flight_stock_before_taking_unused_pages",
        || {
            on(2, SMALL, 0, |cx| {
                let frames = &memory().frames;
                if cx.cpu.0 == 1 {
                    let batch = frames
                        .claim_stock(&mut cx.at.lend())
                        .expect("in-flight stock batch");
                    cx.shared.out[0].store(batch.pages().0 as u64, Relaxed);
                    STEP.does(0, || ());
                    STEP.after(2);
                    let touched = batch.touch();
                    frames.commit_stock(&mut cx.at.lend(), touched);
                } else {
                    STEP.after(1);
                    let step = cx.shared.out[0].load(Relaxed) as usize;
                    let space = begun(cx, BEGUN);
                    assert!(
                        (BEGUN..16).all(|p| glances(p) == Some(0)),
                        "speculative unused pages should be mapped before OOM"
                    );
                    let mut others = Vec::new();
                    while frames.free(&mut cx.at.lend()).0 > step {
                        others.push(frames.take(&mut cx.at).expect("drain remaining"));
                    }
                    let mut released = false;
                    let release = || {
                        if !released {
                            released = true;
                            STEP.does(1, || ());
                        }
                    };
                    let got = OneEach::during(Place::Sleeps, release, || frames.take(&mut cx.at));
                    if !released {
                        STEP.does(1, || ());
                    }
                    assert!(
                        released,
                        "looked for unused pages before waiting for in-flight stock"
                    );
                    assert!(got.is_ok(), "no memory, and a stock batch was in flight");
                    assert!(
                        (BEGUN..16).all(|p| glances(p) == Some(0)),
                        "looked for unused pages before waiting for in-flight stock: speculative pages were reclaimed"
                    );
                    drop((got, others, space));
                    cx.drain();
                }
                cx.meet();
                if cx.cpu.0 == 0 {
                    nothing_is_out(cx, "stock wait before unused reclaim")
                }
                cx.meet()
            })
        },
    )
}
/// When the in-flight stock batch is smaller than the requested run, waiting for the batch first
/// still falls back to reclaiming speculative unused pages instead of refusing with `NoMemory`.
#[test]
fn reclaims_unused_pages_when_in_flight_stock_is_too_small() {
    static STEP: Steps = Steps::new();
    alone(
        "unused::reclaims_unused_pages_when_in_flight_stock_is_too_small",
        || {
            on(2, SMALL, 0, |cx| {
                let frames = &memory().frames;
                if cx.cpu.0 == 1 {
                    let batch = frames
                        .claim_stock(&mut cx.at.lend())
                        .expect("in-flight stock batch");
                    assert!(
                        batch.pages().0 < 8,
                        "in-flight stock batch must be smaller than the 8-page request"
                    );
                    cx.shared.out[0].store(batch.pages().0 as u64, Relaxed);
                    STEP.does(0, || ());
                    STEP.after(2);
                    let touched = batch.touch();
                    frames.commit_stock(&mut cx.at.lend(), touched);
                } else {
                    STEP.after(1);
                    let step = cx.shared.out[0].load(Relaxed) as usize;
                    let space = Active::own(cx);
                    map(cx, &space, Some(pages(0, 1).start), 64, WRITE).expect("map 64 pages");
                    for page in [0, 1, 2, 4, 8, 16, 32] {
                        write(cx, &space, pages(page, 1).start, 1).expect("fault");
                    }
                    // Pages 33..64 came along with page 32 from one aligned 32-frame run, so
                    // reclaiming them yields at least one aligned 16-frame run (> 8 pages).
                    assert!(
                        (33..64).all(|p| glances(p) == Some(0)),
                        "31 speculative unused pages should be present"
                    );
                    let mut others = Vec::new();
                    while frames.free(&mut cx.at.lend()).0 > step {
                        others.push(frames.take(&mut cx.at).expect("drain remaining"));
                    }
                    let mut released = false;
                    let release = || {
                        if !released {
                            released = true;
                            STEP.does(1, || ());
                        }
                    };
                    let mut run = Array::<u64, Fake>::new();
                    let got = OneEach::during(Place::Sleeps, release, || {
                        run.reserve(&mut cx.at, 8 * PAGE / 8)
                    });
                    if !released {
                        STEP.does(1, || ());
                    }
                    assert!(
                        released,
                        "looked for unused pages before waiting for in-flight stock"
                    );
                    assert!(
                        got.is_ok(),
                        "must fall back to reclaiming unused pages when in-flight stock is too small"
                    );
                    drop((run, others, space));
                    cx.drain();
                }
                cx.meet();
                if cx.cpu.0 == 0 {
                    nothing_is_out(cx, "unused reclaim fallback after small stock batch")
                }
                cx.meet()
            })
        },
    )
}
/// A caller that holds a space's list (`Space::change` -> `forget` splitting a shared block's list
/// via `take_at_once`) gets `NotAtOnce`, drops the list, calls `take_after` while a stock batch is
/// in flight (`UnusedLook::NotYet`), waits behind an earlier waiter that consumes the whole batch,
/// and still looks for unused pages afterwards and succeeds (#4821).
#[test]
fn caller_dropping_list_looks_after_not_yet_stock_wait() {
    static STEP: Steps = Steps::new();
    alone(
        "unused::caller_dropping_list_looks_after_not_yet_stock_wait",
        || {
            on(3, SMALL, 0, |cx| {
                let frames = &memory().frames;
                if cx.cpu.0 == 1 {
                    let batch = frames
                        .claim_stock(&mut cx.at.lend())
                        .expect("in-flight stock batch");
                    cx.shared.out[0].store(batch.pages().0 as u64, Relaxed);
                    STEP.does(0, || ());
                    STEP.after(4);
                    let touched = batch.touch();
                    frames.commit_stock(&mut cx.at.lend(), touched);
                } else if cx.cpu.0 == 2 {
                    STEP.after(2);
                    let step = cx.shared.out[0].load(Relaxed) as usize;
                    let mut released = false;
                    let release = || {
                        if !released {
                            released = true;
                            STEP.does(2, || ());
                        }
                    };
                    let mut run = Array::<u64, Fake>::new();
                    let got = OneEach::during(Place::Sleeps, release, || {
                        run.reserve(&mut cx.at, step * PAGE / 8)
                    });
                    if !released {
                        STEP.does(2, || ());
                    }
                    assert!(
                        released,
                        "first waiter should sleep in Line for stock batch"
                    );
                    assert!(got.is_ok(), "first waiter must take the whole stock batch");
                    cx.meet();
                    drop(run);
                    cx.drain();
                } else {
                    STEP.after(1);
                    let step = cx.shared.out[0].load(Relaxed) as usize;
                    let space_unused = begun(cx, BEGUN);
                    assert!(
                        (BEGUN..16).all(|p| glances(p) == Some(0)),
                        "speculative unused pages should be mapped before change"
                    );
                    let space_shared = Active::own(cx);
                    map(cx, &space_shared, Some(pages(0, 1).start), 2, WRITE).expect("map 2 pages");
                    write(cx, &space_shared, pages(0, 1).start, 7).expect("write page 0");
                    write(cx, &space_shared, pages(1, 1).start, 8).expect("write page 1");
                    let child = shared_tests::fork(cx, &space_shared);
                    let mut others = Vec::new();
                    while frames.free(&mut cx.at.lend()).0 > step {
                        others.push(frames.take(&mut cx.at).expect("drain remaining"));
                    }
                    cx.drain();
                    // Let CPU 2 enter Line first so it consumes the entire stock batch on commit.
                    STEP.does(1, || ());
                    STEP.after(3);
                    let mut released = false;
                    let release = || {
                        if !released {
                            released = true;
                            STEP.does(3, || ());
                        }
                    };
                    let done = OneEach::during(Place::Sleeps, release, || {
                        space_shared.change(&mut cx.at, &cx.me, |all, at| {
                            all.forget(at, &cx.me, pages(0, 1))
                        })
                    });
                    if !released {
                        STEP.does(3, || ());
                    }
                    assert!(
                        released,
                        "caller dropping list should sleep in Line on NotYet before looking"
                    );
                    assert!(
                        done.is_ok(),
                        "caller dropping list must still look for unused pages after NotYet: {done:?}"
                    );
                    assert_eq!(glances(0), None, "page 0 was forgotten");
                    assert_eq!(glances(1), Some(8), "page 1 stayed");
                    Active::with(cx, &child, |cx, child| {
                        assert_eq!(byte(cx, child, 0), Some(7), "child kept its page 0");
                    });
                    cx.meet();
                    drop((child, space_shared, others, space_unused));
                    cx.drain();
                }
                if cx.cpu.0 == 1 {
                    cx.meet();
                }
                cx.meet();
                if cx.cpu.0 == 0 {
                    nothing_is_out(cx, "caller dropping list after NotYet stock wait")
                }
                cx.meet()
            })
        },
    )
}
/// After an in-flight stock batch is too small (`NotYet` -> `LooksAgain`), a look finds only used
/// pages (`Looked(seen)`), while new unused pages come along in a space the look already passed.
/// Joining `Line` with `Looked(seen)` sees the updated `CameAlong`, triggers a second look, and
/// reclaims those pages instead of refusing (#4821).
#[test]
fn unused_pages_added_after_stock_wait_look_retrigger_look() {
    static STEP: Steps = Steps::new();
    static BOTH: Meeting = Meeting::new("new unused pages come along during look after stock wait");
    alone(
        "unused::unused_pages_added_after_stock_wait_look_retrigger_look",
        || {
            on(2, SMALL, 0, |cx| {
                let frames = &memory().frames;
                if cx.cpu.0 == 0 {
                    // Older space whose speculative pages are all used; scanning it pauses once.
                    let space_used = long(cx, 16);
                    cx.drain();
                    cx.meet();
                    cx.meet();
                    let mut released = false;
                    let release = || {
                        if !released {
                            released = true;
                            STEP.does(0, || ());
                        }
                    };
                    let mut run = Array::<u64, Fake>::new();
                    let got = OneEach::during(Place::Sleeps, release, || {
                        at_first_pause(&BOTH, || run.reserve(&mut cx.at, 8 * PAGE / 8))
                    });
                    if !released {
                        STEP.does(0, || ());
                    }
                    assert!(
                        released,
                        "waiter should sleep in Line on in-flight stock first"
                    );
                    assert!(
                        got.is_ok(),
                        "new unused pages added during look after stock wait must trigger re-look"
                    );
                    cx.meet();
                    drop((run, space_used));
                    cx.drain();
                } else {
                    cx.meet();
                    // Newer space visited first by `gives_back_unused`, with no pages yet.
                    let space_new = Active::own(cx);
                    map(cx, &space_new, Some(pages(0, 1).start), 64, WRITE).expect("map 64 pages");
                    cx.drain();
                    let batch = frames
                        .claim_stock(&mut cx.at.lend())
                        .expect("in-flight stock batch");
                    let step = batch.pages().0;
                    assert!(
                        step < 8,
                        "in-flight stock batch must be smaller than the 8-page request"
                    );
                    let mut others = Vec::new();
                    while frames.free(&mut cx.at.lend()).0 > step {
                        others.push(frames.take(&mut cx.at).expect("drain remaining"));
                    }
                    cx.drain();
                    cx.meet();
                    STEP.after(1);
                    let touched = batch.touch();
                    frames.commit_stock(&mut cx.at.lend(), touched);
                    let mut both = BOTH.comes(1);
                    both.wait();
                    drop(others);
                    cx.drain();
                    for page in [0, 1, 2, 4, 8, 16, 32] {
                        write(cx, &space_new, pages(page, 1).start, 1).expect("bring unused");
                    }
                    assert!(
                        (33..64).all(|p| glances(p) == Some(0)),
                        "31 new unused pages should be present"
                    );
                    let mut others = Vec::new();
                    while frames.free(&mut cx.at.lend()).0 > 0 {
                        others.push(frames.take(&mut cx.at).expect("drain after bring"));
                    }
                    cx.drain();
                    both.come();
                    cx.meet();
                    drop((others, space_new));
                    cx.drain();
                }
                cx.meet();
                if cx.cpu.0 == 0 {
                    nothing_is_out(cx, "unused added after stock wait look")
                }
                cx.meet()
            })
        },
    )
}
