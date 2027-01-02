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
/// A program asks for its pages before it touches them. Each of them is one that it has asked for, and none came along with another. So a
/// fork doesn't give them back, though they are still zeros. And if there is no memory for one, the program hears so and goes on.
#[test]
fn a_page_brought_early_stays() {
    alone("unused::a_page_brought_early_stays", || {
        once(SMALL, |cx| {
            let space = Active::own(cx);
            map(cx, &space, Some(pages(0, 1).start), 64, WRITE).expect("room");
            let brings = |cx: &mut Cx, page: u64| {
                let at = pages(page, 1).start;
                space.brings(&mut cx.at, &cx.me, at, Access::Write)
            };
            let (done, was_asked) = Refuse::From(0).during(|| brings(cx, 0));
            assert!(was_asked, "the first page needs memory");
            assert!(
                matches!(done, Err(TouchError::NoMemory)),
                "a page that can't come early: {done:?}"
            );
            for page in 0..32 {
                brings(cx, page).expect("there is memory");
                assert!(
                    has(0..64).eq(0..=page),
                    "what is there once page {page} came early"
                )
            }
            let child = space.duplicate(&mut cx.at, &cx.me, |_| Goes::Too);
            let child = child.map_err(|_| "refused").expect("there is memory");
            let there: Vec<_> = has(0..64).collect();
            let wants: Vec<_> = (0..32).collect();
            assert_eq!(there, wants, "pages that came early, after a fork");
            drop((child, space));
            nothing_is_out(cx, "a program with early pages")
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
/// A child gets lists of its own where there are copies of a file, one for each block. For any of them there may be no memory at once. Then the fork
/// gets a page that came along, and goes on from there.
#[test]
fn a_childs_own_list_waits_for_memory() {
    const BLOCKS: u64 = 4;
    alone("unused::a_childs_own_list_waits_for_memory", || {
        once(SMALL, |cx| {
            for frames in 0..8 {
                let mut hoard = Hoard(Default::default());
                let space = begun(cx, BEGUN);
                let room = file_tests::room(cx, None);
                let file = file_tests::file(cx, &room, None);
                file_tests::cut(cx, &file, PAGE as u64);
                let copies = (1..=BLOCKS).map(|block| pages(block * 512, 1).start);
                for at in copies.clone() {
                    mapped_file_tests::private(cx, &space, at, &file, 1);
                    write(cx, &space, at, 9).expect("it may be written");
                }
                hoard.leave(&mut cx.at, None);
                let mut others = all_frames(cx);
                drop(others.split_off(others.len() - frames));
                cx.drain();
                let child = space.duplicate(&mut cx.at, &cx.me, |_| Goes::Too);
                let Ok(child) = child else {
                    panic!("a fork was refused, with {frames} frames and {CAME_ALONG} unused pages")
                };
                drop((others, hoard));
                Active::with(cx, &child, |cx, child| {
                    for at in copies {
                        assert_eq!(mapped_file_tests::finds(cx, child, at), Some(9), "a copy")
                    }
                });
                drop((child, space, file, room));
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
                assert_eq!(
                    memory().frames.take(&mut cx.at).map(drop),
                    Err(TakeError::NoMemory)
                );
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
                assert_eq!(
                    memory().frames.take(&mut cx.at).map(drop),
                    Err(TakeError::NoMemory)
                );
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
                assert_eq!(
                    one.map(drop),
                    Err(TakeError::NoMemory),
                    "nobody has an unused page"
                );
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

/// 65 pages written, fork, 64 unmapped while memory is short, and then the other process ends (#5045).
/// Without a further unmap, the 64 left-behind pages come back when memory is needed, whether the parent
/// keeps the list or a second fork hands the left-behind note to a child and the parent ends.
#[test]
fn pages_unmapped_without_memory_come_back() {
    alone("unused::pages_unmapped_without_memory_come_back", || {
        once(SMALL, |cx| {
            for via_child in [false, true] {
                let name = format!("via_child={via_child}");
                let parent = Active::own(cx);
                map(cx, &parent, Some(pages(0, 1).start), 65, WRITE).expect("room");
                for page in 0..65u64 {
                    write(cx, &parent, pages(page, 1).start, (page % 250 + 1) as u8)
                        .expect("it may be written");
                }
                let child = shared_tests::fork(cx, &parent);
                let parent = parent.leave();
                // Give `child` its page tables for block 0 before memory runs out.
                Active::with(cx, &child, |cx, child| {
                    assert_eq!(
                        shared_tests::read(cx, child, pages(0, 1).start)
                            .expect("child reads page 0")
                            .0,
                        1
                    );
                });
                let parent = Active::new(parent);
                let others = all_frames(cx);
                unmap(cx, &parent, pages(1, 64)).expect("unmap needs no memory");
                cx.drain();
                // While the child still lives, none of the 64 pages may go.
                assert_eq!(
                    memory().frames.take(&mut cx.at).map(drop),
                    Err(TakeError::NoMemory),
                    "child still has the list: {name}"
                );
                let parent = parent.leave();
                Active::with(cx, &child, |cx, child| {
                    for page in [0u64, 1, 63, 64] {
                        let got = shared_tests::read(cx, child, pages(page, 1).start)
                            .expect("child still has every page");
                        assert_eq!(got.0, (page % 250 + 1) as u8, "child page {page}: {name}");
                    }
                });
                let survivor = if via_child {
                    // Drop `others` briefly so a second fork gets room, then drop the original parent and child.
                    drop(others);
                    let second = shared_tests::fork(cx, &parent);
                    let others2 = all_frames(cx);
                    drop((parent, child));
                    cx.drain();
                    let its_own = all_frames(cx);
                    let came = as_many_as_there_are(cx);
                    assert_eq!(came.len(), 64, "left-behind pages that came back: {name}");
                    drop((others2, its_own, came));
                    second
                } else {
                    drop(child);
                    cx.drain();
                    let its_own = all_frames(cx);
                    let came = as_many_as_there_are(cx);
                    assert_eq!(came.len(), 64, "left-behind pages that came back: {name}");
                    drop((others, its_own, came));
                    parent
                };
                // Page 0 is still mapped and kept its byte.
                Active::with(cx, &survivor, |cx, survivor| {
                    let got = shared_tests::read(cx, survivor, pages(0, 1).start)
                        .expect("page 0 still mapped");
                    assert_eq!(got.0, 1, "page 0 byte kept: {name}");
                });
                drop(survivor);
                cx.drain();
                nothing_is_out(cx, &name)
            }
        })
    })
}

/// A `left_behind` bit says "maybe", so it may be stale if the program maps that place again before the reclaim
/// search comes (#5045). Re-mapped pages keep their bytes; only still-unmapped pages in that turn go back.
#[test]
fn a_stale_left_behind_bit_keeps_new_pages() {
    alone("unused::a_stale_left_behind_bit_keeps_new_pages", || {
        once(SMALL, |cx| {
            for full_remap in [false, true] {
                let name = format!("full_remap={full_remap}");
                let parent = Active::own(cx);
                map(cx, &parent, Some(pages(0, 1).start), 65, WRITE).expect("room");
                for page in 0..65u64 {
                    write(cx, &parent, pages(page, 1).start, (page % 250 + 1) as u8)
                        .expect("it may be written");
                }
                let child = shared_tests::fork(cx, &parent);
                let others = all_frames(cx);
                unmap(cx, &parent, pages(1, 64)).expect("unmap needs no memory");
                cx.drain();
                // Child exits, leaving `parent` alone with stale-candidate `left_behind` bits, BEFORE any search runs.
                drop(child);
                cx.drain();
                drop(others);
                cx.drain();

                let remapped: usize = if full_remap { 64 } else { 32 };
                let fill: u8 = if full_remap { 0xBB } else { 0xAA };
                map(cx, &parent, Some(pages(1, 1).start), remapped, WRITE).expect("remap fits");
                for page in 1..=remapped as u64 {
                    write(cx, &parent, pages(page, 1).start, fill).expect("new page written");
                }

                let others = all_frames(cx);
                let came = as_many_as_there_are(cx);
                let want_reclaimed = 64 - remapped;
                assert_eq!(
                    came.len(),
                    want_reclaimed,
                    "only still-unmapped pages go back: {name}"
                );
                // Re-mapped pages and page 0 must still be present with their exact bytes.
                assert_eq!(glances(0), Some(1), "page 0 kept its byte: {name}");
                for page in 1..=remapped as u64 {
                    assert_eq!(
                        glances(page),
                        Some(fill),
                        "re-mapped page {page} kept its byte: {name}"
                    );
                }
                drop((parent, others, came));
                cx.drain();
                nothing_is_out(cx, &name)
            }
        })
    })
}

/// Forces the reclaim search to meet a multi-piece `map` at the same place as `left_behind` pages (#5045).
/// Pages already covered by the new mapping keep their bytes; only still-unmapped turns are reclaimed.
#[test]
fn a_left_behind_search_beside_a_map() {
    static BOTH: Meeting = Meeting::new("a left-behind search meets a map at the same place");
    alone("unused::a_left_behind_search_beside_a_map", || {
        on(2, 8 << 20, 0, |cx| {
            let made = (cx.cpu.0 == 0).then(|| {
                let parent = Active::own(cx);
                // 600 pages span block 0 (0..512) and block 1 (512..600). Keep page 0 and page 599 mapped so
                // mapping 1..599 does 511 + 64 = 575 >= 512 pages with 23 pages still left, pausing halfway.
                map(cx, &parent, Some(pages(0, 1).start), 600, WRITE).expect("room");
                for page in 0..600u64 {
                    write(cx, &parent, pages(page, 1).start, (page % 200 + 1) as u8)
                        .expect("written");
                }
                let child = shared_tests::fork(cx, &parent);
                let others = all_frames(cx);
                unmap(cx, &parent, pages(1, 598)).expect("unmap needs no memory");
                cx.drain();
                drop(child);
                cx.drain();
                drop(others);
                cx.drain();
                parent.leave()
            });
            let space = Active::new(space_tests::from_the_first(cx, made));
            cx.meet();
            if cx.cpu.0 == 0 {
                let maps = || map(cx, &space, Some(pages(1, 1).start), 598, WRITE);
                at_first_pause(&BOTH, maps).expect("map succeeds");
                cx.meet();
                assert_eq!(glances(0), Some(1), "page 0 mapped page kept");
                assert_eq!(glances(599), Some((599 % 200 + 1) as u8), "page 599 kept");
                for page in 1..10u64 {
                    assert_eq!(
                        glances(page),
                        Some(0x77),
                        "mapped page {page} kept after map finished"
                    );
                }
                drop(space);
                cx.drain();
                cx.meet()
            } else {
                let mut both = BOTH.comes(1);
                both.wait();
                // Pages 1..513 (8 * 64 = 512 pages) are already mapped; touch 1..10 in reverse so no `#4821`
                // unused pages come along, right before the reclaim search runs.
                for page in (1..10u64).rev() {
                    write(cx, &space, pages(page, 1).start, 0x77).expect("new piece writable");
                }
                let others = all_frames(cx);
                let came = as_many_as_there_are(cx);
                // Pages 513..599 (86 pages in block 1) are not yet mapped when `map` pauses after 512 pages.
                assert_eq!(came.len(), 86, "only the unmapped tail goes back");
                assert_eq!(glances(0), Some(1), "page 0 mapped page intact");
                for page in 1..10u64 {
                    assert_eq!(
                        glances(page),
                        Some(0x77),
                        "mapped page {page} intact beside search"
                    );
                }
                drop((others, came));
                cx.drain();
                both.come();
                cx.meet();
                drop(space);
                cx.drain();
                cx.meet();
                nothing_is_out(cx, "a left-behind search beside a map")
            }
            cx.meet()
        })
    })
}

/// Forces the reclaim search to meet an `mremap` halfway while moved pages already sit in a target block whose
/// `left_behind` bit is set, before `arrive` adds the new mapping (#5045). No moved page may go, and the real
/// left-behind page is reclaimed once the move ends.
#[test]
fn a_left_behind_search_beside_a_move() {
    static BOTH: Meeting = Meeting::new("a left-behind search meets an mremap halfway");
    alone("unused::a_left_behind_search_beside_a_move", || {
        on(2, 8 << 20, 0, |cx| {
            let made = (cx.cpu.0 == 0).then(|| {
                let parent = Active::own(cx);
                // Block 0 + block 1: 514 pages to move. Also touch page 511 so block 0 stays non-empty after
                // step 1 (0..510 -> 1026..1536) and step 2 (510..512 -> 1536..1538) hits 512 pages and pauses.
                map(cx, &parent, Some(pages(0, 1).start), 514, WRITE).expect("room");
                // Touch in reverse order so `#4821` brings no extra `unused` pages.
                for page in (0..10u64).rev() {
                    write(cx, &parent, pages(page, 1).start, (page + 1) as u8).expect("written");
                }
                write(cx, &parent, pages(511, 1).start, 11).expect("written");
                for page in (512..514u64).rev() {
                    write(cx, &parent, pages(page, 1).start, (page - 500) as u8).expect("written");
                }
                // Block 2 (pages 1024..1026): create a `left_behind` bit on turn 0 at page 1025.
                map(cx, &parent, Some(pages(1024, 1).start), 2, WRITE).expect("room");
                write(cx, &parent, pages(1024, 1).start, 21).expect("written");
                write(cx, &parent, pages(1025, 1).start, 22).expect("written");
                let child = shared_tests::fork(cx, &parent);
                let others = all_frames(cx);
                unmap(cx, &parent, pages(1025, 1)).expect("unmap needs no memory");
                cx.drain();
                drop(child);
                cx.drain();
                drop(others);
                cx.drain();
                parent.leave()
            });
            let space = Active::new(space_tests::from_the_first(cx, made));
            cx.meet();
            if cx.cpu.0 == 0 {
                // Moving 0..514 to 1026..1540 pauses once in `make_ready` (pause 1) and once in `move_pages`
                // (pause 2), right after pages 0..10 have moved into block 2 (1026..1036) where `left_behind` bit 0 is set.
                let mut pauses = 0u32;
                let mut both = Some(BOTH.stays(1));
                let on_pause = || {
                    pauses += 1;
                    if pauses == 2
                        && let Some(mut stay) = both.take()
                    {
                        stay.stay()
                    }
                };
                at_each_pause(on_pause, || {
                    relocate(cx, &space, pages(0, 514), pages(1026, 514), Leaves::Nothing)
                })
                .expect("move succeeds");
                assert!(both.is_none(), "move paused in move_pages as expected");
                cx.meet();
                assert_eq!(glances(1024), Some(21), "existing page 1024 kept");
                for page in 0..10u64 {
                    assert_eq!(
                        glances(1026 + page),
                        Some((page + 1) as u8),
                        "moved page {} kept its byte",
                        1026 + page
                    );
                }
                assert_eq!(glances(1537), Some(11), "moved page 1537 kept its byte");
                for page in 0..2u64 {
                    assert_eq!(
                        glances(1538 + page),
                        Some((12 + page) as u8),
                        "moved page {} kept its byte",
                        1538 + page
                    );
                }
                // Page 1025 was already reclaimed while `move_pages` was halfway; moved pages stay intact.
                let others = all_frames(cx);
                let came = as_many_as_there_are(cx);
                assert_eq!(
                    came.len(),
                    0,
                    "left-behind page 1025 was already reclaimed during the move"
                );
                assert_eq!(glances(1026), Some(1), "moved page 1026 still intact");
                drop((others, came, space));
                cx.drain();
                cx.meet()
            } else {
                let mut both = BOTH.comes(1);
                both.wait();
                let others = all_frames(cx);
                let came = as_many_as_there_are(cx);
                assert_eq!(
                    came.len(),
                    1,
                    "only left-behind page 1025 goes back while move is halfway"
                );
                drop((others, came));
                cx.drain();
                both.come();
                cx.meet();
                drop(space);
                cx.drain();
                cx.meet();
                nothing_is_out(cx, "a left-behind search beside a move")
            }
            cx.meet()
        })
    })
}

/// Forces the reclaim search to meet a `fork` halfway (both during `Next::Mapping` before blocks are shared and
/// during `Next::List`/`Next::Rights` after block 0 is already shared with the half-built child), and verifies a
/// fork that runs out of memory reclaims left-behind pages itself (#5045).
#[test]
fn a_left_behind_search_beside_a_fork() {
    static BOTH: Meeting = Meeting::new("a left-behind search meets a fork halfway");
    alone("unused::a_left_behind_search_beside_a_fork", || {
        on(2, 8 << 20, 0, |cx| {
            let mut stays = (cx.cpu.0 == 0).then(|| BOTH.stays(2));
            let mut comes = (cx.cpu.0 == 1).then(|| BOTH.comes(2));
            // Part 1: search meets `fork` during `Next::Mapping` (before block 0 is settled/shared).
            // Part 2: search meets `fork` after a shared marked block 0 is shared into `half.theirs`.
            for after_list_shared in [false, true] {
                let name = format!("after_list_shared={after_list_shared}");
                let mut kept_old_child = None;
                let made = (cx.cpu.0 == 0).then(|| {
                    let parent = Active::own(cx);
                    map(cx, &parent, Some(pages(0, 1).start), 65, WRITE).expect("room");
                    for page in 0..65u64 {
                        write(cx, &parent, pages(page, 1).start, (page % 250 + 1) as u8)
                            .expect("written");
                    }
                    if after_list_shared {
                        // Touch 65 more blocks so `Next::List` shares block 0 on hold 1 and pauses before finishing.
                        for b in 1..66u64 {
                            let at = pages(b * 512, 1).start;
                            map(cx, &parent, Some(at), 1, WRITE).expect("room");
                            write(cx, &parent, at, 9).expect("written");
                        }
                    } else {
                        // 140 alternating mappings so `Next::Mapping` pauses before `Next::List` begins.
                        for i in 0..140u64 {
                            let rights = [READ, WRITE][i as usize % 2];
                            let at = pages(1000 + i, 1).start;
                            map(cx, &parent, Some(at), 1, rights).expect("room");
                        }
                    }
                    let old_child = shared_tests::fork(cx, &parent);
                    let others = all_frames(cx);
                    unmap(cx, &parent, pages(1, 64)).expect("unmap needs no memory");
                    cx.drain();
                    if after_list_shared {
                        // Keep `old_child` alive so block 0 stays a shared marked block during the new fork.
                        kept_old_child = Some(old_child);
                    } else {
                        drop(old_child);
                        cx.drain();
                    }
                    drop(others);
                    cx.drain();
                    parent.leave()
                });
                let space = Active::new(space_tests::from_the_first(cx, made));
                cx.meet();
                if let Some(stay) = &mut stays {
                    // For `after_list_shared`: 66 mappings finish on hold 1 (`IN_ONE_PIECE = 64` -> pause 1 in Mapping,
                    // pause 2 in List after block 0 is shared). Wait at pause 2 for `after_list_shared`, pause 1 otherwise.
                    let target_pause = if after_list_shared { 2 } else { 1 };
                    let mut pauses = 0u32;
                    let mut met = false;
                    let on_pause = || {
                        pauses += 1;
                        if pauses == target_pause {
                            met = true;
                            stay.stay()
                        }
                    };
                    let child = at_each_pause(on_pause, || {
                        space.duplicate(&mut cx.at, &cx.me, |_| Goes::Too)
                    })
                    .expect("fork succeeds");
                    assert!(met, "fork paused as expected: {name}");
                    assert_eq!(glances(0), Some(1), "parent page 0 intact: {name}");
                    let parent = space.leave();
                    Active::with(cx, &child, |cx, child| {
                        let got = shared_tests::read(cx, child, pages(0, 1).start)
                            .expect("child page 0 readable");
                        assert_eq!(got.0, 1, "child page 0 intact: {name}");
                    });
                    if after_list_shared {
                        // Once both `old_child` and the new `child` end (3 -> 2 -> 1), all 64 left-behind pages in parent must come back.
                        drop((kept_old_child.take(), child));
                        cx.drain();
                        let others = all_frames(cx);
                        let came = as_many_as_there_are(cx);
                        assert_eq!(
                            came.len(),
                            64,
                            "left-behind pages reclaimed after children end: {name}"
                        );
                        drop((others, came));
                    } else {
                        drop(child);
                    }
                    drop(parent);
                    cx.drain();
                    cx.meet();
                    cx.meet()
                } else if let Some(both) = &mut comes {
                    both.wait();
                    let others = all_frames(cx);
                    let came = as_many_as_there_are(cx);
                    let want = if after_list_shared { 0 } else { 64 };
                    assert_eq!(came.len(), want, "reclaimed while fork is halfway: {name}");
                    drop((others, came));
                    cx.drain();
                    both.come();
                    cx.meet();
                    drop(space);
                    cx.drain();
                    cx.meet();
                    nothing_is_out(cx, &name)
                }
                cx.meet();
            }

            // Part 3: a fork that runs out of memory in `share_all` (`half.lacks_place`) reclaims left-behind pages.
            if cx.cpu.0 == 0 {
                for frames in 0..4 {
                    let mut hoard = Hoard(Default::default());
                    let parent = Active::own(cx);
                    map(cx, &parent, Some(pages(0, 1).start), 65, WRITE).expect("room");
                    for page in 0..65u64 {
                        write(cx, &parent, pages(page, 1).start, (page % 250 + 1) as u8)
                            .expect("written");
                    }
                    for i in 0..120u64 {
                        let rights = [READ, WRITE][i as usize % 2];
                        let at = pages(1000 + i, 1).start;
                        map(cx, &parent, Some(at), 1, rights).expect("room");
                    }
                    let old_child = shared_tests::fork(cx, &parent);
                    let others = all_frames(cx);
                    unmap(cx, &parent, pages(1, 64)).expect("unmap needs no memory");
                    cx.drain();
                    drop(old_child);
                    cx.drain();
                    drop(others);
                    cx.drain();
                    hoard.leave(&mut cx.at, None);
                    let mut others = all_frames(cx);
                    drop(others.split_off(others.len() - frames));
                    cx.drain();
                    let child = parent
                        .duplicate(&mut cx.at, &cx.me, |_| Goes::Too)
                        .expect("fork reclaims left-behind pages");
                    assert_eq!(glances(0), Some(1), "parent page 0 intact after OOM fork");
                    let parent = parent.leave();
                    drop(others);
                    cx.drain();
                    Active::with(cx, &child, |cx, child| {
                        let got = shared_tests::read(cx, child, pages(0, 1).start)
                            .expect("child page 0 readable");
                        assert_eq!(got.0, 1, "child page 0 intact after OOM fork");
                    });
                    drop((child, parent, hoard));
                    cx.drain();
                    nothing_is_out(cx, "OOM fork reclaims left-behind pages")
                }
            }
            cx.meet()
        })
    })
}

/// A fork settles unshared `left_behind` turns before sharing the block with its child (#5045).
#[test]
fn a_fork_settles_unshared_left_behind() {
    alone("unused::a_fork_settles_unshared_left_behind", || {
        once(SMALL, |cx| {
            let parent = Active::own(cx);
            map(cx, &parent, Some(pages(0, 1).start), 65, WRITE).expect("room");
            // Touch in reverse order so `#4821` brings no extra `unused` pages.
            for page in (0..65u64).rev() {
                write(cx, &parent, pages(page, 1).start, (page % 250 + 1) as u8).expect("written");
            }
            let first_child = shared_tests::fork(cx, &parent);
            let others = all_frames(cx);
            unmap(cx, &parent, pages(1, 64)).expect("unmap needs no memory");
            cx.drain();
            // First child exits: block 0 is now unshared with 64 `left_behind` pages, and no search has run yet.
            drop(first_child);
            cx.drain();
            drop(others);
            cx.drain();

            // Keep 16 frames free so the fork succeeds without hitting OOM; the fork itself must settle the
            // 64 unshared `left_behind` pages before sharing block 0 with `second_child`.
            let mut others = all_frames(cx);
            drop(others.split_off(others.len() - 16));
            cx.drain();
            let spare_before = memory().frames.free(&mut cx.at.lend()).0;
            let second_child = shared_tests::fork(cx, &parent);
            cx.drain();
            let spare_after = memory().frames.free(&mut cx.at.lend()).0;
            assert!(
                spare_after > spare_before + 48,
                "fork settles unshared left-behind pages before sharing (before={spare_before}, after={spare_after})"
            );
            assert_eq!(glances(0), Some(1), "parent kept page 0");
            let parent = parent.leave();
            drop(others);
            cx.drain();
            Active::with(cx, &second_child, |cx, child| {
                let got =
                    shared_tests::read(cx, child, pages(0, 1).start).expect("child reads page 0");
                assert_eq!(got.0, 1, "child kept page 0");
            });
            drop((second_child, parent));
            cx.drain();
            nothing_is_out(cx, "a fork settles unshared left-behind")
        })
    })
}

/// An `mremap` (`relocate`) sets `layout.moves` before `make_ready`; if `make_ready` runs out of memory,
/// reclaiming this space's own `left_behind` pages must not be skipped (#5045).
#[test]
fn a_move_reclaims_its_own_left_behind_pages() {
    alone("unused::a_move_reclaims_its_own_left_behind_pages", || {
        once(SMALL, |cx| {
            for in_destination in [false, true] {
                let name = format!("in_destination={in_destination}");
                let parent = Active::own(cx);
                // Block 0: page 0 to move.
                map(cx, &parent, Some(pages(0, 1).start), 1, WRITE).expect("room");
                write(cx, &parent, pages(0, 1).start, 0x5A).expect("written");
                // Block 2 (pages 1024..1089): 65 pages so unmapping 1025..1089 leaves 64 pages behind.
                map(cx, &parent, Some(pages(1024, 1).start), 65, WRITE).expect("room");
                for page in (1024..1089u64).rev() {
                    write(cx, &parent, pages(page, 1).start, (page % 200 + 1) as u8)
                        .expect("written");
                }
                let child = shared_tests::fork(cx, &parent);
                let others = all_frames(cx);
                unmap(cx, &parent, pages(1025, 64)).expect("unmap needs no memory");
                cx.drain();
                // Drop `child` so block 2 becomes unshared with 64 left-behind pages.
                drop(child);
                cx.drain();
                let mut kept_sharer = None;
                let dest = if in_destination {
                    // Keep block 0 shared with a living child while block 2 has left-behind pages in the
                    // destination block itself: first give block 2 its own unshared pages (already unshared),
                    // then keep block 0 shared by forking a child that only gets block 0 (`Goes::StaysHere`
                    // for block 2, so block 2 stays unshared with its 64 left-behind pages!).
                    drop(others);
                    cx.drain();
                    let block2_start = pages(1024, 1).start;
                    let sharer = parent
                        .duplicate(&mut cx.at, &cx.me, |part| {
                            if part.range.start == block2_start {
                                Goes::StaysHere
                            } else {
                                Goes::Too
                            }
                        })
                        .expect("sharer fork");
                    kept_sharer = Some(sharer);
                    pages(1090, 1)
                } else {
                    drop(others);
                    cx.drain();
                    pages(512, 1)
                };
                // Exhaust all free frames: `make_ready` needs a frame for the new destination list (or `own_list`
                // for shared block 0) and must reclaim `parent`'s own 64 left-behind pages in block 2.
                let others = all_frames(cx);
                relocate(cx, &parent, pages(0, 1), dest, Leaves::Nothing).unwrap_or_else(|why| {
                    panic!("mremap reclaims its own left-behind pages ({name}): {why:?}")
                });
                let dest_page = (dest.start.get() - pages(0, 1).start.get()) / PAGE as u64;
                assert_eq!(
                    glances(dest_page),
                    Some(0x5A),
                    "moved page kept its byte: {name}"
                );
                assert_eq!(
                    glances(1024),
                    Some((1024 % 200 + 1) as u8),
                    "page 1024 kept its byte: {name}"
                );
                drop((others, kept_sharer, parent));
                cx.drain();
                nothing_is_out(cx, &name)
            }
        })
    })
}

/// When reclaiming `left_behind` (or `unused`) pages empties a block's list, its empty list frame and page
/// tables go back immediately instead of staying until the space ends (#5045).
#[test]
fn empty_blocks_go_after_left_behind_reclaim() {
    alone("unused::empty_blocks_go_after_left_behind_reclaim", || {
        once(SMALL, |cx| {
            // So few that one page of the heap has room for all of them, and for a child's, and for who has the two memories.
            const BLOCKS: u64 = 12;
            let parent = Active::own(cx);
            // Warm the block-map slab page on a whole block so the frame delta below measures only lists and tables.
            map(cx, &parent, Some(pages(100 * 512, 1).start), 1, WRITE).expect("room");
            write(cx, &parent, pages(100 * 512, 1).start, 1).expect("written");
            unmap(cx, &parent, pages(100 * 512, 1)).expect("unmap warmup");
            for block in 0..BLOCKS {
                map(cx, &parent, Some(pages(block * 512, 1).start), 2, WRITE).expect("room");
            }
            cx.drain();
            let before = memory().frames.free(&mut cx.at.lend());

            // Touch page 1 of each block (leaving page 0 mapped and untouched in each block).
            for block in 0..BLOCKS {
                write(cx, &parent, pages(block * 512 + 1, 1).start, 1).expect("written");
            }
            let child = shared_tests::fork(cx, &parent);
            let others = all_frames(cx);
            for block in 0..BLOCKS {
                unmap(cx, &parent, pages(block * 512 + 1, 1)).expect("unmap needs no memory");
            }
            cx.drain();
            drop(child);
            cx.drain();
            let its_own = all_frames(cx);
            let came = as_many_as_there_are(cx);
            // For each block a page, an empty list frame and a leaf table, and 1 PD + 1 PDPT.
            assert_eq!(
                came.len(),
                (BLOCKS as usize) * 3 + 2,
                "reclaiming empty blocks gives back data, lists, and page tables"
            );
            drop((others, its_own, came));
            cx.drain();
            let after = memory().frames.free(&mut cx.at.lend());
            assert_eq!(
                after, before,
                "empty blocks keep neither list frames nor page tables after left-behind reclaim"
            );
            // Untouched page 0 in each block is still mapped and usable.
            write(cx, &parent, pages(0, 1).start, 7).expect("untouched mapping still writable");
            assert_eq!(glances(0), Some(7));
            drop(parent);
            cx.drain();
            nothing_is_out(cx, "empty blocks after left-behind reclaim");

            // Also check when reclaiming `#4821` unused zero pages empties a block: write `0..BEGUN` to bring
            // unused zero pages behind them, unmap `0..BEGUN`, then reclaim the remaining unused pages.
            let space = Active::own(cx);
            map(cx, &space, Some(pages(0, 1).start), 64, WRITE).expect("room");
            cx.drain();
            let before = memory().frames.free(&mut cx.at.lend());
            for page in 0..BEGUN {
                write(cx, &space, pages(page, 1).start, 1).expect("written");
            }
            unmap(cx, &space, pages(0, BEGUN as usize)).expect("unmap written prefix");
            cx.drain();
            let others = all_frames(cx);
            let came = as_many_as_there_are(cx);
            // `CAME_ALONG` unused zero pages + 1 empty list frame + 3 page tables (leaf, PD, PDPT).
            assert_eq!(
                came.len(),
                CAME_ALONG + 4,
                "reclaiming unused zero pages also frees empty list and page tables"
            );
            drop((others, came));
            cx.drain();
            let after = memory().frames.free(&mut cx.at.lend());
            assert_eq!(
                after, before,
                "empty block keeps neither list nor page tables after unused reclaim"
            );
            drop(space);
            cx.drain();
            nothing_is_out(cx, "empty block after unused reclaim")
        })
    })
}

/// When reclaiming `#4821` unused pages empties a block's list (after `MADV_DONTNEED`, `MAP_FIXED`, or
/// before/after a fork), its empty list frame and page tables go back immediately instead of staying until
/// the space ends.
#[test]
fn empty_blocks_go_after_unused_reclaim() {
    alone("unused::empty_blocks_go_after_unused_reclaim", || {
        once(SMALL, |cx| {
            // So few that one page of the heap has room for all of them, and for a child's, and for who has the two memories.
            const BLOCKS: u64 = 12;
            let space = Active::own(cx);
            // Warm the block-map slab page on a whole block so frame counts below measure only lists and tables.
            map(cx, &space, Some(pages(100 * 512, 1).start), 1, WRITE).expect("room");
            write(cx, &space, pages(100 * 512, 1).start, 1).expect("written");
            unmap(cx, &space, pages(100 * 512, 1)).expect("unmap warmup");
            for block in 0..BLOCKS {
                map(cx, &space, Some(pages(block * 512, 1).start), 64, WRITE).expect("room");
            }
            cx.drain();
            let before = memory().frames.free(&mut cx.at.lend());

            // Part 1: touch `0..BEGUN` in each block (bringing unused zero pages), forget `0..BEGUN` with
            // `MADV_DONTNEED`, then reclaim the remaining unused pages.
            for block in 0..BLOCKS {
                for page in 0..BEGUN {
                    write(cx, &space, pages(block * 512 + page, 1).start, 1).expect("written");
                }
                space_tests::forget(cx, &space, pages(block * 512, BEGUN as usize))
                    .expect("forget written prefix");
            }
            cx.drain();
            let others = all_frames(cx);
            let came = as_many_as_there_are(cx);
            // BLOCKS * (CAME_ALONG unused pages + 1 empty list + 1 leaf table) + 1 PD + 1 PDPT.
            assert_eq!(
                came.len(),
                (BLOCKS as usize) * (CAME_ALONG + 2) + 2,
                "reclaiming empty blocks gives back unused pages, lists, and page tables"
            );
            drop((others, came));
            cx.drain();
            let after = memory().frames.free(&mut cx.at.lend());
            assert_eq!(
                after, before,
                "empty blocks keep neither list frames nor page tables after unused reclaim"
            );
            // Forking after reclaim must not hand any empty list to the child.
            let child = shared_tests::fork(cx, &space);
            drop(child);
            cx.drain();
            assert_eq!(
                memory().frames.free(&mut cx.at.lend()),
                before,
                "fork after reclaim leaves no empty block"
            );

            // Part 2: forget `0..BEGUN` in each block and fork immediately (before any OOM look):
            // `fork` settles each block and removes empty blocks instead of sharing empty lists with the child.
            for block in 0..BLOCKS {
                for page in 0..BEGUN {
                    write(cx, &space, pages(block * 512 + page, 1).start, 1).expect("written");
                }
                space_tests::forget(cx, &space, pages(block * 512, BEGUN as usize))
                    .expect("forget written prefix");
            }
            cx.drain();
            let child = shared_tests::fork(cx, &space);
            cx.drain();
            // Only the child's root table (1 frame) plus heap space should be out, not 16 empty lists/tables.
            let with_child = memory().frames.free(&mut cx.at.lend());
            assert!(
                before.0.saturating_sub(with_child.0) <= 4,
                "fork settles and frees empty blocks instead of sharing empty lists (before={before:?}, with_child={with_child:?})"
            );
            drop(child);
            cx.drain();
            assert_eq!(
                memory().frames.free(&mut cx.at.lend()),
                before,
                "parent has no empty block left after fork settles"
            );

            // Part 3: `MAP_FIXED` over the written prefix leaves only unused pages; settling empties the block.
            for page in 0..BEGUN {
                write(cx, &space, pages(page, 1).start, 1).expect("written");
            }
            map(cx, &space, Some(pages(0, 1).start), BEGUN as usize, WRITE)
                .expect("MAP_FIXED over written prefix");
            cx.drain();
            let others = all_frames(cx);
            let came = as_many_as_there_are(cx);
            assert_eq!(
                came.len(),
                CAME_ALONG + 4,
                "MAP_FIXED followed by unused reclaim frees empty list and page tables"
            );
            drop((others, came));
            cx.drain();
            assert_eq!(
                memory().frames.free(&mut cx.at.lend()),
                before,
                "no empty block left after MAP_FIXED and unused reclaim"
            );

            drop(space);
            cx.drain();
            nothing_is_out(cx, "empty blocks after unused reclaim")
        })
    })
}

/// An ordinary `munmap` that empties a block while an untouched mapping stays in the block gives back the
/// empty list frame and page tables immediately.
#[test]
fn an_unmap_gives_back_an_empty_block() {
    alone("unused::an_unmap_gives_back_an_empty_block", || {
        once(SMALL, |cx| {
            const BLOCKS: u64 = 16;
            let space = Active::own(cx);
            // Warm the block-map slab page on a whole block so the frame delta below measures only lists and tables.
            map(cx, &space, Some(pages(100 * 512, 1).start), 1, WRITE).expect("room");
            write(cx, &space, pages(100 * 512, 1).start, 1).expect("written");
            unmap(cx, &space, pages(100 * 512, 1)).expect("unmap warmup");
            for block in 0..BLOCKS {
                map(cx, &space, Some(pages(block * 512, 1).start), 2, WRITE).expect("room");
            }
            cx.drain();
            let before = memory().frames.free(&mut cx.at.lend());

            for block in 0..BLOCKS {
                write(cx, &space, pages(block * 512 + 1, 1).start, 1).expect("written");
            }
            for block in 0..BLOCKS {
                unmap(cx, &space, pages(block * 512 + 1, 1)).expect("unmap succeeds");
            }
            cx.drain();
            let after = memory().frames.free(&mut cx.at.lend());
            assert_eq!(
                after, before,
                "ordinary unmap gives back empty blocks when an untouched mapping stays"
            );
            write(cx, &space, pages(0, 1).start, 9).expect("untouched mapping still writable");
            assert_eq!(glances(0), Some(9));
            drop(space);
            cx.drain();
            nothing_is_out(cx, "ordinary unmap empty blocks")
        })
    })
}

/// An `mremap` whose first source slice holds only `#4821` unused zero pages prepares a destination block in
/// `make_ready`, then a concurrent look reclaims those unused pages during `make_ready`'s pause. `move_step`
/// must not allocate page tables for the now-empty slice, and `arrive` must free the empty destination block.
#[test]
fn a_move_with_only_unused_pages_leaves_no_empty_block() {
    static BOTH: Meeting = Meeting::new("a look reclaims unused pages during make_ready pause");
    alone(
        "unused::a_move_with_only_unused_pages_leaves_no_empty_block",
        || {
            on(2, 8 << 20, 0, |cx| {
                let mut stays = (cx.cpu.0 == 0).then(|| BOTH.stays(1));
                let mut comes = (cx.cpu.0 == 1).then(|| BOTH.comes(1));
                if let Some(both) = &mut stays {
                    let space = Active::own(cx);
                    // Warm slab pages for blocks and mappings so frame deltas count only lists and page tables.
                    for b in 100..108u64 {
                        map(cx, &space, Some(pages(b * 512, 1).start), 1, WRITE).expect("room");
                        write(cx, &space, pages(b * 512, 1).start, 1).expect("written");
                    }
                    for b in 100..108u64 {
                        unmap(cx, &space, pages(b * 512, 1)).expect("unmap warmup");
                    }
                    // One mapping spanning blocks 0..4 (1537 pages):
                    // - block 0: `0..BEGUN` written -> `BEGUN..BEGUN + CAME_ALONG` are unused zero pages.
                    // - block 1: untouched.
                    // - block 2 (`1024`) and block 3 (`1536`): one written page each so `make_ready` pauses after
                    //   preparing block 4 (for `BEGUN..511`) and block 6 (for `1024`), before preparing block 7.
                    map(cx, &space, Some(pages(0, 1).start), 1537, WRITE).expect("room");
                    for page in 0..BEGUN {
                        write(cx, &space, pages(page, 1).start, 1).expect("written");
                    }
                    write(cx, &space, pages(1024, 1).start, 2).expect("written");
                    write(cx, &space, pages(1536, 1).start, 3).expect("written");
                    cx.drain();
                    let free_before = memory().frames.free(&mut cx.at.lend());
                    cx.meet();

                    let len = 1537 - BEGUN as usize;
                    let from = pages(BEGUN, len);
                    // Shift by +1 page within the block so `is_even` is false and `make_ready` prepares empty block 4.
                    let to = pages(2048 + BEGUN + 1, len);
                    let mut frames_at_pause = 0u64;
                    let mut paused = false;
                    let on_pause = || {
                        if !paused {
                            paused = true;
                            both.stay();
                            frames_at_pause = Fake::counts()[Count::FrameOut as usize];
                        }
                    };
                    at_each_pause(on_pause, || relocate(cx, &space, from, to, Leaves::Nothing))
                        .expect("relocate succeeds");
                    assert!(paused, "make_ready paused as expected");
                    let frames_after_pause =
                        Fake::counts()[Count::FrameOut as usize] - frames_at_pause;
                    // After Pause 1: 1 list for block 7 (in `make_ready`) + 2 leaf page tables for blocks 6 and 7
                    // (in `move_pages`). Empty block 4 must allocate 0 page tables.
                    assert_eq!(
                        frames_after_pause, 3,
                        "move_step allocates no page table for an empty slice"
                    );
                    cx.drain();
                    let free_after = memory().frames.free(&mut cx.at.lend());
                    assert_eq!(
                        free_after.0,
                        free_before.0 + CAME_ALONG,
                        "move whose unused pages were reclaimed leaves no empty destination block"
                    );
                    // Moved pages and untouched prefix keep their exact bytes.
                    assert_eq!(glances(0), Some(1), "prefix page 0 kept");
                    assert_eq!(
                        glances(2048 + 1024 + 1),
                        Some(2),
                        "moved page from block 2 kept"
                    );
                    assert_eq!(
                        glances(2048 + 1536 + 1),
                        Some(3),
                        "moved page from block 3 kept"
                    );
                    cx.meet();
                    drop(space);
                    cx.drain();
                    cx.meet()
                } else if let Some(both) = &mut comes {
                    cx.meet();
                    both.wait();
                    let others = all_frames(cx);
                    let came = as_many_as_there_are(cx);
                    assert_eq!(
                        came.len(),
                        CAME_ALONG,
                        "all unused pages reclaimed during pause"
                    );
                    drop((others, came));
                    cx.drain();
                    both.come();
                    cx.meet();
                    cx.meet();
                    nothing_is_out(cx, "a move with only unused pages")
                }
                cx.meet()
            })
        },
    )
}

/// A program forks again, and its first child ends in the middle of that. Both have a list in which the parent has left pages behind.
/// The child ends at each place where the fork takes memory for its own lists. One of those is after the parent has seen that the child
/// still has the list, and before it counts one more. Then it's alone, and the list and all its pages are still the parent's (#5045).
#[test]
fn a_child_ends_as_its_parent_shares_what_was_left_behind() {
    const PLACES: u32 = 4;
    static ENDS: Meeting = Meeting::new("a child ends in the middle of a fork");
    alone(
        "unused::a_child_ends_as_its_parent_shares_what_was_left_behind",
        || {
            on(2, 8 << 20, 0, |cx| {
                let mut stays = (cx.cpu.0 == 0).then(|| ENDS.stays(PLACES));
                let mut comes = (cx.cpu.0 == 1).then(|| ENDS.comes(PLACES));
                for place in 0..PLACES {
                    let mut parent = None;
                    let first = (cx.cpu.0 == 0).then(|| {
                        let space = Active::own(cx);
                        map(cx, &space, Some(pages(0, 1).start), 65, WRITE).expect("room");
                        for page in (0..65u64).rev() {
                            write(cx, &space, pages(page, 1).start, 7).expect("written");
                        }
                        let first = shared_tests::fork(cx, &space);
                        let others = all_frames(cx);
                        unmap(cx, &space, pages(1, 64)).expect("needs no memory");
                        drop(others);
                        cx.drain();
                        parent = Some(space);
                        first
                    });
                    let first = space_tests::from_the_first(cx, first);
                    cx.meet();
                    if let (Some(space), Some(stays)) = (parent, &mut stays) {
                        drop(first);
                        cx.meet();
                        let mut pieces = 0;
                        let ends = || {
                            if pieces == place {
                                stays.stay()
                            }
                            pieces += 1;
                            false
                        };
                        let child = Fake::during_if(Place::Counts(Count::PieceOut), ends, || {
                            space.duplicate(&mut cx.at, &cx.me, |_| Goes::Too)
                        });
                        let child = child.expect("there is memory");
                        if pieces <= place {
                            stays.stay()
                        }
                        cx.drain();
                        assert_eq!(byte(cx, &space, 0), Some(7), "the parent's page");
                        Active::with(cx, &child, |cx, child| {
                            assert_eq!(byte(cx, child, 0), Some(7), "the child's page")
                        });
                        drop((space.leave(), child));
                        cx.drain();
                    } else if let Some(comes) = &mut comes {
                        cx.meet();
                        comes.wait();
                        drop(first);
                        cx.drain();
                        comes.come();
                    }
                    cx.meet();
                    if cx.cpu.0 == 0 {
                        nothing_is_out(cx, "all that")
                    }
                    cx.meet()
                }
            })
        },
    )
}

/// The block that a move is about to come into has only unused pages, beside the new place. A look takes them while the move pauses.
#[test]
fn a_look_beside_a_move_keeps_its_block() {
    static BOTH: Meeting = Meeting::new("a look takes the unused pages beside the new place");
    alone("unused::a_look_beside_a_move_keeps_its_block", || {
        on(2, 8 << 20, 0, |cx| {
            let mut stays = (cx.cpu.0 == 0).then(|| BOTH.stays(1));
            let mut comes = (cx.cpu.0 == 1).then(|| BOTH.comes(1));
            if let Some(both) = &mut stays {
                let space = Active::own(cx);
                map(cx, &space, Some(pages(0, 1).start), 1537, WRITE).expect("room");
                for (page, value) in [(0, 1), (1024, 2), (1536, 3)] {
                    write(cx, &space, pages(page, 1).start, value).expect("written");
                }
                map(cx, &space, Some(pages(2048, 1).start), 100, WRITE).expect("room");
                for page in 0..BEGUN {
                    write(cx, &space, pages(2048 + page, 1).start, 7).expect("written");
                }
                space_tests::forget(cx, &space, pages(2048, BEGUN as usize)).expect("forgotten");
                cx.drain();
                cx.meet();
                let mut paused = false;
                let on_pause = || {
                    if !paused {
                        paused = true;
                        both.stay();
                    }
                };
                at_each_pause(on_pause, || {
                    relocate(
                        cx,
                        &space,
                        pages(0, 1537),
                        pages(2048 + 200, 1537),
                        Leaves::Nothing,
                    )
                })
                .expect("it moves");
                assert!(paused, "it paused");
                for (page, value) in [(0, 1), (1024, 2), (1536, 3), (1, 0)] {
                    assert_eq!(
                        byte(cx, &space, 2048 + 200 + page),
                        Some(value),
                        "page {page}"
                    );
                }
                assert_eq!(byte(cx, &space, 2048), Some(0));
                cx.meet();
                drop(space);
                cx.drain();
                cx.meet();
                nothing_is_out(cx, "a look beside a move")
            } else if let Some(both) = &mut comes {
                cx.meet();
                both.wait();
                let others = all_frames(cx);
                let came = as_many_as_there_are(cx);
                assert!(came.len() >= CAME_ALONG, "only {} came back", came.len());
                drop((others, came));
                cx.drain();
                both.come();
                cx.meet();
                cx.meet()
            }
            cx.meet()
        })
    })
}

/// A fork that settles an unshared block whose left-behind pages still belong to another list (and/or sit among
/// many one-page mappings) counts every mapping lookup and dropped slot toward its hold budget, pausing after
/// each turn instead of doing all 8 turns in one hold (#5045).
#[test]
fn a_fork_settles_shared_left_behind_in_turns() {
    alone("unused::a_fork_settles_shared_left_behind_in_turns", || {
        once(16 << 20, |cx| {
            const BLOCKS: u64 = 2;
            const TOTAL: u64 = BLOCKS * 512;
            for checkerboard in [false, true] {
                let name = format!("checkerboard={checkerboard}");
                let space = Active::own(cx);
                if checkerboard {
                    for p in 0..TOTAL {
                        let new = carrick_mem::NewMapping {
                            rights: Some(WRITE),
                            mark: carrick_mem::Mark((p % 2) as u8),
                            what: carrick_mem::Mapped::Private(None),
                        };
                        space_tests::map_at(cx, &space, Some(pages(p, 1).start), 1, new)
                            .expect("room");
                    }
                } else {
                    map(cx, &space, Some(pages(0, 1).start), TOTAL as usize, WRITE).expect("room");
                }
                for p in (0..TOTAL).rev() {
                    write(cx, &space, pages(p, 1).start, (p as u8) | 1).expect("written");
                }
                let first = shared_tests::fork(cx, &space);
                let others = all_frames(cx);
                if checkerboard {
                    for p in (1..TOTAL).step_by(2) {
                        unmap(cx, &space, pages(p, 1)).expect("unmap needs no memory");
                    }
                } else {
                    for b in 0..BLOCKS {
                        unmap(cx, &space, pages(b * 512 + 1, 511)).expect("unmap needs no memory");
                    }
                }
                drop(others);
                cx.drain();
                // Make `first` take its own lists so `space`'s lists become unshared while every unmapped
                // page still has frame count 2 (`frames.is_shared(frame) == true`).
                for b in 0..BLOCKS {
                    space_tests::put(cx, &first, pages(b * 512, 1).start.get(), &mut [9])
                        .expect("first owns block");
                }
                cx.drain();
                let mut pauses = 0u32;
                let second = at_each_pause(|| pauses += 1, || shared_tests::fork(cx, &space));
                // 2 blocks * 8 turns = 16 turns; with 1 turn per hold during `Next::List`, at least 16 pauses
                // occur in `Next::List` alone (plus `Next::Mapping` for checkerboard).
                let mapping_pauses = if checkerboard {
                    (TOTAL / 2 / 64) as u32
                } else {
                    0
                };
                let min_pauses = mapping_pauses + (BLOCKS as u32) * 8;
                assert!(
                    pauses >= min_pauses,
                    "holds of a fork settling shared left-behind turns: {pauses}, wanted at least {min_pauses} ({name})"
                );
                drop((second, first, space));
                cx.drain();
                nothing_is_out(cx, &name)
            }
        })
    })
}
