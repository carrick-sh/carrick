//! Pages that came along with another one and that nobody has used: `space/unused.rs` of `carrick-mem`. They go back before anybody
//! hears that there is no memory.
use super::*;
use crate::space_tests::relocate;
use carrick_mem::Leaves;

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
    /// 1 once the second space's list is held, 2 once somebody waits for it, and 3 when the first space has gone.
    static STEP: AtomicU32 = AtomicU32::new(0);
    /// Of the first space.
    const PAGES: u64 = 16;
    fn comes_to(step: u32) {
        while STEP.load(Acquire) < step {
            thread::yield_now()
        }
    }
    alone("unused::a_look_has_one_space_at_a_time", || {
        on(3, SMALL, 0, |cx| {
            // Its program has used all that came along. Whoever looks finds that out.
            let first = (cx.cpu.0 == 0).then(|| begun(cx, PAGES).leave());
            let first = space_tests::from_the_first(cx, first);
            match cx.cpu.0 {
                0 => {
                    drop(first);
                    let second = begun(cx, BEGUN);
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
fn moves(cx: &mut Cx, space: &Active, n: usize, [from, to]: [u64; 2]) {
    let done = relocate(cx, space, pages(from, n), pages(to, n), Leaves::Nothing);
    done.expect("it needs no memory")
}
/// The one that comes does so once, as `body` gives way for the first time.
fn at_first_pause<R>(both: &Meeting, body: impl FnOnce() -> R) -> R {
    let mut both = Some(both.stays(1));
    let stays = || {
        if let Some(mut both) = both.take() {
            both.stay()
        }
    };
    at_each_pause(stays, body)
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
/// The same with pages that a child has too, and the child ends before anybody looks at its space. So nobody has seen that these pages
/// were there, and only the next look finds them.
#[test]
fn pages_of_two_move_past_a_look() {
    static BOTH: Meeting = Meeting::new("a move and an end come in the middle of a look");
    alone("unused::pages_of_two_move_past_a_look", || {
        on(2, SMALL, 0, |cx| {
            if cx.cpu.0 == 1 {
                let (parent, child) = long_with_a_child(cx, &[100, FAR]);
                cx.meet();
                let mut both = BOTH.comes(1);
                both.wait();
                moves(cx, &parent, 16, [FAR, 0]);
                drop(child);
                cx.drain();
                both.come();
                cx.meet();
                let there: Vec<_> = has(0..16).collect();
                let wants: Vec<_> = (0..BEGUN).collect();
                assert_eq!(
                    there, wants,
                    "pages that moved past a look, and had two owners"
                );
                drop(parent);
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
                nothing_is_out(cx, "a move and an end beside a look")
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
/// Two CPUs look for unused pages, and find none. While the first one gives way, the second one is done, and then pages come along
/// again, just as often as before. The first one hears of them.
#[test]
fn a_look_ends_long_after_another() {
    static BOTH: Meeting = Meeting::new("a whole look, and new pages, in the middle of a look");
    alone("unused::a_look_ends_long_after_another", || {
        on(2, SMALL, 0, |cx| {
            if cx.cpu.0 == 1 {
                // It's before the other one's space, so that look has been here already.
                let space = Active::own(cx);
                map(cx, &space, Some(pages(0, 1).start), 64, WRITE).expect("room");
                let frame = |_| memory().frames.take(&mut cx.at).expect("there is memory");
                let some: Vec<_> = (0..100).map(frame).collect();
                cx.drain();
                cx.meet();
                cx.meet();
                let mut both = BOTH.comes(1);
                both.wait();
                assert_eq!(memory().frames.take(&mut cx.at).map(drop), Err(NoMemory));
                drop(some);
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
                cx.meet();
                // As many touches bring others as in the other space, and the program has used all of them.
                let space = long(cx, 16);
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
                    Err(NoMemory),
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
                // Now that `layout.moves` is `None`, the genuine left-behind page 1025 must come back.
                let others = all_frames(cx);
                let came = as_many_as_there_are(cx);
                assert_eq!(
                    came.len(),
                    1,
                    "left-behind page 1025 comes back after move finishes"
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
                    0,
                    "left-behind scan skips while a move is halfway"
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
            // Part 1: search meets `fork` during `Next::Mapping` (before block 0 is shared).
            // Part 2: search meets `fork` after block 0 is already shared in `half.theirs`.
            for after_list_shared in [false, true] {
                let name = format!("after_list_shared={after_list_shared}");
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
                    drop(old_child);
                    cx.drain();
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
                        // Once the new child ends, all 64 left-behind pages in parent must come back.
                        drop(child);
                        cx.drain();
                        let others = all_frames(cx);
                        let came = as_many_as_there_are(cx);
                        assert_eq!(
                            came.len(),
                            64,
                            "left-behind pages reclaimed after child ends: {name}"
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

/// Pages of a `Goes::StaysHere` (`MADV_DONTFORK`) mapping that share a 2 MiB block with a `Goes::Too` mapping
/// stay in the child's shared list while the parent lives, and come back once the parent ends and memory runs out (#5045).
#[test]
fn pages_that_stayed_in_the_parent_come_back() {
    const STAYS: Mark = Mark(1);
    alone("unused::pages_that_stayed_in_the_parent_come_back", || {
        once(8 << 20, |cx| {
            let parent = Active::own(cx);
            let stays = NewMapping {
                rights: Some(WRITE),
                mark: STAYS,
                what: Mapped::Private(None),
            };
            let goes = || NewMapping {
                rights: Some(WRITE),
                mark: Mark::default(),
                what: Mapped::Private(None),
            };
            // Block 0: 0..64 stay in parent, 64..65 go to child. Block 1: 512..514 all go to child.
            map_at(cx, &parent, Some(pages(0, 1).start), 64, stays).expect("room");
            map_at(cx, &parent, Some(pages(64, 1).start), 1, goes()).expect("room");
            map_at(cx, &parent, Some(pages(512, 1).start), 2, goes()).expect("room");
            // Touch in reverse order per range so `#4821` brings zero `unused` pages.
            for page in (0..64u64).rev() {
                write(cx, &parent, pages(page, 1).start, (page + 1) as u8).expect("written");
            }
            write(cx, &parent, pages(64, 1).start, 65).expect("written");
            write(cx, &parent, pages(513, 1).start, 202).expect("written");
            write(cx, &parent, pages(512, 1).start, 201).expect("written");

            let child = parent
                .duplicate(&mut cx.at, &cx.me, |part| match part.mark {
                    STAYS => Goes::StaysHere,
                    _ => Goes::Too,
                })
                .expect("fork succeeds");

            // While the parent lives, the list is still shared and nothing may come back.
            {
                let others = all_frames(cx);
                let came = as_many_as_there_are(cx);
                assert_eq!(came.len(), 0, "shared with parent: nothing comes back yet");
                drop((others, came));
                cx.drain();
            }
            assert_eq!(glances(0), Some(1), "parent page 0 still intact");
            assert_eq!(glances(63), Some(64), "parent page 63 still intact");

            // Once the parent ends, the child owns block 0's list alone; pages 0..64 are unreachable and come back.
            drop(parent);
            cx.drain();

            Active::with(cx, &child, |cx, child| {
                let others = all_frames(cx);
                let came = as_many_as_there_are(cx);
                assert_eq!(came.len(), 64, "pages that stayed in the parent come back");
                // Bits are settled, so a second look reclaims nothing more.
                let again = as_many_as_there_are(cx);
                assert_eq!(again.len(), 0, "no extra pages after bits settled");
                drop((others, came, again));
                cx.drain();
                assert_eq!(
                    shared_tests::read(cx, child, pages(64, 1).start)
                        .expect("child page 64")
                        .0,
                    65,
                    "child mapped page 64 kept its byte"
                );
                assert_eq!(
                    shared_tests::read(cx, child, pages(512, 1).start)
                        .expect("child page 512")
                        .0,
                    201,
                    "child block 1 page 512 kept its byte"
                );
                assert_eq!(
                    shared_tests::read(cx, child, pages(513, 1).start)
                        .expect("child page 513")
                        .0,
                    202,
                    "child block 1 page 513 kept its byte"
                );
            });
            drop(child);
            cx.drain();
            nothing_is_out(cx, "pages that stayed in the parent come back")
        })
    })
}
