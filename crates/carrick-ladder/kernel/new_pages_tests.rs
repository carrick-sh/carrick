//! The tests of `kernel/memory.rs` about the first touch of new memory: how many pages it brings.
use crate::{
    cx::Cx,
    memory_tests::out,
    shared_tests::{alone, fork, glances, read, write},
    space_tests::{ALL, Active, READ, Space, WRITE, from_the_first, get, map, range, unmap, va},
};
use carrick_arch::{PAGE, UserVa};
use carrick_bare::Meeting;
use carrick_ladder::one_each::{OneEach, Place};
use carrick_wire::Count;

/// False if `test` isn't in this file.
pub fn row(cx: &mut Cx, test: &str) -> bool {
    match test {
        "new_pages_in_order_come_together" => alone(cx, new_pages_in_order_come_together),
        "new_pages_here_and_there_come_alone" => alone(cx, new_pages_here_and_there_come_alone),
        "new_pages_stay_in_their_place" => alone(cx, new_pages_stay_in_their_place),
        "new_code_comes_page_by_page" => alone(cx, new_code_comes_page_by_page),
        "new_pages_go_back_one_by_one" => alone(cx, new_pages_go_back_one_by_one),
        "a_block_goes_in_one" => alone(cx, a_block_goes_in_one),
        "a_child_has_new_pages_of_its_own" => alone(cx, a_child_has_new_pages_of_its_own),
        "somebody_is_there_before_new_pages" => somebody_is_there_before_new_pages(cx),
        _ => return false,
    }
    true
}

/// Where the tests have their pages: 2 MiB begin there.
const HERE: u64 = 1 << 21;
/// So many pages are in 2 MiB.
const BLOCK: usize = 512;
fn place(page: usize) -> UserVa {
    va(HERE + (page * PAGE) as u64)
}
/// In that order: faults, frames that were taken, those that nobody needed, and flushes.
fn takes(cx: &mut Cx, step: impl FnOnce(&mut Cx) -> u64) -> [u64; 4] {
    let before = OneEach::counts();
    let faults = step(cx);
    let after = OneEach::counts();
    let more = |what: Count| after[what as usize] - before[what as usize];
    [
        faults,
        more(Count::FrameOut),
        more(Count::FrameUnused),
        more(Count::Flush),
    ]
}
/// Writes to one page.
fn touch(cx: &mut Cx, space: &Space, page: usize) -> [u64; 4] {
    takes(cx, |cx| {
        write(cx, space, place(page), page as u8 | 1).expect("it may be written")
    })
}
/// Writes to each of them that has no entry yet, from the first on. So they are all there.
fn touch_all(cx: &mut Cx, space: &Space, pages: impl IntoIterator<Item = usize>) {
    for page in pages {
        touch(cx, space, page);
    }
}
/// The pages of `all` that a program finds without the kernel's help.
fn there(all: impl IntoIterator<Item = usize>) -> impl Iterator<Item = usize> {
    all.into_iter()
        .filter(|page| glances(place(*page)).is_some())
}

/// Somebody writes to new memory in order. Each fault brings as many pages as already lie right before it, 64 at most, and it
/// begins anew in each 2 MiB. Every page costs one frame, and nobody flushes. All of them are zeros, whoever had their frames
/// before. It's the same for somebody who reads.
fn new_pages_in_order_come_together(cx: &mut Cx) {
    /// The faults in 2 MiB.
    const FAULTS: [usize; 14] = [0, 1, 2, 4, 8, 16, 32, 64, 128, 192, 256, 320, 384, 448];
    /// What is left behind two whole blocks. The last fault finds 96 pages before it, and 4 up to the end of the mapping.
    const REST: usize = 100;
    const LAST: [usize; 9] = [0, 1, 2, 4, 8, 16, 32, 64, 96];
    let first_page_in = |block: usize| move |page: usize| block * BLOCK + page;
    for reads in [false, true] {
        let space = Active::own(cx);
        map(cx, &space, Some(place(0)), 2 * BLOCK + REST, WRITE).expect("room");
        let mut faults = (0..2)
            .flat_map(|block| FAULTS.map(first_page_in(block)))
            .chain(LAST.map(first_page_in(2)))
            .peekable();
        let costs = takes(cx, |cx| {
            let mut all = 0;
            for page in 0..2 * BLOCK + REST {
                let took = if reads {
                    let (byte, faults) = read(cx, &space, place(page)).expect("it may be read");
                    assert_eq!(byte, 0, "a new page has something in it");
                    faults
                } else {
                    write(cx, &space, place(page), 7).expect("it may be written")
                };
                let wants = faults.next_if_eq(&page).is_some();
                assert_eq!(
                    took,
                    u64::from(wants),
                    "faults at page {page}, reads: {reads}"
                );
                all += took
            }
            all
        });
        let pages = (2 * BLOCK + REST) as u64;
        // Each block has a list and a page table, and two more tables lead there.
        let frames = pages + 2 * 3 + 2;
        assert_eq!(
            costs,
            [2 * 14 + 9, frames, 0, 0],
            "all of it, reads: {reads}"
        );
        for page in 0..2 * BLOCK + REST {
            let mut was = [1; 64];
            for part in 0..PAGE / was.len() {
                let at = place(page).get() + (part * was.len()) as u64;
                get(cx, &space, at, &mut was).expect("it may be read");
                if part == 0 && !reads {
                    assert_eq!(was[0], 7, "what was written to page {page}");
                    was[0] = 0
                }
                assert!(
                    was == [0; 64],
                    "a new page is empty: page {page}, part {part}"
                )
            }
        }
    }
}
/// Whoever touches a page here and one there gets one page for each. So does whoever goes down, as a stack does.
fn new_pages_here_and_there_come_alone(cx: &mut Cx) {
    let space = Active::own(cx);
    map(cx, &space, Some(place(0)), 4 * BLOCK, WRITE).expect("room");
    // One in each block, so that their lists and page tables are there.
    touch_all(cx, &space, (0..4).map(|block| block * BLOCK + 500));
    let here_and_there = (0..4 * BLOCK).step_by(65);
    let every_second = (3..60).step_by(2);
    let down = (70..120).rev();
    for page in here_and_there.chain(every_second).chain(down) {
        assert_eq!(touch(cx, &space, page), [1, 1, 0, 0], "page {page}");
        assert_eq!(
            glances(place(page + 1)).is_some(),
            (70..119).contains(&page),
            "the page behind {page}"
        )
    }
}
/// The pages that come along end where the mapping does, at the end of 2 MiB, and before a page that is there. And only what lies
/// before a page in its own mapping counts.
fn new_pages_stay_in_their_place(cx: &mut Cx) {
    let space = Active::own(cx);
    // 8 pages that are there, then 2 that aren't. Behind them begins another mapping, and after a while a third one.
    map(cx, &space, Some(place(0)), 10, WRITE).expect("room");
    map(cx, &space, Some(place(10)), 10, READ).expect("room");
    touch_all(cx, &space, 0..8);
    assert_eq!(
        touch(cx, &space, 8),
        [1, 2, 0, 0],
        "up to the end of the mapping"
    );
    assert!(there(0..20).eq(0..10), "it went past its mapping");
    let took = read(cx, &space, place(10)).expect("it may be read");
    assert_eq!(took, (0, 1), "the first page of the next mapping");
    assert!(
        there(0..20).eq(0..11),
        "10 pages of another mapping lie before it"
    );

    // Page 113 is there, and so are the 8 from 100 on.
    map(cx, &space, Some(place(100)), 60, WRITE).expect("room");
    touch_all(cx, &space, (100..108).chain([113]));
    assert_eq!(
        touch(cx, &space, 108),
        [1, 4, 0, 0],
        "8 lie before it, and 5 are free"
    );
    assert_eq!(
        touch(cx, &space, 112),
        [1, 1, 0, 0],
        "12 lie before it, and 1 is free"
    );
    assert_eq!(glances(place(113)), Some(113), "what was there");
    assert!(there(100..160).eq(100..114));

    // The last 12 pages of 2 MiB, and some of the next.
    map(cx, &space, Some(place(BLOCK - 12)), 40, WRITE).expect("room");
    touch_all(cx, &space, BLOCK - 12..BLOCK - 4);
    assert_eq!(
        touch(cx, &space, BLOCK - 4),
        [1, 4, 0, 0],
        "up to the end of 2 MiB"
    );
    assert!(there(BLOCK - 12..BLOCK + 28).eq(BLOCK - 12..BLOCK));
    // A list and a page table are new there.
    assert_eq!(
        touch(cx, &space, BLOCK),
        [1, 3, 0, 0],
        "the first page of the next 2 MiB"
    )
}
/// Memory that may be run comes page by page: each of them has to be made ready for that.
fn new_code_comes_page_by_page(cx: &mut Cx) {
    let space = Active::own(cx);
    map(cx, &space, Some(place(0)), 40, ALL).expect("room");
    touch(cx, &space, 0);
    for page in 1..40 {
        assert_eq!(touch(cx, &space, page), [1, 1, 0, 0], "page {page} of code")
    }
}
/// Pages that came together are pages like all others: each goes back by itself, in any order, and its frame is free after that.
fn new_pages_go_back_one_by_one(cx: &mut Cx) {
    const PAGES: usize = 128;
    let space = Active::own(cx);
    map(cx, &space, Some(place(0)), PAGES, WRITE).expect("room");
    let is_out = || out(Count::FrameOut, Count::FrameBack);
    let before = is_out();
    touch_all(cx, &space, 0..PAGES);
    let around = is_out() - before - PAGES as u64;
    for page in (0..PAGES).step_by(2) {
        unmap(cx, &space, range(place(page), 1)).expect("it's mapped")
    }
    cx.drain();
    assert_eq!(
        is_out() - before,
        (PAGES / 2) as u64 + around,
        "every second one is gone"
    );
    assert!(there(0..PAGES).eq((1..PAGES).step_by(2)));
    for page in (1..PAGES).step_by(2) {
        let (byte, faults) = read(cx, &space, place(page)).expect("it's there");
        assert_eq!((byte, faults), (page as u8 | 1, 0), "page {page}")
    }
    unmap(cx, &space, range(place(0), PAGES)).expect("it's mapped");
    cx.drain();
    assert_eq!(is_out(), before, "all are gone")
}
/// 2 MiB in which nothing else is mapped go as one, whatever is there: one flush for each. If something else stays in there, it's one
/// flush for 64 pages.
///
/// Their frames go back as one too, after an unmap and at the end of a space. If they lie side by side, the lock on free memory is held
/// as often as for a single page. If they lie here and there, others get it after 64 of them. And what another space still has
/// stays there.
fn a_block_goes_in_one(cx: &mut Cx) {
    // From which page on, how many, and how many flushes.
    for (first, len, flushes) in [
        (0, BLOCK, 1),
        (BLOCK, BLOCK, 1),
        (0, 3 * BLOCK, 3),
        (0, BLOCK - 1, 8),
        (1, 2 * BLOCK - 1, 8 + 1),
    ] {
        for over in [false, true] {
            cx.drain();
            let space = Active::own(cx);
            map(cx, &space, Some(place(0)), 3 * BLOCK, WRITE).expect("room");
            touch_all(cx, &space, 0..3 * BLOCK);
            let costs = takes(cx, |cx| {
                if over {
                    map(cx, &space, Some(place(first)), len, WRITE).expect("room");
                } else {
                    unmap(cx, &space, range(place(first), len)).expect("it's mapped")
                }
                0
            });
            assert_eq!(
                costs[3], flushes,
                "flushes for {len} pages from {first} on, over them: {over}"
            );
            let stays = (0..first).chain(first + len..3 * BLOCK);
            assert!(
                there(0..3 * BLOCK).eq(stays),
                "what is there without {len} pages from {first} on, over them: {over}"
            )
        }
    }
    for ends in [false, true] {
        let mut holds = |pages: &mut dyn Iterator<Item = usize>| {
            let space = Active::own(cx);
            map(cx, &space, Some(place(0)), BLOCK, WRITE).expect("room");
            touch_all(cx, &space, pages);
            cx.drain();
            if ends {
                drop(space.leave())
            } else {
                unmap(cx, &space, range(place(0), BLOCK)).expect("it's mapped")
            }
            let mut holds = 0;
            let counts = || {
                holds += 1;
                false
            };
            OneEach::during_if(Place::Opens, counts, || cx.drain());
            holds
        };
        let one = holds(&mut (0..1));
        assert_eq!(
            holds(&mut (0..BLOCK)),
            one,
            "for pages side by side, at the end of a space: {ends}"
        );
        // The next frame comes for the page before. So no two of them are neighbours in this order.
        assert_eq!(
            holds(&mut (0..BLOCK).rev()),
            one + 7,
            "for pages here and there, at the end of a space: {ends}"
        )
    }
    // The child has a list of its own, with a page of its own and 7 that are its parent's too.
    let parent = Active::own(cx);
    map(cx, &parent, Some(place(0)), BLOCK, WRITE).expect("room");
    touch_all(cx, &parent, 0..8);
    let child = fork(cx, &parent);
    let parent = parent.leave();
    Active::with(cx, &child, |cx, child| {
        write(cx, child, place(0), 99).expect("it may be written");
        unmap(cx, child, range(place(0), BLOCK)).expect("it's mapped")
    });
    cx.drain();
    Active::with(cx, &parent, |cx, parent| {
        for page in 0..8 {
            let (byte, _) = read(cx, parent, place(page)).expect("it may be read");
            assert_eq!(byte, page as u8 | 1, "page {page}, which the child had too")
        }
    })
}
/// A child goes on in new memory where its parent stopped. What it gets is its own, and so is what the parent gets after that.
fn a_child_has_new_pages_of_its_own(cx: &mut Cx) {
    let parent = Active::own(cx);
    map(cx, &parent, Some(place(0)), 32, WRITE).expect("room");
    touch_all(cx, &parent, 0..8);
    let child = fork(cx, &parent);
    let parent = parent.leave();
    Active::with(cx, &child, |cx, child| {
        // A list and three page tables besides.
        assert_eq!(
            touch(cx, child, 8),
            [1, 8 + 4, 0, 0],
            "the child's first touch"
        );
        assert!(there(0..32).eq(8..16));
        touch_all(cx, child, 9..16)
    });
    Active::with(cx, &parent, |cx, parent| {
        let was = read(cx, parent, place(8)).expect("it may be read");
        assert_eq!(was, (0, 1), "a page that only the child has touched");
        for page in 9..16 {
            let was = read(cx, parent, place(page)).expect("it may be read");
            assert_eq!(was, (0, 0), "page {page} came with it, and is empty")
        }
    });
    Active::with(cx, &child, |cx, child| {
        for page in 0..16 {
            let (byte, _) = read(cx, child, place(page)).expect("it may be read");
            assert_eq!(byte, page as u8 | 1, "page {page} of the child")
        }
    })
}

/// What another thread does in the middle of a touch that brings 8 pages, from page 8 on.
#[derive(Clone, Copy, Debug)]
enum Does {
    /// It touches the same page.
    TheSame,
    /// It writes to page 13.
    OneOfThem,
    /// It unmaps pages 13 and 14.
    AHole,
    /// It unmaps a page that lies before them, and maps it anew.
    OneBefore,
}
/// A thread has frames for 8 new pages. Before it puts them there, another one changes something. So it looks again, takes what
/// still fits, and gives the rest back. Nobody's bytes get lost, and there is no page where nothing is mapped.
fn somebody_is_there_before_new_pages(cx: &mut Cx) {
    static BOTH: Meeting =
        Meeting::new("somebody comes in the middle of a touch that brings 8 pages");
    const ALL: [Does; 4] = [Does::TheSame, Does::OneOfThem, Does::AHole, Does::OneBefore];
    let turns = cx.rounds() * ALL.len() as u32;
    let mut stays = (cx.cpu.0 == 0).then(|| BOTH.stays(turns));
    let mut comes = (cx.cpu.0 == 1).then(|| BOTH.comes(turns));
    for _ in 0..cx.rounds() {
        for does in ALL {
            let space = (cx.cpu.0 == 0).then(|| {
                let space = Active::own(cx);
                map(cx, &space, Some(place(0)), 32, WRITE).expect("room");
                touch_all(cx, &space, 0..8);
                space.leave()
            });
            let space = Active::new(from_the_first(cx, space));
            if let Some(both) = &mut stays {
                let has_frames = Place::Counts(Count::FrameOut);
                let mine = OneEach::during(has_frames, || both.stay(), || touch(cx, &space, 8));
                // What both of them took, and how many pages are there behind that one now.
                let (both_took, behind) = match does {
                    // The other one has brought all 8.
                    Does::TheSame => ([1, 8 + 8, 8, 0], 7),
                    // As many as are free before page 13. The other one's page is there, too.
                    Does::OneOfThem => ([1, 8 + 1, 3, 0], 5),
                    // Nobody has touched pages 13 and 14, so nobody flushes.
                    Does::AHole => ([1, 8, 3, 0], 4),
                    // None is right before it now. That one was there, and its end is a flush.
                    Does::OneBefore => ([1, 8, 7, 1], 0),
                };
                assert_eq!(mine, both_took, "{does:?}");
                assert_eq!(there(9..32).count(), behind, "pages behind it: {does:?}")
            } else if let Some(both) = &mut comes {
                both.wait();
                match does {
                    Does::TheSame => {
                        let also = va(place(8).get() + 1);
                        write(cx, &space, also, 9).expect("it may be written");
                    }
                    Does::OneOfThem => drop(touch(cx, &space, 13)),
                    Does::AHole => unmap(cx, &space, range(place(13), 2)).expect("it's mapped"),
                    Does::OneBefore => {
                        unmap(cx, &space, range(place(7), 1)).expect("it's mapped");
                        map(cx, &space, Some(place(7)), 1, WRITE).expect("room");
                    }
                }
                both.come()
            }
            cx.meet();
            let mut two = [0; 2];
            get(cx, &space, place(8).get(), &mut two).expect("it may be read");
            let other = if matches!(does, Does::TheSame) { 9 } else { 0 };
            assert_eq!(two, [9, other], "a write got lost: {does:?}");
            match does {
                Does::OneOfThem => assert_eq!(glances(place(13)), Some(13), "a write got lost"),
                Does::AHole => {
                    assert!(
                        there(13..15).next().is_none(),
                        "a page where nothing is mapped"
                    );
                    let refused = write(cx, &space, place(13), 1).is_err();
                    assert!(refused, "nothing is mapped there")
                }
                Does::TheSame | Does::OneBefore => {}
            }
            cx.meet();
            drop(space);
            cx.drain();
            cx.meet()
        }
        cx.round_done()
    }
}
