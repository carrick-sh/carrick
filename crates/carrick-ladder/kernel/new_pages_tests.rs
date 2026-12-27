//! The tests of `kernel/memory.rs` about the first touch of new memory: how many pages it brings.
use crate::{
    cx::Cx,
    memory_tests::out,
    shared_tests::{alone, dares, fork, glances, read, write},
    space_tests::{
        ALL, Active, READ, Space, WRITE, forget, from_the_first, get, map, protect, put, range,
        relocate, unmap, va,
    },
};
use carrick_arch::{PAGE, Pages, UserVa};
use carrick_bare::Meeting;
use carrick_ladder::one_each::{OneEach, Place};
use carrick_mem::{Array, Asks, Counted, Leaves, MapError, Ref, Sys, TouchError};
use carrick_wire::Count;
use core::mem;

/// False if `test` isn't in this file.
pub fn row(cx: &mut Cx, test: &str) -> bool {
    match test {
        "new_pages_in_order_come_together" => alone(cx, new_pages_in_order_come_together),
        "new_pages_here_and_there_come_alone" => alone(cx, new_pages_here_and_there_come_alone),
        "a_new_page_takes_few_holds" => alone(cx, a_new_page_takes_few_holds),
        "new_pages_stay_in_their_place" => alone(cx, new_pages_stay_in_their_place),
        "new_code_comes_page_by_page" => alone(cx, new_code_comes_page_by_page),
        "the_most_pages_are_known" => alone(cx, the_most_pages_are_known),
        "new_pages_go_back_one_by_one" => alone(cx, new_pages_go_back_one_by_one),
        "a_block_goes_in_one" => alone(cx, a_block_goes_in_one),
        "a_child_has_new_pages_of_its_own" => alone(cx, a_child_has_new_pages_of_its_own),
        "whoever_needs_memory_gets_what_came_along" => {
            alone(cx, whoever_needs_memory_gets_what_came_along)
        }
        "pages_unmapped_without_memory_come_back" => {
            alone(cx, pages_unmapped_without_memory_come_back)
        }
        "a_change_gets_what_came_along" => alone(cx, a_change_gets_what_came_along),
        "somebody_is_there_before_new_pages" => somebody_is_there_before_new_pages(cx),
        "somebody_writes_as_a_page_goes" => somebody_writes_as_a_page_goes(cx),
        "somebody_writes_as_a_fork_settles" => somebody_writes_as_a_fork_settles(cx),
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
/// How many spinlocks the first touch of a new page takes. At each of them it may meet the other CPUs (#5146). Its block and
/// its page table are there, and nothing comes along with it.
///
/// - None for the list of what is mapped: an uncontended `RwMutex` takes and releases its word without a spinlock hold.
/// - 1 for that frame.
/// - None for the page tables: whoever has the list alone has them too.
/// - None at the next drain point: nothing has left its place, so nothing is on its way back.
/// - None for the turn of the thread's program: there is memory.
fn a_new_page_takes_few_holds(cx: &mut Cx) {
    const HOLDS: u64 = 1;
    let space = Active::own(cx);
    map(cx, &space, Some(place(0)), BLOCK, WRITE).expect("room");
    touch(cx, &space, 500);
    // Going down, so each comes alone. The first of them may still have something to do for what was before.
    touch(cx, &space, 400);
    cx.drain();
    let program = Asks::default();
    for page in (300..400).rev() {
        let (took, holds) = OneEach::for_a_program(&program, || {
            OneEach::holds_of(|| {
                let took = touch(cx, &space, page);
                cx.drain();
                took
            })
        });
        assert_eq!(took, [1, 1, 0, 0], "page {page}");
        assert_eq!(holds, HOLDS, "holds of a spinlock for the new page {page}")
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
/// A space knows how many pages it had at most. That goes up with each page that a program finds without the kernel's help, however it
/// came, and stays when some go. A page that changes its frame or its rights is the same page.
fn the_most_pages_are_known(cx: &mut Cx) {
    const PAGES: usize = 200;
    let mut most = 0;
    let mut knows = |space: &Space, after: &str| {
        let now = there(0..PAGES).count();
        most = now.max(most);
        let Pages(says) = space.most_pages();
        assert_eq!(says, most, "the most pages after {after}");
        now
    };
    let space = Active::own(cx);
    map(cx, &space, Some(place(0)), PAGES, WRITE).expect("room");
    assert_eq!(knows(&space, "nothing"), 0);
    // From the last one down, so each comes alone.
    for page in (100..110).rev() {
        touch(cx, &space, page);
        knows(&space, "a page that came alone");
    }
    for page in 0..64 {
        touch(cx, &space, page);
        knows(&space, "pages that came together");
    }
    unmap(cx, &space, range(place(0), 40)).expect("it's mapped");
    let left = knows(&space, "an unmap");
    assert_eq!(left, 74 - 40, "what is left");
    touch_all(cx, &space, 120..130);
    knows(&space, "fewer pages than have gone");
    protect(cx, &space, range(place(100), 10), Some(READ)).expect("it's mapped");
    protect(cx, &space, range(place(100), 10), Some(WRITE)).expect("it's mapped");
    knows(&space, "other rights");
    let child = fork(cx, &space);
    let space = space.leave();
    let none = child.most_pages();
    assert_eq!(none, Pages(0), "a new child has touched nothing");
    Active::with(cx, &space, |cx, space| {
        // Each is copied, because the child has it too.
        for page in 100..110 {
            write(cx, space, place(page), 1).expect("it may be written");
        }
        knows(space, "a copy of each page");
        touch_all(cx, space, 130..PAGES);
        let now = knows(space, "more pages than ever");
        assert!(now > 74, "it's a new peak");
        unmap(cx, space, range(place(0), PAGES)).expect("it's mapped");
        assert_eq!(knows(space, "the end of all"), 0);
    })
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

/// Which pages of its memory a program touches. In each of these orders, some bring others along that it never needs.
#[derive(Clone, Copy, Debug)]
enum Touches {
    All,
    EverySecond,
    /// The first 65 of 130.
    HalfOf130,
    /// The first 33 of 64. The last of them brings all the others.
    HalfOf64,
    /// 14 in 2 MiB, and each brings as many as it can. So all are there after them.
    Few,
}
impl Touches {
    const ALL: [Touches; 5] = [
        Touches::All,
        Touches::EverySecond,
        Touches::HalfOf130,
        Touches::HalfOf64,
        Touches::Few,
    ];
    fn has(self, page: usize) -> bool {
        match self {
            Touches::All => true,
            Touches::EverySecond => page.is_multiple_of(2),
            Touches::HalfOf130 => page % 130 < 65,
            Touches::HalfOf64 => page % 64 < 33,
            Touches::Few => {
                let page = page % BLOCK;
                page.is_multiple_of(64) || (page < 64 && page.is_power_of_two())
            }
        }
    }
    /// So many of its pages does a program get, in this order, until it's refused one. Each keeps what it has written there.
    fn until_refused(self, cx: &mut Cx, order: impl Iterator<Item = usize> + Clone) -> usize {
        let byte = |page: usize| (page % 251) as u8 | 1;
        let space = Active::own(cx);
        map(cx, &space, Some(place(0)), most(), WRITE).expect("room");
        let order = order.filter(|page| self.has(*page));
        let mut touched = 0;
        for page in order.clone() {
            match write(cx, &space, place(page), byte(page)) {
                Ok(_) => touched += 1,
                Err(TouchError::NoMemory) => break,
                Err(why) => panic!("{why:?}"),
            }
            // As before each way back to a program. Otherwise small pieces would stay on their way, and take frames of their own.
            cx.drain()
        }
        for page in order.take(touched) {
            assert_eq!(
                glances(place(page)),
                Some(byte(page)),
                "page {page}, {self:?}"
            )
        }
        drop(space);
        cx.drain();
        touched
    }
}
/// Whole blocks, with more pages than any of these orders gets.
fn most() -> usize {
    (OneEach::memory().frames.all().0 * 40).next_multiple_of(BLOCK)
}
/// A program gets as far as if nothing ever came along, in whichever order it touches its memory. If the same pages are touched from
/// the last one of each 2 MiB to its first, each of them comes alone, and that's what it is compared with. The 2 MiB come in the same
/// order both times: what the kernel itself needs for each of them depends on that.
pub fn whoever_needs_memory_gets_what_came_along(cx: &mut Cx) {
    let before = out(Count::FrameOut, Count::FrameBack);
    for touches in Touches::ALL {
        let from_the_last = |page| page / BLOCK * BLOCK + (BLOCK - 1 - page % BLOCK);
        let alone = touches.until_refused(cx, (0..most()).map(from_the_last));
        let along = touches.until_refused(cx, 0..most());
        assert_eq!(along, alone, "{touches:?}: pages with others, and alone");
        assert!(alone > 0, "there is memory");
        let after = out(Count::FrameOut, Count::FrameBack);
        assert_eq!(after, before, "frames are out after {touches:?}")
    }
}

/// Pages unmapped from a shared list while memory is short stay in the shared list until the other space ends, and then come back
/// when memory runs out (#5045).
pub fn pages_unmapped_without_memory_come_back(cx: &mut Cx) {
    const UNMAPPED: usize = 128;
    let before = out(Count::FrameOut, Count::FrameBack);
    let parent = Active::own(cx);
    map(cx, &parent, Some(place(0)), UNMAPPED + 1, WRITE).expect("room");
    for page in (0..=UNMAPPED).rev() {
        write(cx, &parent, place(page), (page % 250 + 1) as u8).expect("written");
        cx.drain()
    }
    let child = fork(cx, &parent);
    let parent = parent.leave();
    let filler = Active::own(cx);
    map(cx, &filler, Some(place(0)), most(), WRITE).expect("room");
    // Allocate `filler`'s block 0 list and page tables before exhausting RAM so every reclaimed frame goes to a new page in block 0.
    write(cx, &filler, place(BLOCK - 1), 0x5a).expect("filler block 0");
    cx.drain();
    let from_the_last = |page| page / BLOCK * BLOCK + (BLOCK - 1 - page % BLOCK);
    for page in (BLOCK..most()).map(from_the_last) {
        match write(cx, &filler, place(page), 0x33) {
            Ok(_) => cx.drain(),
            Err(TouchError::NoMemory) => break,
            Err(why) => panic!("{why:?}"),
        }
    }
    unmap(cx, &parent, range(place(1), UNMAPPED)).expect("unmap needs no memory");
    cx.drain();
    drop(child);
    cx.drain();
    let mut reclaimed = 0usize;
    for page in (0..BLOCK - 1).rev() {
        match write(cx, &filler, place(page), 0x44) {
            Ok(_) => {
                reclaimed += 1;
                cx.drain()
            }
            Err(TouchError::NoMemory) => break,
            Err(why) => panic!("{why:?}"),
        }
    }
    assert!(
        reclaimed >= UNMAPPED,
        "left-behind pages came back on real CPU: got {reclaimed}, expected at least {UNMAPPED}"
    );
    drop(filler);
    cx.drain();
    Active::with(cx, &parent, |cx, parent| {
        assert_eq!(
            read(cx, parent, place(0)).expect("parent page 0").0,
            1,
            "parent's mapped page 0 kept its byte"
        );
    });
    drop(parent);
    cx.drain();
    let after = out(Count::FrameOut, Count::FrameBack);
    assert_eq!(after, before, "frames are out after left-behind reclaim")
}

/// What a program changes, a page each time. Each of these takes a little memory: for a place in the list of what is mapped, or for a
/// list of pages that a child has too.
#[derive(Clone, Copy, Debug)]
enum Changes {
    Maps,
    Unmaps,
    Protects,
    Moves,
    Forgets,
}
impl Changes {
    const ALL: [Changes; 5] = [
        Changes::Maps,
        Changes::Unmaps,
        Changes::Protects,
        Changes::Moves,
        Changes::Forgets,
    ];
    /// Where that is.
    const FIRST: usize = 100 * BLOCK;
    /// There is only memory for fewer.
    const MOST: usize = 8 * BLOCK;
    /// The `n`th page to change. Each has another one behind it, which stays as it is.
    fn nth(self, n: usize) -> usize {
        Changes::FIRST
            + if let Changes::Forgets = self {
                n * BLOCK
            } else {
                2 * n
            }
    }
    /// A space where all that can be done, and a child that has the same pages, if it takes one.
    fn begins(self, cx: &mut Cx) -> (Ref<Space>, Option<Ref<Space>>) {
        let space = Active::own(cx);
        let first = Some(place(Changes::FIRST));
        match self {
            Changes::Maps => {}
            Changes::Unmaps | Changes::Protects | Changes::Moves => {
                map(cx, &space, first, 2 * Changes::MOST, WRITE).expect("room");
            }
            Changes::Forgets => {
                /// Each block takes a frame, and that's more of them than there are unused pages.
                const BLOCKS: usize = 2 * UNUSED;
                map(cx, &space, first, BLOCKS * BLOCK, WRITE).expect("room");
                for block in 0..BLOCKS {
                    let page = self.nth(block);
                    touch_all(cx, &space, [page, page + 1])
                }
                let child = fork(cx, &space);
                return (space.leave(), Some(child));
            }
        }
        (space.leave(), None)
    }
    fn does(self, cx: &mut Cx, space: &Space, n: usize) -> Result<(), MapError> {
        let page = |page| range(place(page), 1);
        let this = page(self.nth(n));
        match self {
            Changes::Maps => map(cx, space, Some(this.start), 1, WRITE).map(|_| ()),
            Changes::Unmaps => unmap(cx, space, this),
            Changes::Protects => protect(cx, space, this, Some(READ)),
            Changes::Moves => {
                let to = page(self.nth(n) + 3 * Changes::MOST);
                relocate(cx, space, this, to, Leaves::Nothing)
            }
            Changes::Forgets => forget(cx, space, this),
        }
    }
}
/// So many pages come along with others in 4 blocks, and nobody uses them.
const UNUSED: usize = 4 * 7;
/// There is no memory but what came along with others. A program changes what is mapped, page by page, and is refused only once nobody has
/// such a page any more. Those pages may well be its own.
pub fn a_change_gets_what_came_along(cx: &mut Cx) {
    for changes in Changes::ALL {
        let (space, child) = changes.begins(cx);
        let space = Active::new(space);
        let came = || (0..4).flat_map(|block| (9..16).map(move |page| block * BLOCK + page));
        for block in 0..4 {
            map(cx, &space, Some(place(block * BLOCK)), 32, WRITE).expect("room");
            touch_all(cx, &space, (0..9).map(|page| block * BLOCK + page))
        }
        assert_eq!(there(came()).count(), UNUSED, "they came along");
        let others = all_that_is_free(cx);
        let mut did = 0;
        let refused = loop {
            match changes.does(cx, &space, did) {
                Ok(()) => did += 1,
                Err(why) => break why,
            }
            assert!(
                did < Changes::MOST,
                "there is memory for so many: {changes:?}"
            );
            cx.drain()
        };
        assert_eq!(refused, MapError::NoMemory, "{changes:?}");
        let left = there(came()).count();
        assert_eq!(
            left, 0,
            "a change was refused after {did}, and nobody used these pages: {changes:?}"
        );
        assert!(
            did >= UNUSED,
            "{changes:?}: {did} changes, and {UNUSED} pages came back"
        );
        drop((others, space, child));
        cx.drain()
    }
}
/// It leaves alone what came along with other pages.
fn all_that_is_free(cx: &mut Cx) -> Array<Counted<OneEach>, OneEach> {
    cx.drain();
    let frames = &OneEach::memory().frames;
    let mut all = Array::new();
    let free = |cx: &mut Cx| frames.free(&mut cx.at.lend()).0;
    let many = free(cx);
    all.reserve(&mut cx.at, many).expect("room");
    while free(cx) > 0 {
        let one = frames.take(&mut cx.at).expect("it's free");
        assert!(all.push(one).is_ok(), "there is room")
    }
    all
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

/// How another thread writes to a page that nobody has used, just when that goes.
#[derive(Clone, Copy, Debug)]
enum Writes {
    /// Its CPU remembers the entry that has just gone, and writes with that.
    OldEntry,
    /// Its CPU has never seen the entry. So the kernel brings it a page.
    Touch,
    /// The kernel writes there, for a call of another program.
    Kernel,
}
/// There is no memory, and a space has 7 pages that came along with an 8th. The first CPU looks for them. All their entries are gone,
/// and no CPU has flushed yet, when somebody writes to one of them. What it writes stays, and the other pages go.
///
/// Whoever writes by an old entry does that after the first look at the page, which was still empty then. Whoever needs the kernel for
/// it waits until the look is over.
pub fn somebody_writes_as_a_page_goes(cx: &mut Cx) {
    static BOTH: Meeting = Meeting::new("somebody writes to an unused page as it goes");
    const ALL: [Writes; 3] = [Writes::OldEntry, Writes::Touch, Writes::Kernel];
    let turns = cx.rounds() * ALL.len() as u32;
    let mut stays = (cx.cpu.0 == 0).then(|| BOTH.stays(turns));
    let mut comes = (cx.cpu.0 == 1).then(|| BOTH.comes(turns));
    for _ in 0..cx.rounds() {
        for writes in ALL {
            let space = (cx.cpu.0 == 0).then(|| {
                let space = Active::own(cx);
                map(cx, &space, Some(place(0)), 32, WRITE).expect("room");
                touch_all(cx, &space, 0..9);
                space.leave()
            });
            let space = from_the_first(cx, space);
            let mut stays_empty = false;
            if let Some(both) = &mut stays {
                cx.meet();
                until_somebody_looks(cx, || both.stay())
            } else if let Some(both) = &mut comes {
                // The kernel writes there with nobody's entries.
                let active = !matches!(writes, Writes::Kernel);
                let active = active.then(|| Active::new(space.clone()));
                if let Writes::OldEntry = writes {
                    for page in 9..16 {
                        assert_eq!(glances(place(page)), Some(0), "page {page} came along")
                    }
                }
                cx.meet();
                both.wait();
                let mut has_come = false;
                let mut come = || {
                    if !has_come {
                        has_come = true;
                        both.come()
                    }
                };
                let at = place(12);
                match writes {
                    Writes::OldEntry => {
                        let remembers = dares(at, 77);
                        // The fake CPU surely remembers the old entry. A real one may have forgotten it.
                        assert!(
                            remembers || cfg!(target_os = "none"),
                            "the entry has gone for good"
                        );
                        stays_empty = !remembers
                    }
                    Writes::Touch => {
                        let write = || write(cx, &space, at, 77).expect("it may be written");
                        OneEach::during(Place::HasToWait, &mut come, write);
                    }
                    Writes::Kernel => {
                        let write = || put(cx, &space, at.get(), &mut [77]);
                        OneEach::during(Place::HasToWait, &mut come, write)
                            .expect("it may be written")
                    }
                }
                come();
                drop(active)
            }
            cx.meet();
            Active::with(cx, &space, |cx, space| {
                let others = (9..16).filter(|page| *page != 12);
                assert_eq!(
                    there(others).count(),
                    0,
                    "a page is still there: {writes:?}"
                );
                if cx.cpu.0 == 1 {
                    let (byte, _) = read(cx, space, place(12)).expect("it may be read");
                    let want = if stays_empty { 0 } else { 77 };
                    assert_eq!(byte, want, "a write got lost: {writes:?}")
                }
            });
            cx.meet();
            drop(space);
            cx.drain();
            cx.meet()
        }
        cx.round_done()
    }
}
/// A program has two threads, and 7 pages that came along with an 8th. One thread forks, and that gives back what nobody has used. The
/// entries of all 7 are gone, and no CPU has flushed yet, when the other thread writes to one of them, as its CPU remembers. That was
/// before the fork is over. So the page stays, both the program and its child have it, and what was written is there.
pub fn somebody_writes_as_a_fork_settles(cx: &mut Cx) {
    static BOTH: Meeting = Meeting::new("somebody writes to an unused page as a fork looks at it");
    let turns = cx.rounds();
    let mut stays = (cx.cpu.0 == 0).then(|| BOTH.stays(turns));
    let mut comes = (cx.cpu.0 == 1).then(|| BOTH.comes(turns));
    let at = place(12);
    for _ in 0..cx.rounds() {
        let space = (cx.cpu.0 == 0).then(|| {
            let space = Active::own(cx);
            map(cx, &space, Some(place(0)), 32, WRITE).expect("room");
            touch_all(cx, &space, 0..9);
            space.leave()
        });
        let space = Active::new(from_the_first(cx, space));
        if cx.cpu.0 == 1 {
            for page in 9..16 {
                assert_eq!(glances(place(page)), Some(0), "page {page} came along")
            }
        }
        cx.meet();
        let mut child = None;
        let mut has_written = true;
        if let Some(both) = &mut stays {
            let mut is_first = true;
            let stay = || {
                if mem::take(&mut is_first) {
                    both.stay()
                }
            };
            let forks = || fork(cx, &space);
            child = Some(OneEach::during(Place::Counts(Count::Flush), stay, forks))
        } else if let Some(both) = &mut comes {
            both.wait();
            // The fake CPU surely remembers the old entry. A real one may have forgotten it.
            has_written = dares(at, 77);
            assert!(
                has_written || cfg!(target_os = "none"),
                "the entry has gone for good"
            );
            both.come()
        }
        cx.meet();
        let child = from_the_first(cx, child);
        if cx.cpu.0 == 1 {
            let want = if has_written { 77 } else { 0 };
            let others = (9..16).filter(|page| *page != 12);
            assert_eq!(there(others).count(), 0, "a page is still there");
            let (byte, _) = read(cx, &space, at).expect("it may be read");
            assert_eq!(byte, want, "a write got lost beside a fork");
            Active::with(cx, &child, |cx, child| {
                let (byte, _) = read(cx, child, at).expect("it may be read");
                assert_eq!(
                    byte, want,
                    "a child misses a write from before its fork was over"
                )
            })
        }
        cx.meet();
        drop((space, child));
        cx.drain();
        cx.meet();
        cx.round_done()
    }
}
/// Others need all the memory there is, page by page, until somebody has looked for unused pages. Calls `then` in the middle of that:
/// their entries are gone, and no CPU has flushed yet.
fn until_somebody_looks(cx: &mut Cx, then: impl FnMut()) {
    let flushes = || OneEach::counts()[Count::Flush as usize];
    let others = Space::new(&mut cx.at).expect("room");
    map(cx, &others, Some(place(0)), most(), WRITE).expect("room");
    let before = flushes();
    // From the last one to the first, so none comes along with another one.
    let mut pages = (0..most()).rev();
    OneEach::during(Place::Counts(Count::Flush), then, || {
        while flushes() == before {
            let page = pages.next().expect("more than there is memory");
            put(cx, &others, place(page).get(), &mut [1]).expect("somebody has a page for it")
        }
    });
    drop(others);
    cx.drain()
}
