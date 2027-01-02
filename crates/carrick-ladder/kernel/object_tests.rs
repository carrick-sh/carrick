//! The tests of `kernel/memory.rs` about memory that several programs share, and each may write there.
use crate::{
    cx::Cx,
    memory_tests::out,
    shared_tests::{Cost, FOR_A_RIGHT, ORDERS, alone, cost, dares, fork, read, write},
    space_tests::{
        ALL, Active, READ, RUN, Space, WRITE, first_in, from_the_first, get, map, map_again,
        map_at, protect, put, range, relocate, unmap, va,
    },
};
use carrick_arch::{PAGE, Pages, Rights, UserVa, VaRange};
use carrick_bare::Meeting;
use carrick_ladder::one_each::{OneEach, Place};
use carrick_mem::{
    KernelPage, Leaves, MapError, Mapped, Mark, MemObject, NewMapping, PageNr, Ref, Source,
    TouchError, Whose,
};
use carrick_wire::Count;
use core::{ops::Range, ptr};

/// False if `test` isn't in this file.
pub fn row(cx: &mut Cx, test: &str) -> bool {
    match test {
        "both_find_the_same_new_page" => alone(cx, both_find_the_same_new_page),
        "a_fork_leaves_shared_memory_open" => alone(cx, a_fork_leaves_shared_memory_open),
        "one_list_has_both" => alone(cx, one_list_has_both),
        "the_last_one_frees_it" => alone(cx, the_last_one_frees_it),
        "the_last_mapping_keeps_its_pages_until_the_flush" => {
            the_last_mapping_keeps_its_pages_until_the_flush(cx)
        }
        "what_is_left_shows_the_same_pages" => alone(cx, what_is_left_shows_the_same_pages),
        "shared_memory_goes_elsewhere" => alone(cx, shared_memory_goes_elsewhere),
        "whose_a_place_is" => alone(cx, whose_a_place_is),
        "nobody_gets_a_number_twice" => alone(cx, nobody_gets_a_number_twice),
        "a_program_reads_a_page_of_the_kernel" => alone(cx, a_program_reads_a_page_of_the_kernel),
        "two_bring_one_page_at_once" => two_bring_one_page_at_once(cx),
        "a_writer_of_shared_memory_goes_on" => a_writer_of_shared_memory_goes_on(cx),
        _ => return false,
    }
    true
}

/// Where the tests have their pages.
const HERE: u64 = 1 << 21;
fn place(page: usize) -> UserVa {
    va(HERE + (page * PAGE) as u64)
}
/// The byte behind it.
fn next_to(at: UserVa) -> UserVa {
    va(at.get() + 1)
}
/// New shared memory.
pub fn share(cx: &mut Cx, space: &Space, to: VaRange, rights: Rights) {
    let object = MemObject::zeros(&mut cx.at, to.pages, None).expect("room for an object");
    show(cx, space, to, rights, object)
}
pub fn show(
    cx: &mut Cx,
    space: &Space,
    to: VaRange,
    rights: Rights,
    object: Ref<MemObject<OneEach>>,
) {
    let source = Source {
        object,
        first: PageNr(0),
        most: ALL,
        keeps: None,
    };
    let new = NewMapping {
        rights: Some(rights),
        mark: Mark::default(),
        what: Mapped::Shared(source),
    };
    map_at(cx, space, Some(to.start), to.pages.0, new).expect("room for a mapping");
}
/// The first two bytes of a page, as a program in `space` finds them.
fn two(cx: &mut Cx, space: &Ref<Space>, page: usize) -> [u8; 2] {
    Active::with(cx, space, |cx, space| {
        [place(page), next_to(place(page))].map(|at| read(cx, space, at).expect("it may be read").0)
    })
}

/// Who writes to a page.
#[derive(Clone, Copy, Debug)]
enum Writes {
    Program,
    /// The kernel for the program that runs.
    Kernel,
    /// The kernel for another program.
    FromElsewhere,
}
/// Nobody has touched a page of shared memory when somebody forks. Whoever comes first brings it, and the other one finds
/// that same page, whether anything near it was there or not. None is copied or flushed. If both have one list for these 2 MiB,
/// the first one needs a list of its own for its new page. A private page beside it becomes two.
fn both_find_the_same_new_page(cx: &mut Cx) {
    const NEW: usize = 1;
    const PRIVATE: usize = 2;
    for how in [Writes::Program, Writes::Kernel, Writes::FromElsewhere] {
        for near in [None, Some(0), Some(PRIVATE)] {
            for child_first in [false, true] {
                let parent = Active::own(cx).leave();
                let child = Active::with(cx, &parent, |cx, space| {
                    share(cx, space, range(place(0), 2), WRITE);
                    map(cx, space, Some(place(PRIVATE)), 1, WRITE).expect("room");
                    if let Some(near) = near {
                        write(cx, space, place(near), 1).expect("it may be written");
                    }
                    fork(cx, space)
                });
                let mut both = [(&parent, 2, place(NEW)), (&child, 3, next_to(place(NEW)))];
                if child_first {
                    both.reverse()
                }
                for (n, (space, byte, at)) in both.into_iter().enumerate() {
                    let program = |cx: &mut Cx, space: &Space| {
                        write(cx, space, at, byte).expect("it may be written")
                    };
                    let kernel = |cx: &mut Cx, space: &Space| {
                        put(cx, space, at.get(), &mut [byte]).expect("it may be written");
                        0
                    };
                    let (cost, faults) = match how {
                        Writes::Program => {
                            let cost = Active::with(cx, space, |cx, space| {
                                cost(cx, |cx| program(cx, space))
                            });
                            (cost, 1)
                        }
                        Writes::Kernel => {
                            let cost = Active::with(cx, space, |cx, space| {
                                cost(cx, |cx| kernel(cx, space))
                            });
                            (cost, 0)
                        }
                        Writes::FromElsewhere => (cost(cx, |cx| kernel(cx, space)), 0),
                    };
                    let lists = u64::from(n == 0 && near.is_some());
                    let want = [faults, 0, 0, lists];
                    assert_eq!(cost, want, "a page of shared memory: {how:?}, {near:?}")
                }
                for (space, ..) in both {
                    let was = two(cx, space, NEW);
                    assert_eq!(was, [2, 3], "each sees what both wrote: {how:?}, {near:?}")
                }
                for (space, byte, _) in both {
                    Active::with(cx, space, |cx, space| {
                        write(cx, space, place(PRIVATE), byte).expect("it may be written")
                    });
                }
                for (space, byte, _) in both {
                    let was = two(cx, space, PRIVATE);
                    assert_eq!(was, [byte, 0], "a private page beside shared memory")
                }
            }
        }
    }
}

/// A fork takes no right away from shared memory. So nothing is flushed for it, and the parent goes on writing without a
/// fault. A private page in the same space costs what it always does.
fn a_fork_leaves_shared_memory_open(cx: &mut Cx) {
    const PAGES: usize = 3;
    /// Only read before the fork.
    const READ_ONLY: usize = 2;
    for private in [false, true] {
        let parent = Active::own(cx);
        share(cx, &parent, range(place(0), PAGES), WRITE);
        for page in 0..PAGES {
            let done = if page == READ_ONLY {
                read(cx, &parent, place(page)).map(drop)
            } else {
                write(cx, &parent, place(page), 1).map(drop)
            };
            done.expect("it's mapped")
        }
        if private {
            map(cx, &parent, Some(place(PAGES)), 1, WRITE).expect("room");
            write(cx, &parent, place(PAGES), 1).expect("it may be written");
        }
        let mut child = None;
        let forked = cost(cx, |cx| {
            child = Some(fork(cx, &parent));
            0
        });
        assert_eq!(forked, [0, u64::from(private), 0, 0], "a fork");
        let child = child.expect("it was made just now");
        let writes = |cx: &mut Cx, space: &Space, pages: Range<usize>, byte| {
            cost(cx, |cx| {
                let write = |page| write(cx, space, place(page), byte).expect("it may be written");
                pages.map(write).sum()
            })
        };
        let now: Cost = writes(cx, &parent, 0..PAGES, 2);
        assert_eq!(now, [0, 0, 0, 0], "the parent goes on writing");
        if private {
            let now = writes(cx, &parent, PAGES..PAGES + 1, 2);
            assert_eq!(now, [1, 1, 1, 1], "a private page after a fork")
        }
        let parent = parent.leave();
        let now = Active::with(cx, &child, |cx, space| writes(cx, space, 0..PAGES, 3));
        let faults = PAGES as u64;
        assert_eq!(now, [faults, 0, 0, 0], "a new child has no entries");
        for page in 0..PAGES {
            assert_eq!(two(cx, &parent, page), [3, 0], "what the child wrote")
        }
    }
}

/// The same 2 MiB have shared memory and private pages side by side, and a fork shares the list of both. So a program, its child
/// and that one's child have one list, and all three write to each page, in every order. Shared memory is the same for all,
/// whether anybody had touched it before or not. Of a private page each has its own.
///
/// Each step costs exactly this: a write to shared memory that is there costs no more than the entry. For anything else that is
/// new in the list, the first two need a list of their own, once. Then the last one has the old list alone, and the private page
/// in it too.
fn one_list_has_both(cx: &mut Cx) {
    // Shared memory that somebody touches before the forks, and some that nobody does. Then the same for private pages.
    const OLD_SHARED: usize = 0;
    const NEW_SHARED: usize = 1;
    const OLD: usize = 2;
    const NEW: usize = 3;
    /// What was there before the forks, behind a byte for each of the three.
    const BEFORE: usize = 3;
    let byte_of = |page: usize, n: usize| va(place(page).get() + n as u64);
    cx.drain();
    let before = out(Count::FrameOut, Count::FrameBack);
    for order in ORDERS {
        for pages in [
            [OLD_SHARED, NEW_SHARED, OLD, NEW],
            [NEW_SHARED, OLD, OLD_SHARED, NEW],
            [NEW, OLD, NEW_SHARED, OLD_SHARED],
        ] {
            let forks = |cx: &mut Cx, space: &Space, flushes: u64| {
                let mut child = None;
                let cost = cost(cx, |cx| {
                    child = Some(fork(cx, space));
                    0
                });
                assert_eq!(cost, [0, flushes, 0, 0], "a fork");
                child.expect("it was made just now")
            };
            let first = Active::own(cx).leave();
            let second = Active::with(cx, &first, |cx, space| {
                share(cx, space, range(place(OLD_SHARED), 2), WRITE);
                map(cx, space, Some(place(OLD)), 2, WRITE).expect("room");
                for page in [OLD_SHARED, OLD] {
                    write(cx, space, byte_of(page, BEFORE), 1).expect("it may be written");
                }
                forks(cx, space, 1)
            });
            let third = Active::with(cx, &second, |cx, space| forks(cx, space, 0));
            let all = [first, second, third];
            for (n, who) in order.into_iter().enumerate() {
                let is_last = n == 2;
                let mut has_its_list = is_last;
                for page in pages {
                    // Only the first program has entries, and the one for its private page only lets it read.
                    let had = who == 0;
                    let lists = u64::from(page != OLD_SHARED && !has_its_list);
                    has_its_list |= lists > 0;
                    let want: Cost = match page {
                        OLD_SHARED => [u64::from(!had), 0, 0, lists],
                        // The last one only gets its right back.
                        OLD if is_last => [1, u64::from(had) * FOR_A_RIGHT, 0, lists],
                        OLD => [1, u64::from(had), 1, lists],
                        _ => [1, 0, 0, lists],
                    };
                    let was = Active::with(cx, &all[who], |cx, space| {
                        cost(cx, |cx| {
                            let wrote = write(cx, space, byte_of(page, who), who as u8 + 2);
                            wrote.expect("it may be written")
                        })
                    });
                    assert_eq!(
                        was, want,
                        "page {page} of {who}, in {order:?} and {pages:?}"
                    )
                }
            }
            for (who, space) in all.iter().enumerate() {
                for page in pages {
                    let mut was = [0; 4];
                    get(cx, space, place(page).get(), &mut was).expect("it may be read");
                    let old = u8::from(matches!(page, OLD_SHARED | OLD));
                    let mut want = [0, 0, 0, old];
                    if matches!(page, OLD_SHARED | NEW_SHARED) {
                        want = [2, 3, 4, old]
                    } else {
                        want[who] = who as u8 + 2
                    }
                    assert_eq!(was, want, "what {who} has in page {page}, in {order:?}")
                }
            }
            drop(all);
            cx.drain();
            let left = out(Count::FrameOut, Count::FrameBack) - before;
            assert_eq!(left, 0, "frames, in {order:?}")
        }
    }
}

/// Shared memory stays until nobody has it mapped any more, whoever brought its pages. Then all of it goes back.
fn the_last_one_frees_it(cx: &mut Cx) {
    /// They lie in two blocks of the object's.
    const PAGES: usize = 600;
    const TOUCHED: [usize; 5] = [0, 1, 511, 512, PAGES - 1];
    cx.drain();
    let before = out(Count::FrameOut, Count::FrameBack);
    for parent_first in [false, true] {
        let parent = Active::own(cx).leave();
        let child = Active::with(cx, &parent, |cx, space| {
            share(cx, space, range(place(0), PAGES), WRITE);
            fork(cx, space)
        });
        let mark = |n: usize| n as u8 + 1;
        for (n, page) in TOUCHED.into_iter().enumerate() {
            let brings = [&parent, &child][n % 2];
            Active::with(cx, brings, |cx, space| {
                write(cx, space, place(page), mark(n)).expect("it may be written")
            });
        }
        let (first, last) = if parent_first {
            (parent, child)
        } else {
            (child, parent)
        };
        // Its mapping goes, and then the space.
        unmap(cx, &first, range(place(0), PAGES)).expect("nobody kills it");
        cx.drain();
        let left = out(Count::FrameOut, Count::FrameBack) - before;
        assert!(
            left >= TOUCHED.len() as u64,
            "a page went before the last one"
        );
        drop(first);
        cx.drain();
        for (n, page) in TOUCHED.into_iter().enumerate() {
            assert_eq!(two(cx, &last, page), [mark(n), 0], "page {page} is there")
        }
        unmap(cx, &last, range(place(0), PAGES)).expect("nobody kills it");
        drop(last);
        cx.drain();
        let left = out(Count::FrameOut, Count::FrameBack) - before;
        assert_eq!(left, 0, "shared memory stayed behind")
    }
}

/// Two programs have shared memory mapped, and one of them has touched it. It unmaps that, and just before its CPUs flush the other
/// program ends. So nobody has the memory any more, but a CPU may still remember where its pages were. They stay until every CPU has answered: the
/// test looks before any is asked, and again when all have been and the first one hasn't heard an answer yet.
fn the_last_mapping_keeps_its_pages_until_the_flush(cx: &mut Cx) {
    static FLUSH: Meeting = Meeting::new("the other program ends just before the flush");
    static ASKED: Meeting = Meeting::new("every CPU has been asked to flush");
    /// One flush does for all of them, with a private page beside them or as a whole block. The last number is what else there is: the private
    /// page, tables, lists, and the memory's own.
    const SHAPES: [(usize, bool, u64); 2] = [(64, true, 6), (512, false, 5)];
    let rounds = cx.rounds();
    let mut stays = (cx.cpu.0 == 0).then(|| FLUSH.stays(rounds));
    let mut comes = (cx.cpu.0 == 1).then(|| FLUSH.comes(rounds));
    let mut asked = (cx.cpu.0 == 0).then(|| ASKED.stays(rounds));
    let mut looks = (cx.cpu.0 == 1).then(|| ASKED.comes(rounds));
    for round in 0..rounds {
        let (pages, private, others) = SHAPES[round as usize % SHAPES.len()];
        let shared = range(place(0), pages);
        cx.drain();
        cx.meet();
        let before = out(Count::FrameOut, Count::FrameBack);
        // Nobody takes a frame before all have looked.
        cx.meet();
        let space = Active::shared(cx).leave();
        let made = (cx.cpu.0 == 0).then(|| {
            Active::with(cx, &space, |cx, space| {
                share(cx, space, shared, WRITE);
                // Before anybody touches it. So the child has the memory, and no page of it.
                let child = fork(cx, space);
                if private {
                    map(cx, space, Some(place(pages)), 1, WRITE).expect("room");
                    write(cx, space, place(pages), 1).expect("it may be written");
                }
                for page in 0..pages {
                    write(cx, space, place(page), 2).expect("it may be written");
                }
                child
            })
        });
        let child = from_the_first(cx, made);
        if cx.cpu.0 != 1 {
            drop(child);
            cx.drain();
            cx.meet();
            if let (Some(flush), Some(asked)) = (&mut stays, &mut asked) {
                Active::with(cx, &space, |cx, space| {
                    let [before, then] = [Count::Flush, Count::FlushAsked].map(Place::Counts);
                    OneEach::during(before, &mut || flush.stay(), || {
                        OneEach::during(then, &mut || asked.stay(), || unmap(cx, space, shared))
                    })
                    .expect("nobody kills it")
                })
            }
        } else {
            cx.meet();
            if let (Some(flush), Some(asked)) = (&mut comes, &mut looks) {
                flush.wait();
                drop(child);
                cx.drain();
                let has = || out(Count::FrameOut, Count::FrameBack) - before;
                let want = pages as u64 + others;
                assert_eq!(
                    has(),
                    want,
                    "frames before the flush, and {pages} pages may be in use"
                );
                flush.come();
                asked.wait();
                assert_eq!(
                    has(),
                    want,
                    "frames when every CPU has been asked, and {pages} pages may be in use"
                );
                asked.come()
            }
        }
        cx.meet();
        drop(space);
        cx.drain();
        cx.meet();
        let left = out(Count::FrameOut, Count::FrameBack) - before;
        assert_eq!(left, 0, "shared memory stayed behind");
        cx.round_done()
    }
}

/// The kernel's file may have a page for all programs: `signal/way_back.rs` in `carrick-guest-linux`. They read it and run it, and that is all.
/// It takes no memory, so a program that has it and ends gives back as much as it took. Each has an object of its own over it, and still both
/// mean the same page.
fn a_program_reads_a_page_of_the_kernel(cx: &mut Cx) {
    static OURS: KernelPage<[u8; 2], { PAGE - 2 }> = KernelPage::new([0x68, 0x11]);
    let place = place(0);
    let last = va(place.get() + PAGE as u64 - 1);
    cx.drain();
    let before = out(Count::FrameOut, Count::FrameBack);
    let mut firsts = None;
    for turn in ["the first", "the second"] {
        let space = Active::own(cx);
        let object = MemObject::of_the_kernel(&mut cx.at, &OURS).expect("room for an object");
        let source = Source {
            object,
            first: PageNr(0),
            most: RUN,
            keeps: None,
        };
        let new = NewMapping {
            rights: Some(RUN),
            mark: Mark::default(),
            what: Mapped::Shared(source),
        };
        map_at(cx, &space, Some(place), 2, new).expect("room for a mapping");
        let finds = [place, next_to(place), last].map(|at| read(cx, &space, at).expect("mapped").0);
        assert_eq!(finds, [0x68, 0x11, 0], "what {turn} program finds");
        let (its, _) = space
            .whose(&mut cx.at, &cx.me, place)
            .expect("somebody has that page");
        let first = *firsts.get_or_insert(its);
        assert_eq!(its, first, "one page has two names");
        assert_ne!(its, Whose::Own, "it's everybody's");
        let behind = read(cx, &space, next_to(last));
        let is_no_more = matches!(behind, Err(TouchError::PastTheEnd));
        assert!(
            is_no_more,
            "it finds more of the kernel in the page behind it"
        );
        let opens = protect(cx, &space, range(place, 1), Some(ALL));
        assert_eq!(
            opens,
            Err(MapError::Refused),
            "{turn} program wants to write there"
        );
    }
    cx.drain();
    let left = out(Count::FrameOut, Count::FrameBack) - before;
    assert_eq!(left, 0, "something of it stayed behind")
}

/// What is left of a cut mapping shows the pages that it had. Pieces of one object are one mapping again when they are alike,
/// and two objects never are. An object ends where it said, even if a mapping goes on.
fn what_is_left_shows_the_same_pages(cx: &mut Cx) {
    const PAGES: usize = 6;
    let parent = Active::own(cx).leave();
    let child = Active::with(cx, &parent, |cx, space| {
        share(cx, space, range(place(0), PAGES), WRITE);
        for page in 0..PAGES - 1 {
            write(cx, space, place(page), page as u8 + 1).expect("it may be written");
        }
        fork(cx, space)
    });
    unmap(cx, &parent, range(place(1), 1)).expect("nobody kills it");
    protect(cx, &parent, range(place(3), 1), Some(READ)).expect("it's mapped");
    // The last page is new for both.
    Active::with(cx, &child, |cx, space| {
        for page in 0..PAGES {
            let at = next_to(place(page));
            write(cx, space, at, page as u8 + 11).expect("it may be written");
        }
    });
    for page in [0, 2, 3, 4, 5] {
        let first = if page == PAGES - 1 { 0 } else { page as u8 + 1 };
        let was = two(cx, &parent, page);
        assert_eq!(was, [first, page as u8 + 11], "page {page} after a cut")
    }
    Active::with(cx, &parent, |cx, space| {
        let no = write(cx, space, place(3), 9);
        assert!(
            matches!(no, Err(TouchError::Fault(_))),
            "it may only be read"
        )
    });
    let one = |cx: &mut Cx, space: &Space, first: usize, pages: usize| {
        let all = first_in(cx, space, range(place(first), pages)).expect("it's mapped");
        all.range.pages.0
    };
    assert_eq!(one(cx, &parent, 2, 4), 1, "other rights");
    protect(cx, &parent, range(place(3), 1), Some(WRITE)).expect("it's mapped");
    assert_eq!(one(cx, &parent, 2, 4), 4, "pieces of one object");

    // The second object goes on at its page 2, just as the first one would.
    let space = Active::own(cx);
    share(cx, &space, range(place(0), 4), WRITE);
    write(cx, &space, place(2), 8).expect("it may be written");
    share(cx, &space, range(place(0), 2), WRITE);
    assert_eq!(one(cx, &space, 0, 4), 2, "two objects side by side");
    let was = [0, 2].map(|page| read(cx, &space, place(page)).expect("it may be read").0);
    assert_eq!(was, [0, 8], "what each object has");
    let short = MemObject::zeros(&mut cx.at, Pages(1), None).expect("room for an object");
    show(cx, &space, range(place(4), 2), WRITE, short);
    write(cx, &space, place(4), 1).expect("the object's only page");
    for no in [
        write(cx, &space, place(5), 1).map(drop),
        read(cx, &space, place(5)).map(drop),
    ] {
        assert!(
            matches!(no, Err(TouchError::PastTheEnd)),
            "behind an object"
        )
    }
}
/// Shared memory moves, gets longer and gets a second place. Wherever a page is shown, it's the object's, also if nobody had touched
/// it before. Nobody takes a copy, and the first one to write at a new place needs a fault at most.
fn shared_memory_goes_elsewhere(cx: &mut Cx) {
    /// Both are in other blocks, and at another place in there.
    const AWAY: usize = 700;
    const AGAIN: usize = 1_500;
    let parent = Active::own(cx).leave();
    let child = Active::with(cx, &parent, |cx, space| {
        share(cx, space, range(place(0), 4), WRITE);
        for page in 0..3 {
            write(cx, space, place(page), page as u8 + 1).expect("it may be written");
        }
        fork(cx, space)
    });
    // Its last page is one that the mapping had behind the two.
    let to = range(place(AWAY), 3);
    relocate(cx, &parent, range(place(1), 2), to, Leaves::Nothing).expect("room");
    // Its last page is behind the object.
    map_again(cx, &parent, place(0), range(place(AGAIN), 5)).expect("room");
    let costs = Active::with(cx, &child, |cx, space| {
        cost(cx, |cx| {
            let written = (0..4).map(|page| {
                let at = next_to(place(page));
                write(cx, space, at, page as u8 + 11).expect("it may be written")
            });
            written.sum()
        })
    });
    assert_eq!(costs[2], 0, "nobody copies what is shared");
    let is = [[1, 11], [2, 12], [3, 13], [0, 14]];
    for (page, is) in is.into_iter().enumerate() {
        assert_eq!(two(cx, &parent, AGAIN + page), is, "at the second place");
        if page > 0 {
            assert_eq!(two(cx, &parent, AWAY + page - 1), is, "where it has moved")
        }
    }
    for page in [0, 3] {
        assert_eq!(two(cx, &parent, page), is[page], "what has stayed")
    }
    let costs = Active::with(cx, &parent, |cx, space| {
        for (page, why) in [(1, "it has moved"), (AGAIN + 4, "behind the object")] {
            let no = read(cx, space, place(page));
            let is_right = match no {
                Err(TouchError::Fault(_)) => page == 1,
                Err(TouchError::PastTheEnd) => page != 1,
                Ok(_) | Err(TouchError::Killed(_) | TouchError::NoMemory | TouchError::NoRoom) => {
                    false
                }
            };
            assert!(is_right, "{why}")
        }
        cost(cx, |cx| {
            write(cx, space, place(AWAY), 22).expect("it may be written")
                + write(cx, space, place(AGAIN + 2), 23).expect("it may be written")
        })
    });
    assert_eq!(costs[2], 0, "nobody copies what is shared");
    let was = [1, 2].map(|page| two(cx, &child, page));
    assert_eq!(was, [[22, 12], [23, 13]], "what its parent wrote elsewhere");

    // Nobody can have what isn't shared twice, and nobody covers what is to be shown again.
    map(cx, &parent, Some(place(10)), 1, WRITE).expect("room");
    for (page, to) in [(10, 20), (12, 20), (0, 0)] {
        let no = map_again(cx, &parent, place(page), range(place(to), 1));
        assert!(matches!(no, Err(MapError::Refused)), "page {page} twice")
    }
    assert_eq!(two(cx, &parent, 0), is[0], "it's still there");
    // The object stays for as long as the last place, and then nothing is left of it.
    unmap(cx, &parent, range(place(0), AGAIN)).expect("nobody kills it");
    drop(child);
    assert_eq!(
        two(cx, &parent, AGAIN + 1),
        [22, 12],
        "the last place has it"
    );
}

/// Who else can get to an address. Whoever has the same byte of shared memory hears the same, wherever it's mapped, and nobody else does.
/// Nobody owns what can't be read. Not one page is touched for the answer.
fn whose_a_place_is(cx: &mut Cx) {
    const PRIVATE: usize = 10;
    const SHUT: usize = 11;
    const AGAIN: usize = 20;
    const AWAY: usize = 40;
    let whose = |cx: &mut Cx, space: &Space, page: usize| {
        let found = space.whose(&mut cx.at, &cx.me, next_to(place(page)));
        found.map(|(whose, rights)| (whose, rights.write))
    };
    let parent = Active::own(cx).leave();
    share(cx, &parent, range(place(0), 4), WRITE);
    share(cx, &parent, range(place(4), 1), READ);
    map(cx, &parent, Some(place(PRIVATE)), 1, READ).expect("room");
    map(cx, &parent, Some(place(SHUT)), 1, WRITE).expect("room");
    let child = fork(cx, &parent);
    let shared = [0, 1, 2, 3].map(|page| {
        let (its, may_write) = whose(cx, &parent, page).expect("it's there");
        assert!(may_write, "it may be written");
        assert!(matches!(its, Whose::Shared(_)), "everybody has it: {its:?}");
        assert_eq!(
            whose(cx, &child, page),
            Some((its, true)),
            "a child has the same"
        );
        its
    });
    for (n, one) in shared.iter().enumerate() {
        assert!(!shared[..n].contains(one), "page {n} is another place")
    }
    let next = parent.whose(&mut cx.at, &cx.me, place(1));
    let next = next.expect("it's there").0;
    assert_ne!(next, shared[1], "the byte behind it");
    let (other, may_write) = whose(cx, &parent, 4).expect("it's there");
    assert!(!may_write, "it may only be read");
    assert!(!shared.contains(&other), "another piece of memory");

    // The second page is at two other addresses, and one page less is before it there.
    map_again(cx, &parent, place(1), range(place(AGAIN), 5)).expect("room");
    relocate(
        cx,
        &child,
        range(place(1), 1),
        range(place(AWAY), 1),
        Leaves::Nothing,
    )
    .expect("room");
    protect(cx, &parent, range(place(AGAIN), 1), Some(READ)).expect("it's mapped");
    for (space, page, may_write) in [(&parent, AGAIN, false), (&child, AWAY, true)] {
        let now = whose(cx, space, page);
        assert_eq!(
            now,
            Some((shared[1], may_write)),
            "the same byte at another address"
        )
    }
    assert_eq!(whose(cx, &child, 1), None, "it has moved");
    assert_eq!(whose(cx, &parent, AGAIN + 3), None, "behind the object");

    for (space, page, may_write) in [(&parent, PRIVATE, false), (&child, SHUT, true)] {
        let now = whose(cx, space, page);
        assert_eq!(now, Some((Whose::Own, may_write)), "nobody else has it")
    }
    for page in [0, SHUT] {
        protect(cx, &parent, range(place(page), 1), None).expect("it's mapped");
        assert_eq!(whose(cx, &parent, page), None, "nobody may read there")
    }
    assert_eq!(whose(cx, &parent, 30), None, "nothing is mapped there")
}
/// Shared memory ends, and so does a space, and the next one of each comes to the same address. It is another one all the same. So is a
/// space's copy.
fn nobody_gets_a_number_twice(cx: &mut Cx) {
    const ROUNDS: usize = 4;
    const NOBODY: &str = "nobody has come to the place of another";
    // Otherwise this shows nothing.
    let has_come_back = |places: [usize; ROUNDS]| {
        let again = |n: usize| places[..n].contains(&places[n]);
        assert!((1..ROUNDS).any(again), "{NOBODY}: {places:x?}")
    };
    let space = Active::own(cx);
    let (mut names, mut places) = ([None; ROUNDS], [0; ROUNDS]);
    for round in 0..ROUNDS {
        let object = MemObject::zeros(&mut cx.at, Pages(1), None).expect("room for an object");
        places[round] = ptr::from_ref(&*object).addr();
        show(cx, &space, range(place(0), 1), WRITE, object);
        let its = space.whose(&mut cx.at, &cx.me, place(0));
        let its = its.expect("it's there").0;
        assert!(!names.contains(&Some(its)), "one name for two objects");
        names[round] = Some(its);
        unmap(cx, &space, range(place(0), 1)).expect("nobody kills it");
        cx.drain()
    }
    has_come_back(places);
    drop(space);
    cx.drain();
    let mut numbers = [None; 2 * ROUNDS];
    for round in 0..ROUNDS {
        let space = Active::own(cx).leave();
        places[round] = ptr::from_ref(&*space).addr();
        let child = fork(cx, &space);
        for (n, one) in [&space, &child].into_iter().enumerate() {
            let its = one.number();
            assert!(!numbers.contains(&Some(its)), "one number for two spaces");
            numbers[2 * round + n] = Some(its)
        }
        drop((space, child));
        cx.drain()
    }
    has_come_back(places)
}

/// Parent and child touch the same new page of shared memory. The child comes when its parent has found nothing there and
/// has a frame for it. There is one page in the end, and what the parent brought goes back.
fn two_bring_one_page_at_once(cx: &mut Cx) {
    static BOTH: Meeting = Meeting::new("parent and child bring one page of shared memory");
    const NEW: usize = 1;
    const PRIVATE: usize = 2;
    let mut stays = (cx.cpu.0 == 0).then(|| BOTH.stays(cx.rounds()));
    let mut comes = (cx.cpu.0 == 1).then(|| BOTH.comes(cx.rounds()));
    for round in 0..cx.rounds() {
        // The parent has a list of its own, and in it a place for the page. So the first frame is the page. The object's place is
        // there or not.
        let has_block = round % 2 == 1;
        let space = Active::shared(cx).leave();
        let made = (cx.cpu.0 == 0).then(|| {
            Active::with(cx, &space, |cx, space| {
                share(cx, space, range(place(0), 2), WRITE);
                map(cx, space, Some(place(PRIVATE)), 1, WRITE).expect("room");
                let near = if has_block { 0 } else { PRIVATE };
                write(cx, space, place(near), 1).expect("it may be written");
                let child = fork(cx, space);
                write(cx, space, place(PRIVATE), 2).expect("it may be written");
                child
            })
        });
        let child = from_the_first(cx, made);
        let before = OneEach::counts()[Count::FrameUnused as usize];
        cx.meet();
        if let Some(both) = &mut stays {
            Active::with(cx, &space, |cx, space| {
                let has_a_frame = Place::Counts(Count::FrameOut);
                OneEach::during(has_a_frame, &mut || both.stay(), || {
                    write(cx, space, place(NEW), 2)
                })
                .expect("it may be written")
            });
        } else if let Some(both) = &mut comes {
            both.wait();
            Active::with(cx, &child, |cx, space| {
                write(cx, space, next_to(place(NEW)), 3).expect("it may be written")
            });
            both.come()
        }
        cx.meet();
        let unused = OneEach::counts()[Count::FrameUnused as usize] - before;
        for space in [&space, &child] {
            assert_eq!(two(cx, space, NEW), [2, 3], "each sees what both wrote")
        }
        let brought = if has_block { 1 } else { 2 };
        assert_eq!(unused, brought, "what the parent brought for nothing");
        cx.meet();
        drop((space, child));
        cx.drain();
        cx.meet();
        cx.round_done()
    }
}
/// Somebody writes to shared memory just when somebody else is about to flush: for a fork, or to unmap it. All who have the page
/// see that write, also the child that is only being made. The writer goes on without a fault, whether it's a thread of the one
/// that forks or another process. Only the last one takes the page along.
fn a_writer_of_shared_memory_goes_on(cx: &mut Cx) {
    static FLUSH: Meeting =
        Meeting::new("a CPU writes to shared memory while another is about to flush");
    #[derive(Clone, Copy, Debug)]
    enum Beside {
        AForkOfItsOwn,
        AForkOfAnother,
        AnUnmapOfAnother,
    }
    const PRIVATE: usize = 1;
    let mut stays = (cx.cpu.0 == 0).then(|| FLUSH.stays(cx.rounds()));
    let mut comes = (cx.cpu.0 == 1).then(|| FLUSH.comes(cx.rounds()));
    let at = place(0);
    for round in 0..cx.rounds() as usize {
        let beside = [
            Beside::AForkOfItsOwn,
            Beside::AForkOfAnother,
            Beside::AnUnmapOfAnother,
        ][round % 3];
        let parent = Active::shared(cx).leave();
        let made = (cx.cpu.0 == 0).then(|| {
            Active::with(cx, &parent, |cx, space| {
                share(cx, space, range(at, 1), WRITE);
                map(cx, space, Some(place(PRIVATE)), 1, WRITE).expect("room");
                write(cx, space, at, 1).expect("it may be written");
                let other = fork(cx, space);
                // So there is something to flush for the next fork.
                write(cx, space, place(PRIVATE), 1).expect("it may be written");
                other
            })
        });
        let other = from_the_first(cx, made);
        if let Some(flush) = &mut comes {
            let writer = match beside {
                Beside::AForkOfItsOwn => &parent,
                Beside::AForkOfAnother | Beside::AnUnmapOfAnother => &other,
            };
            Active::with(cx, writer, |cx, space| {
                // So it remembers that it may.
                write(cx, space, at, 2).expect("it may be written");
                cx.meet();
                flush.wait();
                assert!(dares(at, 3), "a fault meanwhile: {beside:?}");
                flush.come();
                cx.meet();
                assert!(dares(next_to(at), 4), "a fault afterwards: {beside:?}");
                cx.meet()
            })
        } else {
            cx.meet();
            let mut child = None;
            if let Some(flush) = &mut stays {
                Active::with(cx, &parent, |cx, space| {
                    let flushes = Place::Counts(Count::Flush);
                    OneEach::during(flushes, &mut || flush.stay(), || match beside {
                        Beside::AForkOfItsOwn | Beside::AForkOfAnother => {
                            child = Some(fork(cx, space))
                        }
                        Beside::AnUnmapOfAnother => {
                            unmap(cx, space, range(at, 1)).expect("nobody kills it")
                        }
                    })
                })
            }
            cx.meet();
            // The writer's last write comes after this.
            cx.meet();
            if let Some(child) = child {
                assert_eq!(two(cx, &child, 0), [3, 4], "the new child: {beside:?}")
            }
        }
        cx.meet();
        assert_eq!(two(cx, &other, 0), [3, 4], "the other process: {beside:?}");
        if !matches!(beside, Beside::AnUnmapOfAnother) {
            assert_eq!(two(cx, &parent, 0), [3, 4], "the parent: {beside:?}")
        }
        cx.meet();
        drop((parent, other));
        cx.drain();
        cx.meet();
        let left = out(Count::FrameOut, Count::FrameBack);
        assert_eq!(left, 0, "a page of shared memory stayed behind");
        cx.meet();
        cx.round_done()
    }
}
