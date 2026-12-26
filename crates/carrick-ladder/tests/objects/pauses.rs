//! Long changes and forks give way in the middle. What becomes of a file's pages and of shared memory meanwhile.
use super::*;
use crate::move_tests::{Around, BESIDE_A_MOVE, MAPPED, beside_a_move};

/// The changes below go over so many pages, in three pieces.
const LONG: usize = 1100;
const BLOCK: u64 = 512;

/// A file takes the place of another one, from its fourth page on. When the first 2 MiB are done, the change gives way, and another
/// thread of the program reads everywhere. Where the change has been, it finds the new file, and behind that still the old one. In the
/// end nobody sees any of that.
#[test]
#[cfg_attr(miri, ignore = "Miri can't map a file")]
fn a_file_goes_in_pieces() {
    static PAUSE: Meeting = Meeting::new("a thread reads while a long mmap gives way");
    const SKIPPED: usize = 3;
    alone("objects::pauses::a_file_goes_in_pieces", || {
        on(2, 32 << 20, 0, |cx| {
            let space = Active::shared(cx);
            let all = pages(0, LONG);
            let last = LONG as u64 - 1;
            let borders = [0, BLOCK - 1, BLOCK, 2 * BLOCK - 1, 2 * BLOCK, last];
            let finds = |cx: &mut Cx, page: u64| {
                let done = read(cx, &space, va(place(page as usize)));
                done.expect("it may be read").0
            };
            let old = |page: u64| text_at('a', page as usize);
            let new = |page: u64| text_at('b', page as usize + SKIPPED);
            if cx.cpu.0 == 0 {
                let long = |name| (name, text(name, (LONG + SKIPPED) * PAGE));
                let files = Files::new(&['a', 'b'].map(long));
                files.map(cx, &space, ('a', 0), all, READ);
                // What nobody has touched would go at once.
                (0..=last).for_each(|page| assert_eq!(finds(cx, page), old(page)));
                cx.meet();
                let mut pause = PAUSE.stays(1);
                let stays = || pause.stay();
                Fake::during(Place::Pauses, stays, || {
                    files.map(cx, &space, ('b', SKIPPED as u64), all, READ)
                })
            } else {
                let mut pause = PAUSE.comes(1);
                cx.meet();
                pause.wait();
                let found = borders.map(|page| finds(cx, page));
                pause.come();
                let want = borders.map(|page| if page < BLOCK { new(page) } else { old(page) });
                assert_eq!(found, want, "in the middle of a change")
            }
            cx.meet();
            let found = borders.map(|page| finds(cx, page));
            assert_eq!(found, borders.map(new), "after all of it");
            cx.meet()
        })
    })
}
/// The same as `new_pages_stay_out_of_a_move`, for pages of a file. They come from before the touched page too, so a touch behind what moves
/// must stop there as well.
#[test]
#[cfg_attr(miri, ignore = "Miri can't map a file")]
fn a_files_pages_stay_out_of_a_move() {
    static MET: Meeting = Meeting::new("a touch brings pages of a file beside a move");
    alone("objects::pauses::a_files_pages_stay_out_of_a_move", || {
        on(2, 64 << 20, BESIDE_A_MOVE, |cx| {
            let files = Files::new(&[('a', text('a', MAPPED * PAGE))]);
            Fake::brings(Pages(16));
            let around = Around {
                maps: &|cx, space, all| files.map(cx, space, ('a', 0), all, WRITE),
                begins: &|page| text_at('a', page),
                reads: true,
            };
            beside_a_move(cx, &MET, &around)
        })
    })
}
/// The last mapping of shared memory goes with the first piece of a long unmap. Then all of that memory is free before anybody else
/// has a turn, and not when the change is over.
#[test]
fn shared_memory_goes_before_a_pause() {
    const SHARED: usize = 300;
    alone("objects::pauses::shared_memory_goes_before_a_pause", || {
        once(32 << 20, |cx| {
            let space = Active::own(cx);
            let (shared, rest) = (pages(0, SHARED), pages(SHARED as u64, LONG - SHARED));
            object_tests::share(cx, &space, shared, WRITE);
            map(cx, &space, Some(rest.start), rest.pages.0, WRITE).expect("room");
            touch(cx, &space, pages(0, LONG));
            cx.drain();
            let [had, ..] = left();
            let mut went = vec![];
            let then = || went.push(had - left()[0]);
            let done = at_each_pause(then, || unmap(cx, &space, pages(0, LONG)));
            assert_eq!(done, Ok(()));
            assert!(
                went.first().is_some_and(|went| *went >= BLOCK),
                "shared memory, before anybody else has a turn: {went:?}"
            );
            drop(space);
            nothing_is_out(cx, "a long unmap")
        })
    })
}

/// The other process writes to the first page of shared memory. For each of the two pauses the thread has one that its CPU doesn't know
/// yet, and then there's one that nobody has touched.
const SHARED: usize = 5;
/// What everybody finds there in the end.
const FINDS: [u8; SHARED] = [11, 20, 21, 30, 31];
fn shared(n: usize) -> UserVa {
    va(place(n))
}
/// Behind that, the thread has a private page for each pause.
fn private(n: u8) -> UserVa {
    va(place(SHARED + usize::from(n)))
}
fn written(cx: &mut Cx, space: &Space, at: UserVa, byte: u8) {
    write(cx, space, at, byte).expect("it may be written");
}
fn finds(cx: &mut Cx, space: &Ref<Space>) -> [u8; SHARED] {
    Active::with(cx, space, |cx, space| {
        let each = array::from_fn(shared);
        each.map(|at| read(cx, space, at).expect("it may be read").0)
    })
}
/// A long fork gives way again and again, and shared memory goes on meanwhile. A thread of the program writes to it without a fault, and
/// so it does when the fork is over. Another process writes too, and brings pages that nobody has touched. The new child finds all of
/// that. It also finds what the thread writes to private pages, because no CPU has flushed yet.
#[test]
fn shared_memory_goes_on() {
    static OTHER: Meeting = Meeting::new("another process writes while a fork gives way");
    static THREAD: Meeting = Meeting::new("another thread writes while a fork gives way");
    /// The child has some of the lists at the first of these pauses. At the second one the fork is at the rights.
    const PAUSES: [u32; 2] = [1, 5];
    const BLOCKS: u64 = 70;
    alone("objects::pauses::shared_memory_goes_on", || {
        on(3, 32 << 20, 0, |cx| {
            let parent = Active::shared(cx).leave();
            let made = (cx.cpu.0 == 0).then(|| {
                Active::with(cx, &parent, |cx, space| {
                    object_tests::share(cx, space, pages(0, SHARED), WRITE);
                    let long = BLOCK as usize * BLOCKS as usize - SHARED;
                    map(cx, space, Some(private(0)), long, WRITE).expect("room");
                    (0..3).for_each(|n| written(cx, space, shared(n), 1));
                    let other = fork(cx, space);
                    (0..2).for_each(|n| written(cx, space, private(n), 1));
                    write_in_each(cx, space, 1..BLOCKS);
                    other
                })
            });
            let other = from_the_first(cx, made);
            match cx.cpu.0 {
                0 => {
                    let (mut other, mut thread) = (OTHER.stays(2), THREAD.stays(2));
                    cx.meet();
                    let mut pauses = 0;
                    let each = || {
                        pauses += 1;
                        if PAUSES.contains(&pauses) {
                            other.stay();
                            thread.stay()
                        }
                        false
                    };
                    let child = Active::with(cx, &parent, |cx, space| {
                        Fake::during_if(Place::Pauses, each, || fork(cx, space))
                    });
                    assert_eq!(finds(cx, &child), FINDS, "what the child finds");
                    let its = Active::with(cx, &child, |cx, space| {
                        [0, 1].map(|n| read(cx, space, private(n)).expect("it may be read").0)
                    });
                    assert_eq!(its, [40, 41], "the child's private pages")
                }
                1 => Active::with(cx, &other, |cx, space| {
                    let mut pause = OTHER.comes(2);
                    written(cx, space, shared(0), 1);
                    cx.meet();
                    for n in 0..2 {
                        pause.wait();
                        let goes_on = dares(shared(0), 10 + n);
                        written(cx, space, shared(3 + usize::from(n)), 30 + n);
                        pause.come();
                        assert!(goes_on, "a fault of another process, at pause {n}")
                    }
                }),
                _ => Active::with(cx, &parent, |cx, _| {
                    let mut pause = THREAD.comes(2);
                    cx.meet();
                    for n in 0..2 {
                        pause.wait();
                        let goes_on = dares(shared(1 + usize::from(n)), 20 + n);
                        let beside = dares(private(n), 40 + n);
                        pause.come();
                        assert!(goes_on && beside, "a fault of the parent, at pause {n}")
                    }
                }),
            }
            cx.meet();
            if cx.cpu.0 == 2 {
                let goes_on = Active::with(cx, &parent, |_, _| dares(shared(2), FINDS[2]));
                assert!(goes_on, "a fault of the parent, after the fork")
            }
            cx.meet();
            assert_eq!(finds(cx, &parent), FINDS, "what the parent finds");
            assert_eq!(finds(cx, &other), FINDS, "what the other process finds");
            cx.meet()
        })
    })
}
