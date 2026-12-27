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

/// Every object page fault (image read, COW write, damaged tail, past-the-end, and shared zeros)
/// waits at `page_later` in a planted build with `LayoutL` dropped, re-checks layout changes on
/// wakeup, and returns `TouchError::Killed` with zero leaked frames if killed there.
#[cfg(carrick_planted)]
#[test]
#[cfg_attr(miri, ignore = "Miri can't map a file")]
fn an_object_page_waits_without_the_layout() {
    use carrick_mem::later::{hold_page, let_go_page, seen_page};
    static SLEEPS: Meeting = Meeting::new("object page fault parks at page_later");
    static VICTIM: AtomicPtr<Word<Fake>> = AtomicPtr::new(null_mut());
    alone(
        "objects::pauses::an_object_page_waits_without_the_layout",
        || {
            on(2, 32 << 20, 0, |cx| {
                let space = Active::shared(cx);
                let img_read = pages(0, 1);
                let img_cow = pages(1, 1);
                let img_tail = pages(2, 1);
                let img_past = pages(3, 1);
                let zeros_p = pages(4, 1);
                let img_unmap = pages(5, 1);
                let img_prot = pages(6, 1);
                let zeros_unmap = pages(7, 1);
                let img_kill = pages(8, 1);
                let zeros_kill = pages(9, 1);

                let _files = if cx.cpu.0 == 0 {
                    let files = Files::new(&[('a', text('a', PAGE + 17))]);
                    let damaged_root = files.damaged(&text('a', PAGE + 17), 3, 0x55);
                    let name = Name::new(b"a").expect("name");
                    let damaged_obj = damaged_root
                        .lookup(&mut cx.at, &cx.me, name, Until::default())
                        .expect("ok")
                        .expect("found")
                        .object(&mut cx.at)
                        .expect("file");
                    let map_damaged = |cx: &mut Cx, to: VaRange| {
                        let source = Source {
                            object: damaged_obj.clone(),
                            first: PageNr(1),
                            most: ALL,
                        };
                        let new = NewMapping {
                            rights: Some(READ),
                            mark: Mark::default(),
                            what: Mapped::Private(Some(source)),
                        };
                        map_at(cx, &space, Some(to.start), to.pages.0, new).expect("room");
                    };

                    files.map(cx, &space, ('a', 0), img_read, READ);
                    files.map(cx, &space, ('a', 0), img_cow, WRITE);
                    map_damaged(cx, img_tail);
                    files.map(cx, &space, ('a', 2), img_past, READ);
                    object_tests::share(cx, &space, zeros_p, WRITE);
                    files.map(cx, &space, ('a', 0), img_unmap, READ);
                    files.map(cx, &space, ('a', 0), img_prot, WRITE);
                    object_tests::share(cx, &space, zeros_unmap, WRITE);
                    files.map(cx, &space, ('a', 0), img_kill, READ);
                    object_tests::share(cx, &space, zeros_kill, WRITE);

                    // Phase 1: open gate counts every kind of object-page fault.
                    fn check(cx: &mut Cx, what: &str, f: impl FnOnce(&mut Cx)) {
                        let before = seen_page::<Fake, _>(&mut cx.at);
                        f(cx);
                        let after = seen_page::<Fake, _>(&mut cx.at);
                        assert!(after > before, "{what}: object page wait was not reached");
                    }
                    check(cx, "image read", |cx| {
                        assert_eq!(
                            read(cx, &space, img_read.start).expect("read").0,
                            text_at('a', 0)
                        );
                    });
                    check(cx, "image cow write", |cx| {
                        write(cx, &space, img_cow.start, 0x42).expect("write");
                    });
                    check(cx, "damaged tail page", |cx| {
                        assert_eq!(
                            read(cx, &space, img_tail.start).expect("tail").0,
                            text_at('a', 1)
                        );
                    });
                    check(cx, "past the end", |cx| {
                        let got = space.resolve(&mut cx.at, &cx.me, img_past.start, Access::Read);
                        assert!(
                            matches!(got, Err(TouchError::PastTheEnd)),
                            "past the end: {got:?}"
                        );
                    });
                    check(cx, "shared zeros", |cx| {
                        write(cx, &space, zeros_p.start, 0x77).expect("zeros write");
                    });
                    Some(files)
                } else {
                    None
                };
                cx.meet();

                // Phase 2: hold page_later across 3 layout-change races (unmap image, protect image,
                // unmap shared zeros) and 2 kills (image read, shared zeros write).
                if cx.cpu.0 == 0 {
                    let mut stays = SLEEPS.stays(5);
                    // 1. Image read parked while CPU 1 unmaps it.
                    hold_page::<Fake, _>(&mut cx.at);
                    let got = OneEach::during(
                        Place::Sleeps,
                        || stays.stay(),
                        || space.resolve(&mut cx.at, &cx.me, img_unmap.start, Access::Read),
                    );
                    assert!(
                        matches!(got, Err(TouchError::Fault)),
                        "unmapped during image wait: {got:?}"
                    );

                    // 2. Image COW write parked while CPU 1 strips WRITE right.
                    hold_page::<Fake, _>(&mut cx.at);
                    let got = OneEach::during(
                        Place::Sleeps,
                        || stays.stay(),
                        || space.resolve(&mut cx.at, &cx.me, img_prot.start, Access::Write),
                    );
                    assert!(
                        matches!(got, Err(TouchError::Fault)),
                        "protected read-only during COW wait: {got:?}"
                    );

                    // 3. Shared zeros write parked while CPU 1 unmaps it.
                    hold_page::<Fake, _>(&mut cx.at);
                    let got = OneEach::during(
                        Place::Sleeps,
                        || stays.stay(),
                        || space.resolve(&mut cx.at, &cx.me, zeros_unmap.start, Access::Write),
                    );
                    assert!(
                        matches!(got, Err(TouchError::Fault)),
                        "unmapped during zeros wait: {got:?}"
                    );

                    // 4 & 5. Killed while parked on image read and shared zeros write.
                    for (what, at, access) in [
                        ("image", img_kill.start, Access::Read),
                        ("zeros", zeros_kill.start, Access::Write),
                    ] {
                        let word = Box::leak(Box::new(Word::new(OwnSeat::default())));
                        VICTIM.store(word, Release);
                        // SAFETY: leaked word owned solely by CPU 0 for this fault.
                        let victim = unsafe { Current::new(word) };
                        OneEach::runs(&victim);
                        hold_page::<Fake, _>(&mut cx.at);
                        let got = OneEach::during(
                            Place::Sleeps,
                            || stays.stay(),
                            || space.resolve(&mut cx.at, &victim, at, access),
                        );
                        let_go_page::<Fake, _>(&mut cx.at);
                        assert!(
                            matches!(got, Err(TouchError::Killed(_))),
                            "killed during {what} object page wait: {got:?}"
                        );
                    }
                    OneEach::runs(&cx.me);
                } else {
                    let mut comes = SLEEPS.comes(5);
                    // 1. Unmap img_unmap (takes ChangeL + LayoutL, proving CPU 0 dropped LayoutL).
                    comes.wait();
                    unmap(cx, &space, img_unmap).expect("unmap image");
                    let_go_page::<Fake, _>(&mut cx.at);
                    comes.come();

                    // 2. Protect img_prot to read-only.
                    comes.wait();
                    protect(cx, &space, img_prot, Some(READ)).expect("protect read-only");
                    let_go_page::<Fake, _>(&mut cx.at);
                    comes.come();

                    // 3. Unmap zeros_unmap.
                    comes.wait();
                    unmap(cx, &space, zeros_unmap).expect("unmap zeros");
                    let_go_page::<Fake, _>(&mut cx.at);
                    comes.come();

                    // 4 & 5. Kill CPU 0 while parked.
                    for _ in 0..2 {
                        comes.wait();
                        // SAFETY: leaked word stored with Release before CPU 0 parked.
                        let word = unsafe { &*VICTIM.load(Acquire) };
                        word.kill(&mut cx.at);
                        comes.come();
                    }
                }
                cx.meet();
                drop(space);
                cx.meet();
                cx.drain();
                cx.meet();
                if cx.cpu.0 == 0 {
                    nothing_is_out(cx, "object page waits and kills");
                }
                cx.meet();
            })
        },
    )
}

/// After a page fault collides with `fork`, `mprotect`, or `mremap` and waits on `Space::change`
/// (`ChangeL`), entering the object-page wait must still release `ChangeL` first so unrelated
/// space changes do not block behind the host wait (SLICE3.md, 3.12).
#[cfg(carrick_planted)]
#[test]
#[cfg_attr(miri, ignore = "Miri can't map a file")]
fn an_object_page_wait_holds_no_change_lock() {
    use carrick_mem::later::{hold_page, let_go_page};
    use std::sync::atomic::AtomicBool;
    static FORK_PAUSE: Meeting = Meeting::new("fork pauses while holding ChangeL");
    static WAITER_QUEUED: Meeting = Meeting::new("fault waiter queued on ChangeL");
    static PAGE_WAIT: Meeting = Meeting::new("fault waiter parked in wait_for_page");
    static RELEASE_PAGE: Meeting = Meeting::new("release page gate");
    static BLOCKED_ON_CHANGE: AtomicBool = AtomicBool::new(false);
    const BLOCKS: u64 = 70;
    alone(
        "objects::pauses::an_object_page_wait_holds_no_change_lock",
        || {
            BLOCKED_ON_CHANGE.store(false, Relaxed);
            on(3, 32 << 20, 0, |cx| {
                let space = Active::shared(cx);
                let target = pages(0, 1);
                let unrelated = pages(1, 1);
                let _files = if cx.cpu.0 == 0 {
                    let files = Files::new(&[('a', text('a', PAGE))]);
                    files.map(cx, &space, ('a', 0), target, READ);
                    map(cx, &space, Some(unrelated.start), 1, WRITE).expect("room");
                    let long = BLOCK as usize * BLOCKS as usize;
                    map(cx, &space, Some(pages(BLOCK, 1).start), long, WRITE).expect("room");
                    write_in_each(cx, &space, 1..BLOCKS);
                    Some(files)
                } else {
                    None
                };
                // The page is held before anybody asks for it.
                if cx.cpu.0 == 2 {
                    hold_page::<Fake, _>(&mut cx.at)
                }
                cx.meet();

                match cx.cpu.0 {
                    0 => {
                        let mut fork_pause = FORK_PAUSE.stays(1);
                        let mut queued = WAITER_QUEUED.comes(1);
                        let mut page_wait = PAGE_WAIT.comes(1);
                        let mut release = RELEASE_PAGE.stays(1);
                        let mut pauses = 0u32;
                        let child = Fake::during_if(
                            Place::Pauses,
                            || {
                                pauses += 1;
                                if pauses == 1 {
                                    fork_pause.stay();
                                    queued.wait();
                                    queued.come();
                                }
                                false
                            },
                            || fork(cx, &space),
                        );
                        // CPU 1 now wakes from ChangeL and parks in Supplies::wait_for_page.
                        page_wait.wait();
                        page_wait.come();
                        let mut woke_cpu2 = false;
                        let done = Fake::during_if(
                            Place::Sleeps,
                            || {
                                BLOCKED_ON_CHANGE.store(true, Relaxed);
                                if !woke_cpu2 {
                                    woke_cpu2 = true;
                                    release.stay();
                                }
                                true
                            },
                            || unmap(cx, &space, unrelated),
                        );
                        assert_eq!(done, Ok(()));
                        if !woke_cpu2 {
                            release.stay();
                        }
                        drop(child);
                    }
                    1 => {
                        let mut fork_pause = FORK_PAUSE.comes(1);
                        let mut queued = WAITER_QUEUED.stays(1);
                        let mut page_wait = PAGE_WAIT.stays(1);
                        fork_pause.wait();
                        fork_pause.come();
                        let mut sleeps = 0u32;
                        let got = Fake::during_if(
                            Place::Sleeps,
                            || {
                                sleeps += 1;
                                if sleeps == 1 {
                                    // Parked on Space::change (ChangeL) inside Space::alone.
                                    queued.stay();
                                    false
                                } else {
                                    // Woke from ChangeL and parked in Supplies::wait_for_page.
                                    page_wait.stay();
                                    true
                                }
                            },
                            || space.resolve(&mut cx.at, &cx.me, target.start, Access::Read),
                        );
                        assert!(got.is_ok(), "resolve failed: {got:?}");
                        assert_eq!(sleeps, 2, "expected sleep on ChangeL then on PAGE");
                    }
                    _ => {
                        let mut release = RELEASE_PAGE.comes(1);
                        release.wait();
                        let_go_page::<Fake, _>(&mut cx.at);
                        release.come();
                    }
                }
                cx.meet();
                drop(space);
                cx.meet();
                cx.drain();
                cx.meet();
                if cx.cpu.0 == 0 {
                    assert!(
                        !BLOCKED_ON_CHANGE.load(Relaxed),
                        "unmap blocked on ChangeL across object page wait"
                    );
                    nothing_is_out(cx, "object page wait after fork");
                }
                cx.meet();
            })
        },
    )
}

/// If a fault takes frames for lists or page tables before a concurrent remap turns the address
/// into a file-backed mapping, waiting for the object page must release all of those cached
/// supplies before parking so no frames stay pinned across the host wait.
#[cfg(carrick_planted)]
#[test]
#[cfg_attr(miri, ignore = "Miri can't map a file")]
fn an_object_page_wait_keeps_no_supplies() {
    use carrick_mem::later::{hold_page, let_go_page};
    use std::sync::atomic::AtomicUsize;
    static TOOK_SUPPLIES: Meeting = Meeting::new("took supplies before second layout look");
    static PARKED: Meeting = Meeting::new("parked in wait_for_page");
    static TAKEN_FRAMES: AtomicUsize = AtomicUsize::new(0);
    static STILL_HELD_FRAMES: AtomicUsize = AtomicUsize::new(0);
    alone(
        "objects::pauses::an_object_page_wait_keeps_no_supplies",
        || {
            TAKEN_FRAMES.store(0, Relaxed);
            STILL_HELD_FRAMES.store(0, Relaxed);
            on(2, 32 << 20, 0, |cx| {
                let space = Active::shared(cx);
                let va_start = UserVa::new(512u64 << 30).expect("valid user va");
                let target = VaRange {
                    start: va_start,
                    pages: Pages(1),
                };
                // Pre-create the file object and warm mapping/block slabs before measuring.
                let file_source = if cx.cpu.0 == 1 {
                    let files = Files::new(&[('a', text('a', PAGE))]);
                    let obj = files.object(cx, 'a');
                    let scratch = pages(0, 1);
                    map(cx, &space, Some(scratch.start), 1, WRITE).expect("room");
                    write(cx, &space, scratch.start, 1).expect("warm");
                    unmap(cx, &space, scratch).expect("unmap");
                    Some((files, obj))
                } else {
                    None
                };
                cx.meet();
                if cx.cpu.0 == 0 {
                    map(cx, &space, Some(target.start), 1, WRITE).expect("room");
                }
                cx.drain();
                cx.meet();
                let baseline = left()[0];
                cx.meet();

                if cx.cpu.0 == 0 {
                    let mut took = TOOK_SUPPLIES.stays(1);
                    let mut parked = PARKED.stays(1);
                    let mut frame_outs = 0u32;
                    // On first touch of anon target in a fresh 512 GiB region, Supplies::take
                    // takes 1 list frame + 3 page-table frames + 1 data page frame = 5 frames.
                    // Pause right on the 5th FrameOut, before iteration 2 acquires LayoutL,
                    // then pause again when wait_for_page parks on PAGE.
                    let got = OneEach::during(
                        Place::Sleeps,
                        || parked.stay(),
                        || {
                            Fake::during_if(
                                Place::Counts(Count::FrameOut),
                                || {
                                    frame_outs += 1;
                                    if frame_outs == 5 {
                                        took.stay();
                                        true
                                    } else {
                                        false
                                    }
                                },
                                || space.resolve(&mut cx.at, &cx.me, target.start, Access::Write),
                            )
                        },
                    );
                    assert!(got.is_ok(), "resolve failed: {got:?}");
                } else {
                    let mut took = TOOK_SUPPLIES.comes(1);
                    let mut parked = PARKED.comes(1);
                    let (_files, obj) = file_source.expect("cpu 1 owns file object");
                    took.wait();
                    cx.drain();
                    let with_all_supplies = left()[0];
                    // Replace `target` with the pre-created file mapping (0 extra frames).
                    let new = NewMapping {
                        rights: Some(WRITE),
                        mark: Mark::default(),
                        what: Mapped::Private(Some(Source {
                            object: obj,
                            first: PageNr(0),
                            most: ALL,
                        })),
                    };
                    map_at(cx, &space, Some(target.start), 1, new).expect("remap");
                    hold_page::<Fake, _>(&mut cx.at);
                    took.come();

                    // CPU 0 has now entered wait_for_page and parked on PAGE.
                    parked.wait();
                    cx.drain();
                    let while_parked = left()[0];
                    TAKEN_FRAMES.store((with_all_supplies - baseline) as usize, Relaxed);
                    STILL_HELD_FRAMES.store((while_parked - baseline) as usize, Relaxed);
                    let_go_page::<Fake, _>(&mut cx.at);
                    parked.come();
                }
                cx.meet();
                drop(space);
                cx.meet();
                cx.drain();
                cx.meet();
                if cx.cpu.0 == 0 {
                    let taken = TAKEN_FRAMES.load(Relaxed);
                    let still_held = STILL_HELD_FRAMES.load(Relaxed);
                    assert_eq!(
                        still_held, 0,
                        "wait_for_page took {taken} frames before remap and kept {still_held} frames pinned while parked"
                    );
                    nothing_is_out(cx, "object page wait supplies");
                }
                cx.meet();
            })
        },
    )
}
