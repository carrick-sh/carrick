//! Pages that a program throws away, though it keeps the mapping, and mappings that the copy of a space doesn't get, or gets without
//! their pages. The first is `MADV_DONTNEED`, the second `MADV_DONTFORK`, and the third `MADV_WIPEONFORK`.
use super::*;
use crate::space_tests::forget;

/// A program throws away pages that its parent or its child has too. It finds zeros there, and the other one keeps them. For the
/// blocks where a page stays it needs a list of its own. Without memory for that nothing has changed: its mapping still reaches those
/// pages, so they can't stay behind as they may after an `unmap`.
#[test]
fn a_relative_keeps_what_another_forgets() {
    alone("forgets::a_relative_keeps_what_another_forgets", || {
        once(16 << 20, |cx| {
            let mut hoard = Hoard(Default::default());
            let had = SHARED.map(|page| Some(page as u8 | 2));
            for (first, len, lists) in [
                (1, 1, 1),
                (1, 1024, 2),
                (0, 1025, 1),
                (512, 512, 0),
                (0, 1536, 0),
            ] {
                for in_child in [false, true] {
                    hoard.leave(&mut cx.at, None);
                    let before = hoard.others();
                    let mut both = with_a_child(cx);
                    both.rotate_left(in_child.into());
                    let [forgets, keeps] = &both;
                    let name = format!("{len} pages from {first}, in the child: {in_child}");
                    let goes = |page: u64| (first..first + len).contains(&page);
                    let left = |went: Option<u8>| {
                        array::from_fn(|n| if goes(SHARED[n]) { went } else { had[n] })
                    };
                    Active::with(cx, forgets, |cx, space| {
                        hoard.leave(&mut cx.at, None);
                        let gone = pages(first, len as usize);
                        let (done, no) = Refuse::From(0).during(|| forget(cx, space, gone));
                        assert_eq!(no, lists > 0, "{name}");
                        let copied = || Fake::counts()[Count::ListCopied as usize];
                        let had_copied = copied();
                        if no {
                            let why = "without memory for a list of its own";
                            assert_eq!(done, Err(MapError::NoMemory), "{name}, {why}");
                            assert_eq!(what_is_shared(cx, space), had, "{name}, {why}");
                            assert_eq!(forget(cx, space, gone), Ok(()), "{name}")
                        }
                        assert_eq!(copied() - had_copied, lists, "{name}: lists of its own");
                        assert_eq!(what_is_shared(cx, space), left(Some(0)), "{name}");
                        for page in SHARED.into_iter().filter(|page| goes(*page)) {
                            let at = pages(page, 1).start;
                            shared_tests::write(cx, space, at, 1).expect("it may be written");
                        }
                        assert_eq!(what_is_shared(cx, space), left(Some(1)), "{name}, written")
                    });
                    let was = Active::with(cx, keeps, what_is_shared);
                    assert_eq!(was, had, "{name}, where they stay");
                    drop(both);
                    hoard.leave(&mut cx.at, None);
                    assert_eq!(hoard.others(), before, "something stayed behind: {name}")
                }
            }
        })
    })
}
/// All memory of the pages goes back at once: each frame, and with the last page of a block its list and its page table. Holes don't
/// matter, and neither does how many mappings there are. Then all is as before the first touch.
#[test]
fn what_is_forgotten_goes_back() {
    alone("forgets::what_is_forgotten_goes_back", || {
        once(16 << 20, |cx| {
            let mut hoard = Hoard(Default::default());
            let mut out = |cx: &mut Cx| {
                hoard.leave(&mut cx.at, None);
                hoard.others()
            };
            let space = Active::own(cx);
            // A hole and two mappings are in the second block, and nothing is in the last pages of the third.
            for (first, len, rights) in [(0, 700, WRITE), (710, 100, READ), (810, 700, WRITE)] {
                let at = pages(first, 1).start;
                map(cx, &space, Some(at), len, rights).expect("room");
            }
            let untouched = out(cx);
            for (first, len, stays) in [
                (0, 1536, &[][..]),
                (0, 1510, &[]),
                // The last five pages stay mapped, and nobody has touched them.
                (0, 1505, &[]),
                // It ends in the middle of a turn, and a page stays in the third block.
                (0, 1200, &[1500]),
                (3, 600, &[0, 1500]),
            ] {
                const TOUCHED: [u64; 9] = [0, 100, 101, 511, 512, 699, 750, 810, 1500];
                for page in TOUCHED {
                    let at = pages(page, 1).start;
                    if page == 750 {
                        shared_tests::read(cx, &space, at).expect("it may be read");
                    } else {
                        shared_tests::write(cx, &space, at, 9).expect("it may be written");
                    }
                }
                let name = format!("{len} pages from {first}");
                assert_eq!(forget(cx, &space, pages(first, len)), Ok(()), "{name}");
                let left = TOUCHED.into_iter().filter(|page| {
                    let end = first + len as u64;
                    !(first..end).contains(page)
                });
                let left: Vec<_> = left.collect();
                for page in stays {
                    assert!(left.contains(page), "{name}: {page}")
                }
                // Each page that stays has a frame. A block that has one has its list and its page table too.
                let blocks: BTreeSet<_> = left.iter().map(|page| page / 512).collect();
                let above = 2 * u64::from(!left.is_empty());
                let frames = left.len() as u64 + 2 * blocks.len() as u64 + above;
                let now = out(cx);
                assert_eq!(now.0 - untouched.0, frames, "frames are still out: {name}");
                for page in TOUCHED {
                    let want = if left.contains(&page) && page != 750 {
                        9
                    } else {
                        0
                    };
                    assert_eq!(byte(cx, &space, page), Some(want), "{name}: page {page}")
                }
                assert_eq!(forget(cx, &space, pages(0, 1536)), Ok(()));
                assert_eq!(out(cx), untouched, "all of it, after {name}")
            }
        })
    })
}
/// A program throws pages away in the middle of others, and then goes through all of them in order. Whichever touch brings a page,
/// it has zeros, and those that were never thrown away have what they had.
#[test]
fn what_comes_in_order_after_a_forget_is_new() {
    alone("forgets::what_comes_in_order_after_a_forget_is_new", || {
        once(16 << 20, |cx| {
            let space = Active::own(cx);
            map(cx, &space, Some(pages(0, 1).start), 1024, WRITE).expect("room");
            // Behind a single page, behind many, and over the end of a block.
            for (first, len) in [(1, 9), (70, 200), (500, 100)] {
                for page in 0..1024 {
                    shared_tests::write(cx, &space, pages(page, 1).start, 7)
                        .expect("it may be written");
                }
                assert_eq!(forget(cx, &space, pages(first, len)), Ok(()));
                let gone = first..first + len as u64;
                for page in 0..1024 {
                    let is_new = gone.contains(&page);
                    if is_new {
                        // Only its last byte, so whatever else came with it is still to be seen.
                        let last = UserVa::new(pages(page, 1).end() - 1).expect("it's in the page");
                        shared_tests::write(cx, &space, last, 8).expect("it may be written");
                    }
                    let want = if is_new { 0 } else { 7 };
                    assert_eq!(
                        byte(cx, &space, page),
                        Some(want),
                        "page {page}, after {len} from {first} have gone"
                    )
                }
            }
        })
    })
}
/// `forget` goes over the pages as `unmap` does, so it flushes as often. And nobody flushes if nobody has touched them.
#[test]
fn a_forget_flushes_as_an_unmap_does() {
    alone("forgets::a_forget_flushes_as_an_unmap_does", || {
        once(64 << 20, |cx| {
            let mut flushes = |touched: usize, forgets: bool| {
                let space = Active::own(cx);
                map(cx, &space, Some(pages(0, 1).start), 2000, WRITE).expect("room");
                touch(cx, &space, pages(0, touched));
                let count = || Fake::counts()[Count::Flush as usize];
                let before = count();
                let all = pages(0, 2000);
                let done = if forgets {
                    forget(cx, &space, all)
                } else {
                    unmap(cx, &space, all)
                };
                assert_eq!(done, Ok(()));
                count() - before
            };
            for touched in [0, 1, 64, 65, 2000] {
                let [forget, unmap] = [true, false].map(|forgets| flushes(touched, forgets));
                assert_eq!(forget, unmap, "flushes for {touched} pages");
                assert!(
                    (forget > 0) == (touched > 0),
                    "{forget} for {touched} pages"
                );
                println!("{touched} pages: {forget} flushes")
            }
        })
    })
}
/// A mapping that isn't for the copy isn't there. The copy can map something else at its place, and finds zeros, though it has the
/// list where the old pages still are. And it holds on to no block that has nothing for it, so that memory is free as soon as the
/// first space lets go of it.
#[test]
fn a_copy_has_what_goes_along() {
    const STAYS: Mark = Mark(1);
    const FIRST: &str = "what the first one has";
    alone("forgets::a_copy_has_what_goes_along", || {
        once(16 << 20, |cx| {
            let mut hoard = Hoard(Default::default());
            hoard.leave(&mut cx.at, None);
            let none = hoard.others();
            let parent = Active::own(cx).leave();
            // The first block has both kinds, and the second only one that stays.
            let all = [(0, 10, true), (10, 10, false), (512, 512, true)];
            let copy = Active::with(cx, &parent, |cx, space| {
                for (first, len, stays) in all {
                    let new = NewMapping {
                        rights: Some(WRITE),
                        mark: if stays { STAYS } else { Mark::default() },
                        what: Mapped::Private(None),
                    };
                    map_at(cx, space, Some(pages(first, 1).start), len, new).expect("room");
                    for page in first..first + len as u64 {
                        shared_tests::write(cx, space, pages(page, 1).start, 5)
                            .expect("it may be written");
                    }
                }
                let goes = |part: &carrick_mem::Part| match part.mark {
                    STAYS => Goes::StaysHere,
                    _ => Goes::Too,
                };
                space.duplicate(&mut cx.at, &cx.me, goes).expect("memory")
            });
            Active::with(cx, &copy, |cx, space| {
                for (page, want) in [
                    (0, None),
                    (9, None),
                    (10, Some(5)),
                    (19, Some(5)),
                    (512, None),
                ] {
                    let has = byte(cx, space, page);
                    assert_eq!(
                        has, want,
                        "what a copy has of a mapping that stays, or goes: {page}"
                    )
                }
                assert_eq!(
                    first_in(cx, space, pages(0, 1024)).map(|part| part.range),
                    Some(pages(10, 10))
                );
            });
            // The copy hasn't mapped or written anything yet.
            hoard.leave(&mut cx.at, None);
            let before = hoard.others();
            Active::with(cx, &parent, |cx, space| {
                for page in [512, 1023] {
                    assert_eq!(byte(cx, space, page), Some(5), "{FIRST}: {page}")
                }
                unmap(cx, space, pages(512, 512)).expect("room")
            });
            hoard.leave(&mut cx.at, None);
            // Its pages, its list and its page table.
            let back = before.0 - hoard.others().0;
            assert_eq!(back, 512 + 2, "or there are frames that a copy holds on to");
            Active::with(cx, &copy, |cx, space| {
                map(cx, space, Some(pages(0, 1).start), 10, WRITE).expect("room");
                map(cx, space, Some(pages(512, 1).start), 10, WRITE).expect("room");
                for page in [0, 9, 512, 521] {
                    assert_eq!(
                        byte(cx, space, page),
                        Some(0),
                        "a new page of a copy: {page}"
                    )
                }
                for page in [0, 9, 10, 512] {
                    shared_tests::write(cx, space, pages(page, 1).start, 6)
                        .expect("it may be written");
                }
                unmap(cx, space, pages(512, 10)).expect("room")
            });
            Active::with(cx, &parent, |cx, space| {
                for page in [0, 9, 10] {
                    assert_eq!(byte(cx, space, page), Some(5), "{FIRST}: {page}")
                }
            });
            drop((parent, copy));
            hoard.leave(&mut cx.at, None);
            assert_eq!(hoard.others(), none, "something stayed behind")
        })
    })
}

/// A mapping goes without its pages, and the copy finds zeros there. What lies beside it in the same block goes along, and the first space
/// keeps all that it has. If any frame is missing on the way, there is no copy, and nothing of it is left.
#[test]
fn a_copy_has_no_pages_of_some() {
    const EMPTY: Mark = Mark(1);
    alone("forgets::a_copy_has_no_pages_of_some", || {
        once(16 << 20, |cx| {
            let parent = Active::own(cx).leave();
            // The first block has both kinds, and the second only one without pages.
            let all = [
                (0, 10, true),
                (10, 10, false),
                (20, 10, true),
                (512, 512, true),
            ];
            let goes: fn(&carrick_mem::Part) -> Goes = |part| match part.mark {
                EMPTY => Goes::As(EMPTY, carrick_mem::ItsPages::StayHere),
                _ => Goes::Too,
            };
            Active::with(cx, &parent, |cx, space| {
                for (first, len, is_empty) in all {
                    let new = NewMapping {
                        rights: Some(WRITE),
                        mark: if is_empty { EMPTY } else { Mark::default() },
                        what: Mapped::Private(None),
                    };
                    map_at(cx, space, Some(pages(first, 1).start), len, new).expect("room");
                    for page in first..first + len as u64 {
                        write(cx, space, pages(page, 1).start, 5).expect("it may be written");
                    }
                }
            });
            let keeps = |cx: &mut Cx, what: &str| {
                Active::with(cx, &parent, |cx, space| {
                    for page in [0, 9, 10, 19, 20, 512, 1023] {
                        let has = byte(cx, space, page);
                        assert_eq!(has, Some(5), "what the first one has {what}: {page}")
                    }
                })
            };
            let out = || {
                let counts = Fake::counts();
                counts[Count::FrameOut as usize] - counts[Count::FrameBack as usize]
            };
            cx.drain();
            // The first copy that comes, and how many frames it has to find.
            let first_copy = |cx: &mut Cx, goes: fn(&carrick_mem::Part) -> Goes| {
                for refused in 0.. {
                    let before = out();
                    let (done, no) = Active::with(cx, &parent, |cx, space| {
                        Refuse::From(refused).during(|| space.duplicate(&mut cx.at, &cx.me, goes))
                    });
                    match done {
                        Ok(copy) if !no => return (copy, refused),
                        Ok(_) => {}
                        Err(why) => {
                            let lacks_memory = matches!(why, NoFork::NoMemory);
                            assert!(lacks_memory, "a copy without frame {refused}: {why:?}");
                            cx.drain();
                            assert_eq!(out(), before, "a copy without frame {refused}");
                            keeps(cx, "after a copy without memory")
                        }
                    }
                }
                unreachable!("there is a copy in the end")
            };
            let (whole, for_all) = first_copy(cx, |_| Goes::Too);
            drop(whole);
            cx.drain();
            let (copy, for_some) = first_copy(cx, goes);
            Active::with(cx, &copy, |cx, space| {
                for (first, len, is_empty) in all {
                    for page in [first, first + len as u64 - 1] {
                        let one = pages(page, 1);
                        let there = space.change(&mut cx.at, &cx.me, |all, at| {
                            Ok::<_, carrick_sync::Killed>(
                                all.which_are_there(at, &cx.me, one).each() == [true],
                            )
                        });
                        let there = there.expect("nobody kills it");
                        assert_eq!(
                            there, !is_empty,
                            "what is there in a copy without pages: {page}"
                        );
                        let has = byte(cx, space, page);
                        assert_eq!(
                            has,
                            Some(if is_empty { 0 } else { 5 }),
                            "what a copy without pages has: {page}"
                        );
                        write(cx, space, pages(page, 1).start, 6).expect("it may be written");
                    }
                }
            });
            assert!(
                for_some > for_all,
                "a copy without some pages needs a list of its own: {for_some} frames, and {for_all} with all"
            );
            keeps(cx, "beside its copy");
            drop((copy, parent));
        })
    })
}

/// A fork whose child doesn't get a mapping has no use for the number of pages there, and doesn't count them. Its own space still needs to
/// know that nobody has: as it ends, it counts what it holds, and that comes out at zero.
#[test]
fn what_stays_behind_still_counts() {
    alone("forgets::what_stays_behind_still_counts", || {
        once(16 << 20, |cx| {
            let space = Active::own(cx);
            let new = NewMapping {
                rights: Some(WRITE),
                mark: Mark::default(),
                what: Mapped::Private(None),
            };
            map_at(cx, &space, Some(pages(512, 1).start), 512, new).expect("room");
            let writes = |cx: &mut Cx, page: u64| {
                let at = pages(512 + page, 1).start;
                shared_tests::write(cx, &space, at, 5).expect("it may be written");
            };
            writes(cx, 0);
            // This fork counts the page. The child has gone by the next write there, so that one only opens the block, and the number stays.
            // The others come beside that page, and too far apart for one to bring another. Nobody counts them.
            let first = space.duplicate(&mut cx.at, &cx.me, |_| Goes::Too);
            drop(first.expect("memory"));
            cx.drain();
            for page in [0, 100, 200, 300] {
                writes(cx, page)
            }
            let held = space.holds();
            let child = space.duplicate(&mut cx.at, &cx.me, |_| Goes::StaysHere);
            let child = child.expect("memory");
            assert_eq!(space.holds(), held, "a fork takes nothing from it");
            drop((child, space));
            cx.drain()
        })
    })
}
