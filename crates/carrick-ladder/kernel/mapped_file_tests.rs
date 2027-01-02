//! The tests of `kernel/memory.rs` about files in the machine's memory that programs have mapped. No memory's list has their pages: each stands
//! only in page tables, and the file alone keeps it.
use crate::{
    cx::Cx,
    file_tests::{self, File, cut, room},
    memory_tests::out,
    object_tests::show,
    shared_tests::{alone, fork, read, write},
    space_tests::{
        ALL, Active, READ, Space, WRITE, from_the_first, map, map_at, protect, range, range_of,
        relocate, unmap, va,
    },
};
use carrick_arch::{PAGE, Pages, UserVa};
use carrick_bare::Meeting;
use carrick_ladder::one_each::{OneEach, Place};
use carrick_mem::{
    AccessError, Cut, Goes, Grows, Leaves, Mapped, Maps, Mark, NewMapping, PageNr, Ref, Sought,
    Source, TouchError, Transfer, TreeRoom, WriteAt,
};
use carrick_sync::{PositionL, Until, finishes};
use carrick_wire::Count;

/// False if `test` isn't in this file.
pub fn row(cx: &mut Cx, test: &str) -> bool {
    match test {
        "a_private_write_is_a_copy" => alone(cx, a_private_write_is_a_copy),
        "a_cut_takes_copies_too" => alone(cx, a_cut_takes_copies_too),
        "a_childs_copies_stay" => alone(cx, a_childs_copies_stay),
        "a_fork_looks_at_the_parents_mappings" => alone(cx, a_fork_looks_at_the_parents_mappings),
        "a_fork_beside_a_cut_of_copies" => a_fork_beside_a_cut_of_copies(cx),
        "a_mapping_ends_with_its_file" => alone(cx, a_mapping_ends_with_its_file),
        "a_program_writes_where_only_room_was" => alone(cx, a_program_writes_where_only_room_was),
        "a_hole_needs_room" => alone(cx, a_hole_needs_room),
        "a_cut_takes_pages_from_programs" => alone(cx, a_cut_takes_pages_from_programs),
        "a_cut_finds_a_file_behind_many_others" => alone(cx, a_cut_finds_a_file_behind_many_others),
        "a_files_pages_count_while_they_are_there" => {
            alone(cx, a_files_pages_count_while_they_are_there)
        }
        "a_files_pages_move_and_fork" => alone(cx, a_files_pages_move_and_fork),
        "a_write_of_nothing_leaves_nothing" => alone(cx, a_write_of_nothing_leaves_nothing),
        "a_file_copies_from_itself" => alone(cx, a_file_copies_from_itself),
        "a_cut_beside_another_cpu" => a_cut_beside_another_cpu(cx),
        "a_touch_beside_a_cut" => a_touch_beside_a_cut(cx),
        "a_touch_where_a_cut_has_been" => a_touch_where_a_cut_has_been(cx),
        "the_last_mapping_keeps_its_file" => the_last_mapping_keeps_its_file(cx),
        "a_memory_ends_after_the_cut" => a_memory_ends_after_the_cut(cx),
        _ => return false,
    }
    true
}

/// Where the tests have their pages.
const HERE: u64 = 1 << 21;
fn place(page: usize) -> UserVa {
    va(HERE + (page * PAGE) as u64)
}
/// The last byte of a page.
fn end_of(page: usize) -> UserVa {
    va(place(page).get() + PAGE as u64 - 1)
}
/// A file of so many pages, and nobody has written anything there.
fn file_of(cx: &mut Cx, room: &Ref<TreeRoom<OneEach>>, pages: usize) -> File {
    let file = file_tests::file(cx, room, None);
    cut(cx, &file, (pages * PAGE) as u64);
    file
}
fn frames_out() -> u64 {
    out(Count::FrameOut, Count::FrameBack)
}
/// A cut whose look says whether somebody has the file mapped.
fn cut_and_ask(cx: &mut Cx, file: &File, to: usize) -> Maps {
    let mut maps = None;
    let cut = file.cut(
        &mut cx.at.lend::<PositionL>(),
        &cx.me,
        to as u64,
        Until::default(),
        |_, Cut { mapped, .. }| {
            maps = Some(mapped);
            Ok::<_, ()>(())
        },
        |_| (),
    );
    cut.expect("nobody refuses");
    let maps = maps.expect("the look is asked");
    assert_eq!(file.is_mapped(), maps, "what it says without a lock");
    maps
}
/// What a program finds there. `None` behind the end.
pub fn finds(cx: &mut Cx, space: &Space, at: UserVa) -> Option<u8> {
    match read(cx, space, at) {
        Ok((byte, _)) => Some(byte),
        Err(TouchError::PastTheEnd) => None,
        Err(why) => panic!("it's mapped: {why:?}"),
    }
}

/// A private mapping of all its pages, from the first one on.
pub fn private(cx: &mut Cx, space: &Space, at: UserVa, file: &File, pages: usize) {
    let source = Source {
        object: file.clone(),
        first: PageNr(0),
        most: ALL,
        keeps: None,
    };
    let what = Mapped::Private(Some(source));
    let (rights, mark) = (Some(WRITE), Mark::default());
    map_at(
        cx,
        space,
        Some(at),
        pages,
        NewMapping { rights, mark, what },
    )
    .expect("room");
}
/// The first byte of a page of the file.
fn has(cx: &mut Cx, file: &File, page: usize) -> u8 {
    let mut byte = [0];
    file_tests::read(cx, file, (page * PAGE) as u64, &mut byte);
    byte[0]
}

/// Room without bytes is a hole until a program touches it, whether that reads or writes. A touch of one page brings an entry for none that is only room:
/// nobody would hear of a write there.
fn a_program_writes_where_only_room_was(cx: &mut Cx) {
    let room = room(cx, None);
    let file = file_of(cx, &room, 4);
    let (kept, _) = file_tests::keeps_room(cx, &file, (0, 4 * PAGE), i64::MAX as u64, Grows::No);
    kept.expect("there is room");
    let next = |cx: &mut Cx, page: usize, sought| {
        let next = file_tests::finds(cx, &file, (page * PAGE) as u64, sought);
        next.map(|place| (place / PAGE as u64) as usize)
    };
    let space = Active::own(cx);
    show(cx, &space, range(place(0), 4), WRITE, file.clone());
    assert_eq!(next(cx, 0, Sought::Bytes), None, "nobody has touched it");
    for page in [0, 2] {
        assert_eq!(finds(cx, &space, place(page)), Some(0), "room is zeros");
        assert_eq!(
            next(cx, page, Sought::Bytes),
            Some(page),
            "a touch is enough"
        );
        assert_eq!(
            next(cx, page, Sought::AHole),
            Some(page + 1),
            "the next is only room"
        );
        write(cx, &space, place(page + 1), 7).expect("it may be written");
        let bytes = next(cx, page + 1, Sought::Bytes);
        assert_eq!(bytes, Some(page + 1), "the room has bytes now")
    }
    assert_eq!(
        next(cx, 0, Sought::AHole),
        Some(4),
        "the end is the next hole"
    );
    assert_eq!(room.taken(), Pages(4), "no page came twice")
}

/// Whoever writes to a private mapping has a copy of the page from then on, and the file never hears of it. Until then the program finds what the file
/// has now.
fn a_private_write_is_a_copy(cx: &mut Cx) {
    let room = room(cx, None);
    let file = file_of(cx, &room, 4);
    file_tests::write(cx, &file, WriteAt::Place(0), &[3; 2 * PAGE]).expect("there is room");
    let space = Active::own(cx);
    private(cx, &space, place(0), &file, 4);
    assert_eq!(finds(cx, &space, place(0)), Some(3));
    file_tests::write(cx, &file, WriteAt::Place(0), &[4]).expect("there is room");
    assert_eq!(finds(cx, &space, place(0)), Some(4), "nobody has copied it");
    // One that was read before, one that wasn't, and a hole.
    for page in [0, 1, 2] {
        let before = has(cx, &file, page);
        write(cx, &space, end_of(page), 9).expect("it may be written");
        assert_eq!(
            finds(cx, &space, place(page)),
            Some(before),
            "the rest of the page"
        );
        let mut last = [1];
        file_tests::read(cx, &file, ((page + 1) * PAGE - 1) as u64, &mut last);
        assert_ne!(last, [9], "the file has its own bytes: page {page}");
        file_tests::write(cx, &file, WriteAt::Place((page * PAGE) as u64), &[5]).expect("room");
        assert_eq!(
            finds(cx, &space, place(page)),
            Some(before),
            "the copy stays as it was"
        );
    }
    // Other rights, and the page is still the file's, which nobody may write to from here.
    assert_eq!(finds(cx, &space, place(3)), Some(0));
    protect(cx, &space, range(place(0), 4), Some(READ)).expect("it's mapped");
    protect(cx, &space, range(place(0), 4), Some(WRITE)).expect("it's mapped");
    write(cx, &space, place(3), 8).expect("it may be written");
    assert_eq!(
        has(cx, &file, 3),
        0,
        "the file has its own bytes after a change of rights"
    );
    assert_eq!(finds(cx, &space, place(3)), Some(8));
    assert_eq!(finds(cx, &space, end_of(0)), Some(9), "a copy stays");
    let pages = room.taken();
    drop(space);
    cx.drain();
    assert_eq!(room.taken(), pages, "copies aren't the tree's")
}

/// A cut takes a program's copies behind the new end away, its child's too, and they don't come back as the file grows again. The page in which the file
/// ends now keeps its copy, with all its bytes. So it is on Linux (`mmapprivfile`).
fn a_cut_takes_copies_too(cx: &mut Cx) {
    /// They lie in two blocks.
    const PAGES: usize = 600;
    const KEEPS: usize = 2;
    cx.drain();
    let before = frames_out();
    let room = room(cx, None);
    let file = file_of(cx, &room, PAGES);
    let one = Active::own(cx).leave();
    Active::with(cx, &one, |cx, space| {
        private(cx, space, place(0), &file, PAGES);
        // A page of the program's own is in the same block.
        map(cx, space, Some(place(PAGES)), 1, WRITE).expect("room");
        write(cx, space, place(PAGES), 77).expect("it may be written");
        for page in 0..PAGES {
            write(cx, space, end_of(page), 9).expect("it may be written");
        }
    });
    let child = fork(cx, &one);
    Active::with(cx, &child, |cx, space| {
        // Only in the first block. So in the second one nothing but the fork has made it a list of its own.
        for page in (0..512).step_by(7) {
            write(cx, space, place(page), 6).expect("it may be written");
        }
    });
    cut(cx, &file, ((KEEPS - 1) * PAGE + 5) as u64);
    assert_eq!(
        room.taken(),
        Pages(KEEPS),
        "pages of a file that is shorter"
    );
    for longer in [false, true] {
        if longer {
            cut(cx, &file, (PAGES * PAGE) as u64)
        }
        for space in [&one, &child] {
            Active::with(cx, space, |cx, space| {
                for page in [0, 1, 2, 3, 7, 511, 512, PAGES - 1] {
                    let want = if page < KEEPS {
                        Some(9)
                    } else {
                        longer.then_some(0)
                    };
                    let found = finds(cx, space, end_of(page));
                    assert_eq!(found, want, "a copy behind the end: page {page}")
                }
                assert_eq!(finds(cx, space, place(PAGES)), Some(77), "its own page")
            })
        }
    }
    drop((one, child, file, room));
    cx.drain();
    assert_eq!(frames_out() - before, 0, "something stayed behind")
}

/// A fork looks at each of the parent's own mappings. Three lie in one block here, and the one with the copies is in the middle. Whatever the child
/// has of them, a cut takes the copies behind the end, and the pages of the other two stay.
fn a_fork_looks_at_the_parents_mappings(cx: &mut Cx) {
    const PAGES: usize = 8;
    /// Where the file is, and the two others.
    const FILE: usize = 4;
    const OTHERS: [usize; 2] = [0, 20];
    cx.drain();
    let before = frames_out();
    for childs in [Goes::Too, Goes::StaysHere] {
        let room = room(cx, None);
        let file = file_of(cx, &room, PAGES);
        let one = Active::own(cx).leave();
        Active::with(cx, &one, |cx, space| {
            private(cx, space, place(FILE), &file, PAGES);
            write(cx, space, place(FILE + 5), 9).expect("it may be written");
            for page in OTHERS {
                map(cx, space, Some(place(page)), 1, WRITE).expect("room");
                write(cx, space, place(page), 7).expect("it may be written");
            }
        });
        let child = one.duplicate(&mut cx.at, &cx.me, |part| {
            if part.range.start == place(FILE) {
                childs
            } else {
                Goes::Too
            }
        });
        let child = child.expect("there is enough");
        cut(cx, &file, PAGE as u64);
        Active::with(cx, &one, |cx, space| {
            let found = [0, 5].map(|page| finds(cx, space, place(FILE + page)));
            assert_eq!(found, [Some(0), None], "a copy behind the end")
        });
        for space in [&one, &child] {
            Active::with(cx, space, |cx, space| {
                let found = OTHERS.map(|page| finds(cx, space, place(page)));
                assert_eq!(found, [Some(7); 2], "pages of its own")
            })
        }
        drop((one, child, file, room));
        cx.drain();
        assert_eq!(frames_out() - before, 0, "something stayed behind")
    }
}

/// A child has the copies of its parent, each page for itself as soon as one of the two writes. And a page of the file that comes along with another one
/// doesn't cover them.
fn a_childs_copies_stay(cx: &mut Cx) {
    const PAGES: usize = 32;
    let room = room(cx, None);
    let file = file_of(cx, &room, PAGES);
    file_tests::write(cx, &file, WriteAt::Place(0), &[3; PAGES * PAGE]).expect("there is room");
    let one = Active::own(cx).leave();
    Active::with(cx, &one, |cx, space| {
        private(cx, space, place(0), &file, PAGES);
        for page in (0..PAGES).step_by(2) {
            write(cx, space, place(page), 9).expect("it may be written");
        }
    });
    let child = fork(cx, &one);
    Active::with(cx, &one, |cx, space| {
        write(cx, space, place(0), 5).expect("it may be written")
    });
    Active::with(cx, &child, |cx, space| {
        // First only pages of the file, and then all. The very first page is a copy.
        for page in (1..PAGES).step_by(2).chain(0..PAGES) {
            let want = if page % 2 == 0 { 9 } else { 3 };
            assert_eq!(
                finds(cx, space, place(page)),
                Some(want),
                "the child's own byte: page {page}"
            )
        }
        write(cx, space, place(2), 6).expect("it may be written");
    });
    Active::with(cx, &one, |cx, space| {
        assert_eq!(
            [0, 2].map(|page| finds(cx, space, place(page))),
            [Some(5), Some(9)]
        )
    });
    assert_eq!(has(cx, &file, 0), 3, "the file has its own bytes");
    // Without a copy the two share a list, for a page beside the mapping. The first write there makes one.
    let one = Active::own(cx).leave();
    Active::with(cx, &one, |cx, space| {
        private(cx, space, place(0), &file, PAGES);
        map(cx, space, Some(place(PAGES)), 1, WRITE).expect("room");
        write(cx, space, place(PAGES), 7).expect("it may be written");
    });
    let child = fork(cx, &one);
    for (space, byte) in [(&child, 5), (&one, 6)] {
        Active::with(cx, space, |cx, space| {
            assert_eq!(finds(cx, space, place(0)), Some(3), "nobody has copied it");
            write(cx, space, place(0), byte).expect("it may be written");
            write(cx, space, place(PAGES), byte).expect("it may be written");
        })
    }
    for (space, byte) in [(&child, 5), (&one, 6)] {
        Active::with(cx, space, |cx, space| {
            let found = [0, PAGES].map(|page| finds(cx, space, place(page)));
            assert_eq!(found, [Some(byte); 2], "each has its own")
        })
    }
    assert_eq!(has(cx, &file, 0), 3, "the file has its own bytes")
}

/// While the first CPU forks a program with copies of a file, the second one cuts that. It waits for the parent, and by then it has been at the child,
/// which had nothing yet. Neither has a copy afterwards, near the first one or in the next block, also not when the file is longer again.
fn a_fork_beside_a_cut_of_copies(cx: &mut Cx) {
    const PAGES: usize = 514;
    const COPIES: [usize; 3] = [1, 200, PAGES - 1];
    static FORKS: Meeting = Meeting::new("a file is cut while a program forks");
    let rounds = cx.rounds();
    file_tests::with_one_file(cx, |cx, file| {
        let mut stays = (cx.cpu.0 == 0).then(|| FORKS.stays(rounds));
        let mut comes = (cx.cpu.0 == 1).then(|| FORKS.comes(rounds));
        for _ in 0..rounds {
            if let Some(forks) = &mut stays {
                cut(cx, file, (PAGES * PAGE) as u64);
                let one = Active::own(cx).leave();
                Active::with(cx, &one, |cx, space| {
                    private(cx, space, place(0), file, PAGES);
                    for page in COPIES {
                        write(cx, space, place(page), 9).expect("it may be written");
                    }
                });
                cx.meet();
                let copied = Place::Counts(Count::ListCopied);
                let child = OneEach::during(copied, || forks.stay(), || fork(cx, &one));
                cx.meet();
                cut(cx, file, (PAGES * PAGE) as u64);
                for space in [&one, &child] {
                    Active::with(cx, space, |cx, space| {
                        let found = COPIES.map(|page| finds(cx, space, place(page)));
                        assert_eq!(found, [Some(0); 3], "a copy has come back")
                    })
                }
            } else {
                cx.meet();
                if let Some(forks) = &mut comes {
                    forks.wait();
                    let waits = || forks.come();
                    OneEach::during(Place::HasToWait, waits, || cut(cx, file, PAGE as u64))
                }
                cx.meet()
            }
            cx.meet();
            cx.round_done()
        }
    })
}

/// A program and the file's own calls see the same bytes. Behind the page in which the file ends there is nothing, and as soon as it's longer, there
/// are zeros.
fn a_mapping_ends_with_its_file(cx: &mut Cx) {
    let room = room(cx, None);
    let file = file_tests::file(cx, &room, None);
    file_tests::write(cx, &file, WriteAt::End, &[7; PAGE + 9]).expect("there is room");
    let space = Active::own(cx);
    show(cx, &space, range(place(0), 4), WRITE, file.clone());
    assert_eq!(finds(cx, &space, end_of(0)), Some(7), "what the file has");
    let found = [0, 8, 9].map(|n| finds(cx, &space, va(place(1).get() + n)));
    assert_eq!(found, [Some(7), Some(7), Some(0)], "where the file ends");
    for page in [2, 3] {
        assert_eq!(finds(cx, &space, place(page)), None, "behind the end")
    }
    // What a program has written behind the end isn't the file's, and never comes into it.
    write(cx, &space, end_of(1), 5).expect("the page is there");
    write(cx, &space, place(0), 8).expect("it may be written");
    file_tests::write(cx, &file, WriteAt::Place(3 * PAGE as u64), b"x").expect("there is room");
    assert_eq!(finds(cx, &space, end_of(1)), Some(0), "the old rest");
    assert_eq!(finds(cx, &space, place(2)), Some(0), "a hole");
    assert_eq!(finds(cx, &space, place(3)), Some(b'x'), "a new page");
    // The same if only room makes the file longer.
    write(cx, &space, end_of(3), 5).expect("the page is there");
    let all = (0, 4 * PAGE);
    let (kept, _) = file_tests::keeps_room(cx, &file, all, i64::MAX as u64, Grows::Yes);
    kept.expect("there is room");
    let rest = finds(cx, &space, end_of(3));
    assert_eq!(rest, Some(0), "the old rest in a file with more room");
    write(cx, &space, place(2), 6).expect("it may be written");
    let mut byte = [0];
    for (page, want) in [(0, 8), (2, 6)] {
        file_tests::read(cx, &file, (page * PAGE) as u64, &mut byte);
        assert_eq!(byte, [want], "what the program has written")
    }
    // Its page in the file goes where the program never was.
    assert_eq!(room.taken(), Pages(4), "pages of the tree");
    drop((space, file));
    cx.drain();
    assert_eq!(room.taken(), Pages(0), "pages of a file that has gone")
}

/// A touch of a hole takes room in the tree, as a write does, also a touch that only reads. Without room it's refused, and the program goes on
/// using the pages that are there.
fn a_hole_needs_room(cx: &mut Cx) {
    let room = room(cx, Some(Pages(2)));
    let file = file_of(cx, &room, 3);
    let space = Active::own(cx);
    show(cx, &space, range(place(0), 3), WRITE, file.clone());
    write(cx, &space, place(0), 1).expect("there is room");
    assert_eq!(finds(cx, &space, place(1)), Some(0));
    let no = [
        write(cx, &space, place(2), 3).err(),
        read(cx, &space, place(2)).err(),
    ];
    let no = no.map(|no| matches!(no, Some(TouchError::NoRoom)));
    assert_eq!(no, [true; 2], "a hole without room");
    write(cx, &space, end_of(1), 2).expect("its page is there");
    cut(cx, &file, PAGE as u64);
    cut(cx, &file, 3 * PAGE as u64);
    write(cx, &space, place(2), 3).expect("there is room again");
    assert_eq!(finds(cx, &space, place(0)), Some(1));
}

/// Two programs have a file mapped, each from a page of its own on. A cut takes the pages behind the new end from both, and they don't come back as the
/// file grows again. The look at the cut hears that somebody has it mapped, for as long as anybody does.
fn a_cut_takes_pages_from_programs(cx: &mut Cx) {
    /// They lie in two blocks of the file's, and in three of one program's.
    const PAGES: usize = 600;
    const KEEPS: usize = 2;
    const OTHER: usize = 300;
    cx.drain();
    let before = frames_out();
    let room = room(cx, None);
    let file = file_of(cx, &room, PAGES);
    assert_eq!(cut_and_ask(cx, &file, PAGES * PAGE), Maps::Nobody);
    let one = Active::own(cx).leave();
    Active::with(cx, &one, |cx, space| {
        show(cx, space, range(place(0), PAGES), WRITE, file.clone());
        for page in 0..PAGES {
            write(cx, space, end_of(page), 9).expect("it may be written");
        }
    });
    // The other one is a child, which has touched nothing. And it has the file a second time, further on and from its second page on.
    let other = fork(cx, &one);
    let again = Source {
        object: file.clone(),
        first: PageNr(1),
        most: ALL,
        keeps: None,
    };
    let again = NewMapping {
        rights: Some(READ),
        mark: Mark::default(),
        what: Mapped::Shared(again),
    };
    let second = PAGES + OTHER;
    map_at(cx, &other, Some(place(second)), PAGES - 1, again).expect("room");
    Active::with(cx, &other, |cx, space| {
        for page in 0..PAGES {
            assert_eq!(finds(cx, space, end_of(page)), Some(9), "page {page}")
        }
        for page in 0..PAGES - 1 {
            assert_eq!(finds(cx, space, end_of(second + page)), Some(9))
        }
    });
    assert_eq!(room.taken(), Pages(PAGES));
    let end = (KEEPS - 1) * PAGE + 5;
    assert_eq!(cut_and_ask(cx, &file, end), Maps::Somebody);
    assert_eq!(
        room.taken(),
        Pages(KEEPS),
        "pages of a file that is shorter"
    );
    for longer in [false, true] {
        if longer {
            cut(cx, &file, (PAGES * PAGE) as u64)
        }
        for (space, from, shows) in [(&one, 0, 0), (&other, 0, 0), (&other, second, 1)] {
            Active::with(cx, space, |cx, space| {
                for page in [0, 1, 2, 3, 511, 512, PAGES - 2] {
                    let want = match page + shows {
                        0 => Some(9),
                        // Its rest is zeros now.
                        1 => Some(0),
                        _ => longer.then_some(0),
                    };
                    let found = finds(cx, space, end_of(from + page));
                    assert_eq!(found, want, "what it finds behind the end: page {page}")
                }
            })
        }
    }
    drop(one);
    unmap(cx, &other, range(place(0), PAGES)).expect("nobody kills it");
    assert_eq!(cut_and_ask(cx, &file, PAGE), Maps::Somebody, "one is left");
    unmap(cx, &other, range(place(second), PAGES)).expect("nobody kills it");
    cx.drain();
    assert_eq!(cut_and_ask(cx, &file, 0), Maps::Nobody, "nobody has it now");
    drop((other, file, room));
    cx.drain();
    assert_eq!(frames_out() - before, 0, "something stayed behind")
}

/// A program has so many mappings in front of the file's that a cut looks at them in several holds, and as many again in front of the file's second
/// one. The cut finds both, also where the file's is the very first one of the next hold.
fn a_cut_finds_a_file_behind_many_others(cx: &mut Cx) {
    /// So many go in one hold.
    const AT_ONCE: usize = 256;
    let room = room(cx, None);
    let file = file_of(cx, &room, 2);
    for others in [AT_ONCE - 1, AT_ONCE, AT_ONCE + 1, AT_ONCE + 44] {
        cut(cx, &file, 2 * PAGE as u64);
        let space = Active::own(cx);
        let places = [2 * others, 4 * others + 2];
        for at in places {
            // A gap behind each, or they would be one mapping.
            for n in 0..others {
                let before = Some(place(at - 2 * (n + 1)));
                map(cx, &space, before, 1, READ).expect("room");
            }
            show(cx, &space, range(place(at), 2), WRITE, file.clone());
            for page in 0..2 {
                write(cx, &space, place(at + page), 9).expect("it may be written");
            }
        }
        cut(cx, &file, PAGE as u64);
        for at in places {
            let found = [0, 1].map(|page| finds(cx, &space, place(at + page)));
            assert_eq!(
                found,
                [Some(9), None],
                "what a cut leaves behind many mappings"
            )
        }
    }
}

/// A page of a file counts for a memory as long as it has an entry there. A cut takes it out of that number, and so does an unmap.
fn a_files_pages_count_while_they_are_there(cx: &mut Cx) {
    let room = room(cx, None);
    let file = file_of(cx, &room, 10);
    let space = Active::own(cx);
    show(cx, &space, range(place(0), 10), WRITE, file.clone());
    write(cx, &space, place(0), 1).expect("it may be written");
    // The first page has brought the tables, and they stay until the last one goes.
    let (holds, now) = (space.holds(), space.pages_now());
    let has = |space: &Space| {
        let more = [(space.holds(), holds), (space.pages_now(), now)];
        more.map(|(now, then)| now.0 - then.0 + 1)
    };
    for page in 1..10 {
        write(cx, &space, place(page), 1).expect("it may be written");
    }
    assert_eq!(has(&space), [10; 2], "how large the memory is");
    cut(cx, &file, 4 * PAGE as u64);
    assert_eq!(has(&space), [4; 2], "how large the memory is after a cut");
    unmap(cx, &space, range(place(1), 2)).expect("nobody kills it");
    assert_eq!(
        has(&space),
        [2; 2],
        "how large the memory is after an unmap"
    );
    assert_eq!(room.taken(), Pages(4), "the file keeps them")
}

/// Its pages are at the new place after a move, in the middle of a block and as a whole one. A child finds them too. And rights that change are those of
/// each page.
fn a_files_pages_move_and_fork(cx: &mut Cx) {
    const PAGES: usize = 512 + 70;
    let mark = |page: usize| (page % 251) as u8 + 1;
    let room = room(cx, None);
    let file = file_of(cx, &room, PAGES);
    let space = Active::own(cx);
    show(cx, &space, range(place(0), PAGES), WRITE, file.clone());
    // A page of the program's own is in the same block.
    map(cx, &space, Some(place(PAGES)), 1, WRITE).expect("room");
    write(cx, &space, place(PAGES), 77).expect("it may be written");
    for page in 0..PAGES {
        write(cx, &space, place(page), mark(page)).expect("it may be written");
    }
    for to in [3 * 512, 6 * 512 + 9] {
        let (from, to) = (
            range(place(if to == 3 * 512 { 0 } else { 3 * 512 }), PAGES),
            range(place(to), PAGES),
        );
        relocate(cx, &space, from, to, Leaves::Nothing).expect("there is memory")
    }
    let now = |page: usize| place(6 * 512 + 9 + page);
    let child = fork(cx, &space);
    protect(cx, &space, range(now(0), PAGES), Some(READ)).expect("it's mapped");
    let no = write(cx, &space, now(1), 1);
    assert!(matches!(no, Err(TouchError::Fault(_))), "{no:?}");
    protect(cx, &space, range(now(0), PAGES), None).expect("it's mapped");
    protect(cx, &space, range(now(0), PAGES), Some(WRITE)).expect("it's mapped");
    for page in 0..PAGES {
        assert_eq!(finds(cx, &space, now(page)), Some(mark(page)), "a move")
    }
    assert_eq!(finds(cx, &space, place(PAGES)), Some(77));
    drop(space);
    Active::with(cx, &child, |cx, space| {
        for page in 0..PAGES {
            assert_eq!(finds(cx, space, now(page)), Some(mark(page)), "a fork")
        }
    });
    assert_eq!(room.taken(), Pages(PAGES), "nobody has copied a page")
}

/// A program's memory ends before the first byte of its write. The page that was to have that goes back, wherever it was, and so does all that goes
/// with it.
fn a_write_of_nothing_leaves_nothing(cx: &mut Cx) {
    cx.drain();
    let before = frames_out();
    let room = room(cx, None);
    let file = file_tests::file(cx, &room, None);
    for place in [0, 5, 512, 3 * 512 + 1] {
        let to = (WriteAt::Place((place * PAGE) as u64), u64::MAX, PAGE);
        let end = file.write(
            &mut cx.at.lend(),
            &cx.me,
            to,
            Until::default(),
            &mut |_, _, _| (0, Err(AccessError::Fault { done: 0 })),
        );
        end.expect_err("there is no byte");
        cx.drain();
        let left = (file.len(&mut cx.at), room.taken(), frames_out() - before);
        assert_eq!(left, (0, Pages(0), 0), "what it holds");
        let takes = TreeRoom::<OneEach>::taken_of_all();
        assert_eq!(takes, Pages(0), "the places that it takes")
    }
    // The same in a hole in front of the end, as on Linux. A page with bytes in it stays, and so does one that a program may have by now.
    file_tests::write(cx, &file, WriteAt::Place((3 * PAGE) as u64), &[7; 9])
        .expect("there is room");
    let nothing = |cx: &mut Cx, place: usize| {
        let to = (WriteAt::Place((place * PAGE) as u64), u64::MAX, PAGE);
        let end = file.write(
            &mut cx.at.lend(),
            &cx.me,
            to,
            Until::default(),
            &mut |_, _, _| (0, Err(AccessError::Fault { done: 0 })),
        );
        end.expect_err("there is no byte");
        room.taken()
    };
    assert_eq!(nothing(cx, 1), Pages(1), "a hole stays one");
    assert_eq!(nothing(cx, 3), Pages(1), "a page with bytes stays");
    let space = Active::own(cx);
    show(cx, &space, range(place(0), 4), WRITE, file.clone());
    assert_eq!(nothing(cx, 1), Pages(2), "somebody may have it");
    assert_eq!(
        finds(cx, &space, place(3)),
        Some(7),
        "the bytes that were there"
    );
}

/// A program writes to a file from a mapping of the same file that it has never touched. So the write waits for a page of the file while it has the
/// file's turn, and nobody waits for that turn to get a page.
fn a_file_copies_from_itself(cx: &mut Cx) {
    let room = room(cx, None);
    let file = file_of(cx, &room, 4);
    file_tests::write(cx, &file, WriteAt::Place(0), &[3; 2 * PAGE]).expect("there is room");
    let space = Active::own(cx);
    show(cx, &space, range(place(0), 4), WRITE, file.clone());
    let from = range_of(place(0).get(), 2 * PAGE).expect("a good range");
    let mut from = Transfer::new(&space, from);
    let to = (WriteAt::Place(2 * PAGE as u64), u64::MAX, 2 * PAGE);
    let written = file.write(
        &mut cx.at.lend(),
        &cx.me,
        to,
        Until::default(),
        &mut |at, me, to| (to.len(), from.get(at, me, to)),
    );
    assert_eq!(written.expect("there is room").count, 2 * PAGE);
    assert_eq!(finds(cx, &space, end_of(3)), Some(3), "what it has copied")
}

/// A CPU has used a page of a file and still knows where it is. Another one makes the file shorter, and longer again. Then the first one finds zeros.
fn a_cut_beside_another_cpu(cx: &mut Cx) {
    for _ in 0..cx.rounds() {
        let room = room(cx, None);
        let file = (cx.cpu.0 == 0).then(|| file_of(cx, &room, 2));
        let space = (cx.cpu.0 == 0).then(|| Active::own(cx).leave());
        if let (Some(file), Some(space)) = (&file, &space) {
            show(cx, space, range(place(0), 2), WRITE, file.clone())
        }
        let space = from_the_first(cx, space);
        if let Some(file) = &file {
            cx.meet();
            cut(cx, file, PAGE as u64);
            cut(cx, file, 2 * PAGE as u64);
            cx.meet()
        } else {
            Active::with(cx, &space, |cx, space| {
                write(cx, space, end_of(1), 9).expect("it may be written");
                cx.meet();
                cx.meet();
                let found = finds(cx, space, end_of(1));
                assert_eq!(found, Some(0), "a page that the file had before")
            })
        }
        drop((space, file));
        cx.drain();
        cx.meet();
        cx.round_done()
    }
}

/// A cut is at its first memory, and hasn't come to the other one yet. There a program touches a page behind the new end for the first time, and finds
/// none. So nothing comes back where the cut has been, and nothing comes where it isn't yet.
fn a_touch_beside_a_cut(cx: &mut Cx) {
    static CUT: Meeting = Meeting::new("a touch comes while a cut is at another memory");
    let rounds = cx.rounds();
    let mut stays = (cx.cpu.0 == 0).then(|| CUT.stays(rounds));
    let mut comes = (cx.cpu.0 == 1).then(|| CUT.comes(rounds));
    for _ in 0..rounds {
        let room = room(cx, None);
        // The cut comes to the newest memory first.
        let made = (cx.cpu.0 == 0).then(|| {
            let file = file_of(cx, &room, 3);
            let [oldest, newest] = [(); 2].map(|()| {
                let space = Active::own(cx).leave();
                show(cx, &space, range(place(0), 3), WRITE, file.clone());
                space
            });
            Active::with(cx, &newest, |cx, space| {
                write(cx, space, place(1), 9).expect("it may be written")
            });
            (file, oldest, newest)
        });
        let oldest = from_the_first(cx, made.as_ref().map(|(_, oldest, _)| oldest.clone()));
        if let (Some(cuts), Some((file, ..))) = (&mut stays, &made) {
            OneEach::during(Place::Counts(Count::Flush), &mut || cuts.stay(), || {
                cut(cx, file, PAGE as u64)
            })
        } else if let Some(touches) = &mut comes {
            touches.wait();
            Active::with(cx, &oldest, |cx, space| {
                for page in [1, 2] {
                    let found = finds(cx, space, place(page));
                    assert_eq!(found, None, "behind the end while the cut goes on")
                }
            });
            touches.come()
        }
        cx.meet();
        drop((oldest, made));
        cx.drain();
        cx.meet();
        cx.round_done()
    }
}

/// A cut has been at a memory, and is at another one. In the first one a program touches the page in front of the new end, which brings the pages
/// beside it too. Those behind the end are still in the file by then, and go once the cut has been everywhere. So none of them may come.
fn a_touch_where_a_cut_has_been(cx: &mut Cx) {
    static CUT: Meeting = Meeting::new("a touch comes where a cut has been");
    let rounds = cx.rounds();
    let mut stays = (cx.cpu.0 == 0).then(|| CUT.stays(rounds));
    let mut comes = (cx.cpu.0 == 1).then(|| CUT.comes(rounds));
    for _ in 0..rounds {
        let room = room(cx, None);
        // The cut comes to the newest memory first. Nobody has touched anything there, so it flushes only the other one.
        let made = (cx.cpu.0 == 0).then(|| {
            let file = file_of(cx, &room, 3);
            let [oldest, newest] = [(); 2].map(|()| {
                let space = Active::own(cx).leave();
                show(cx, &space, range(place(0), 3), WRITE, file.clone());
                space
            });
            Active::with(cx, &oldest, |cx, space| {
                for page in 0..3 {
                    write(cx, space, place(page), 9).expect("it may be written");
                }
            });
            (file, oldest, newest)
        });
        let newest = from_the_first(cx, made.as_ref().map(|(.., newest)| newest.clone()));
        if let (Some(cuts), Some((file, ..))) = (&mut stays, &made) {
            OneEach::during(Place::Counts(Count::Flush), &mut || cuts.stay(), || {
                cut(cx, file, PAGE as u64)
            })
        } else if let Some(touches) = &mut comes {
            touches.wait();
            Active::with(cx, &newest, |cx, space| {
                let found = [0, 1, 2].map(|page| finds(cx, space, place(page)));
                assert_eq!(
                    found,
                    [Some(9), None, None],
                    "behind the end where the cut has been"
                )
            });
            touches.come()
        }
        cx.meet();
        drop((newest, made));
        cx.drain();
        cx.meet();
        cx.round_done()
    }
}

/// Two programs have a file mapped, and nobody else has it. One of them unmaps it, and just before its CPUs flush the other one ends. A CPU may still
/// remember where the file's pages were. They stay until it has flushed.
fn the_last_mapping_keeps_its_file(cx: &mut Cx) {
    static FLUSH: Meeting = Meeting::new("the other program ends just before the flush");
    /// One flush does for all of them, with a page of the program's own beside them, or as a whole block.
    const SHAPES: [(usize, bool); 2] = [(64, true), (512, false)];
    let rounds = cx.rounds();
    let mut stays = (cx.cpu.0 == 0).then(|| FLUSH.stays(rounds));
    let mut comes = (cx.cpu.0 == 1).then(|| FLUSH.comes(rounds));
    for round in 0..rounds {
        let (pages, private) = SHAPES[round as usize % SHAPES.len()];
        let shown = range(place(0), pages);
        cx.drain();
        cx.meet();
        let before = frames_out();
        // Nobody takes a frame before all have looked.
        cx.meet();
        let space = Active::shared(cx).leave();
        let made = (cx.cpu.0 == 0).then(|| {
            let room = room(cx, None);
            let file = file_of(cx, &room, pages);
            Active::with(cx, &space, |cx, space| {
                show(cx, space, shown, WRITE, file);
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
        if cx.cpu.0 == 1 {
            cx.meet();
            if let Some(flush) = &mut comes {
                flush.wait();
                drop(child);
                cx.drain();
                let left = frames_out() - before;
                assert!(
                    left >= pages as u64,
                    "something of it has come back: {left} frames are out before the flush, and {pages} pages may be in use"
                );
                flush.come()
            }
        } else {
            drop(child);
            cx.drain();
            cx.meet();
            if let Some(flush) = &mut stays {
                Active::with(cx, &space, |cx, space| {
                    OneEach::during(Place::Counts(Count::Flush), &mut || flush.stay(), || {
                        unmap(cx, space, shown)
                    })
                    .expect("nobody kills it")
                })
            }
        }
        cx.meet();
        drop(space);
        cx.drain();
        cx.meet();
        assert_eq!(frames_out() - before, 0, "a file stayed behind");
        cx.round_done()
    }
}

/// A program ends while a cut is at its memory. So the cut is the last one that has it. It doesn't end inside of the cut, where others may wait for the
/// file, but after it.
fn a_memory_ends_after_the_cut(cx: &mut Cx) {
    static CUT: Meeting = Meeting::new("a program ends while a cut is at its memory");
    const OWN: usize = 70;
    let rounds = cx.rounds();
    let mut stays = (cx.cpu.0 == 0).then(|| CUT.stays(rounds));
    let mut comes = (cx.cpu.0 == 1).then(|| CUT.comes(rounds));
    for _ in 0..rounds {
        cx.drain();
        cx.meet();
        let before = frames_out();
        cx.meet();
        let made = (cx.cpu.0 == 0).then(|| {
            let room = room(cx, None);
            let file = file_of(cx, &room, 1);
            let space = Active::own(cx).leave();
            Active::with(cx, &space, |cx, space| {
                show(cx, space, range(place(0), 1), WRITE, file.clone());
                map(cx, space, Some(place(1)), OWN, WRITE).expect("room");
                for page in 0..=OWN {
                    write(cx, space, place(page), 1).expect("it may be written");
                }
            });
            (file, space)
        });
        let (file, its) = made.unzip();
        let its = from_the_first(cx, its);
        if cx.cpu.0 == 1 {
            cx.meet();
            if let Some(ends) = &mut comes {
                ends.wait();
                drop(its);
                cx.drain();
                ends.come()
            }
        } else {
            drop(its);
            cx.drain();
            cx.meet();
            if let (Some(cuts), Some(file)) = (&mut stays, &file) {
                OneEach::during(Place::Counts(Count::Flush), &mut || cuts.stay(), || {
                    cut(cx, file, 0)
                });
                let left = frames_out() - before;
                assert!(
                    left > OWN as u64,
                    "the memory ends inside of the cut: {left} frames are out"
                );
                finishes::<_, OneEach>(&mut cx.at);
            }
        }
        drop(file);
        cx.drain();
        cx.meet();
        assert_eq!(frames_out() - before, 0, "a memory stayed behind");
        cx.round_done()
    }
}
