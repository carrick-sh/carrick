//! The tests of `kernel/memory.rs` about files whose bytes are in the machine's memory. Nobody has one mapped here: `mapped_file_tests.rs` has those.
use crate::{cx::Cx, shared_tests::alone};
use carrick_arch::{PAGE, Pages};
use carrick_bare::Meeting;
use carrick_ladder::one_each::{OneEach, Place};
use carrick_mem::{
    AccessError, Array, Counted, CutEnd, Grows, KeptRoom, MemObject, Piece, Ref, Sought, Sys,
    Tally, TreeRoom, WriteAt, WriteEnd, Written,
};
use carrick_sync::{
    Alert, Alerts, At, Current, Ended, Mutex, PagesL, PositionL, SizeL, StreamL, Until,
};
use carrick_wire::{Count, Racy};
use core::{
    array,
    ptr::{from_ref, null_mut},
    sync::atomic::{
        AtomicPtr,
        Ordering::{Acquire, Release},
    },
};

pub type File = Ref<MemObject<OneEach>>;
/// So many pages have a list together.
const BLOCK: usize = 512;
/// No limit but what any file has.
const ANY: u64 = MemObject::<OneEach>::LONGEST;

/// False if `test` isn't in this file.
pub fn row(cx: &mut Cx, test: &str) -> bool {
    match test {
        "a_file_does_what_bytes_do" => alone(cx, a_file_does_what_bytes_do),
        "a_longer_file_shows_zeros" => alone(cx, a_longer_file_shows_zeros),
        "a_full_tree_says_how_much_is_in" => alone(cx, a_full_tree_says_how_much_is_in),
        "there_is_room_for_all_or_none" => alone(cx, there_is_room_for_all_or_none),
        "a_machine_without_room_takes_none_in_a_tree" => {
            alone(cx, a_machine_without_room_takes_none_in_a_tree)
        }
        "a_list_takes_room_too" => alone(cx, a_list_takes_room_too),
        "a_refusal_gives_room_back" => alone(cx, a_refusal_gives_room_back),
        "all_files_leave_some_memory" => alone(cx, all_files_leave_some_memory),
        "where_a_file_ends" => alone(cx, where_a_file_ends),
        "bytes_come_before_the_length" => alone(cx, bytes_come_before_the_length),
        "a_kill_ends_a_long_write" => alone(cx, a_kill_ends_a_long_write),
        "a_long_read_gives_way_and_ends" => alone(cx, a_long_read_gives_way_and_ends),
        "a_cut_gives_room_back_last" => alone(cx, a_cut_gives_room_back_last),
        "a_long_cut_in_a_block_takes_all" => alone(cx, a_long_cut_in_a_block_takes_all),
        "a_cut_keeps_the_turn" => a_cut_keeps_the_turn(cx),
        "a_wait_for_the_turn_ends" => a_wait_for_the_turn_ends(cx),
        "two_at_the_end_lose_nothing" => two_at_the_end_lose_nothing(cx),
        "two_write_with_one_position" => two_write_with_one_position(cx),
        "a_file_is_written_from_a_file" => alone(cx, a_file_is_written_from_a_file),
        _ => return false,
    }
    true
}
pub fn room(cx: &mut Cx, most: Option<Pages>) -> Ref<TreeRoom<OneEach>> {
    TreeRoom::new(&mut cx.at, most).expect("room for a tree")
}
pub fn file(
    cx: &mut Cx,
    room: &Ref<TreeRoom<OneEach>>,
    tally: Option<&Ref<Tally<OneEach>>>,
) -> File {
    MemObject::of_bytes(&mut cx.at, room.clone(), tally).expect("room for a file")
}
/// All of `bytes`. What it says is for whoever asks.
pub fn write(cx: &mut Cx, file: &File, to: WriteAt, bytes: &[u8]) -> Result<Written, WriteEnd> {
    let mut left = bytes;
    let to = (to, ANY, bytes.len());
    file.write(
        &mut cx.at.lend(),
        &cx.me,
        to,
        Until::default(),
        &mut |_, _, page| {
            let (some, rest) = left.split_at(page.len());
            page.copy_from(some);
            left = rest;
            (some.len(), Ok(()))
        },
    )
}
/// Fills `to` from there on. Says how much came.
pub fn read(cx: &mut Cx, file: &File, from: u64, to: &mut [u8]) -> usize {
    let (wanted, mut done) = (to.len(), 0);
    let read = file.read(
        &mut cx.at.lend(),
        &cx.me,
        from,
        wanted,
        &mut |_, _, piece| {
            let len = match &piece {
                Piece::Bytes(bytes) => bytes.len(),
                Piece::Zeros(zeros) => zeros.len(),
            };
            let to = &mut to[done..done + len];
            match piece {
                Piece::Bytes(bytes) => bytes.copy_to(to),
                Piece::Zeros(zeros) => to.copy_from_slice(zeros),
            }
            done += len;
            Ok(())
        },
    );
    let read = read.expect("nobody kills it");
    assert_eq!(read, done, "it gives what it says");
    done
}
pub fn cut(cx: &mut Cx, file: &File, to: u64) {
    let look = |_: &mut At<'_, PagesL>, _| Ok::<_, ()>(());
    let cut = file.cut(
        &mut cx.at.lend::<PositionL>(),
        &cx.me,
        to,
        Until::default(),
        look,
        |_| (),
    );
    cut.expect("nobody refuses")
}
/// Room for so many bytes from there on. It says whether the file's times would move.
pub fn keeps_room(
    cx: &mut Cx,
    file: &File,
    (from, len): (u64, usize),
    most: u64,
    end: Grows,
) -> (Result<(), WriteEnd>, bool) {
    let room = KeptRoom {
        from,
        len: len as u64,
        most,
        end,
    };
    let (at, mut moves) = (&mut cx.at.lend(), false);
    let done = file.keeps_room(at, &cx.me, room, Until::default(), |_| moves = true);
    (done, moves)
}
pub fn finds(cx: &mut Cx, file: &File, from: u64, sought: Sought) -> Option<u64> {
    file.finds(&mut cx.at.lend(), &cx.me, from, sought)
}
/// Says that so many bytes came, and brings none.
fn nothing(
    _: &mut At<'_, StreamL>,
    _: &carrick_sync::Current<'_, OneEach>,
    page: &Racy<'_>,
) -> (usize, Result<(), AccessError>) {
    (page.len(), Ok(()))
}

/// Writes, reads and cuts at random places, and beside the file an array on which the same is done. They always agree: in the bytes, in the length,
/// in what a look at a cut hears, in which pages there are, and in where the next bytes are and the next hole.
fn a_file_does_what_bytes_do(cx: &mut Cx) {
    /// The array is so much of the file, and begins here: two pages in one block and two in the next. Before it there is a hole.
    const PAGES: usize = 4;
    const ALL: usize = PAGES * PAGE;
    const BEGINS: u64 = 510 * PAGE as u64;
    const STEPS: usize = 80;
    let tally = Tally::new(&mut cx.at).expect("room");
    let room = room(cx, None);
    let file = file(cx, &room, Some(&tally));
    let [mut has, mut comes, mut reads] = [(); 3].map(|()| {
        let mut all = Array::<u8, OneEach>::new();
        all.reserve(&mut cx.at, ALL).expect("room for the bytes");
        while all.len() < ALL {
            all.push(0).expect("there is room")
        }
        all
    });
    // Which pages are there, and which of them have bytes. The others only keep room.
    let (mut len, mut there, mut written) = (0, [false; PAGES], [false; PAGES]);
    for step in 0..STEPS {
        let place = cx.below(ALL);
        let some = 1 + cx.below((ALL - place).min(2 * PAGE + 9));
        match cx.below(10) {
            0..4 => {
                let first = 1 + cx.below(255);
                for (n, byte) in comes[..some].iter_mut().enumerate() {
                    *byte = ((first + n) % 255 + 1) as u8
                }
                let at_the_end = len > 0 && len + some <= ALL && cx.below(2) == 0;
                let (to, place) = if at_the_end {
                    (WriteAt::End, len)
                } else {
                    (WriteAt::Place(BEGINS + place as u64), place)
                };
                // Sometimes the program's memory ends in the middle.
                let most = if cx.below(3) == 0 {
                    cx.below(some)
                } else {
                    some
                };
                let mut done = 0;
                let to = (to, ANY, some);
                let end = file.write(
                    &mut cx.at.lend(),
                    &cx.me,
                    to,
                    Until::default(),
                    &mut |_, _, page| {
                        let comes = &comes[done..some.min(done + page.len())];
                        let now = comes.len().min(most - done);
                        let bytes = page.part(0, now).expect("it's inside");
                        bytes.copy_from(&comes[..now]);
                        done += now;
                        let end = if now < page.len() {
                            Err(AccessError::Fault { done: now })
                        } else {
                            Ok(())
                        };
                        (now, end)
                    },
                );
                match end {
                    Ok(Written { end, count }) => {
                        assert_eq!(count, most, "how much is in");
                        assert_eq!(end, BEGINS + (place + most) as u64, "where it ends");
                    }
                    Err(WriteEnd::Memory(AccessError::Fault { .. })) => {
                        assert_eq!(most, 0, "an error only if nothing is in")
                    }
                    Err(why) => panic!("a write: {why:?}"),
                }
                if most > 0 {
                    has[place..place + most].copy_from_slice(&comes[..most]);
                    len = len.max(place + most);
                    for pages in [&mut there, &mut written] {
                        pages[place / PAGE..=(place + most - 1) / PAGE].fill(true)
                    }
                }
            }
            4 | 5 => {
                let refuses = cx.below(4) == 0;
                let (from, to) = (len, if cx.below(5) == 0 { 0 } else { place });
                let end = file.cut(
                    &mut cx.at.lend::<PositionL>(),
                    &cx.me,
                    BEGINS + to as u64,
                    Until::default(),
                    |_, cut| {
                        let was = if step == 0 { 0 } else { cut.from };
                        assert_eq!(was, cut.from, "nothing is in yet");
                        if cut.from > 0 {
                            assert_eq!(cut.from, BEGINS + from as u64, "how long a look finds it")
                        }
                        assert_eq!(cut.to, BEGINS + to as u64, "how long it will be");
                        if refuses { Err(()) } else { Ok(()) }
                    },
                    |_| assert!(!refuses, "what comes after a cut comes after a no too"),
                );
                match end {
                    Ok(()) => {
                        assert!(!refuses, "a look refused, and the file was cut");
                        has[to..].fill(0);
                        len = to;
                        for (page, there) in there.iter_mut().enumerate() {
                            *there &= page * PAGE < to;
                            written[page] &= *there
                        }
                    }
                    Err(CutEnd::Refused(())) => assert!(refuses, "nobody refused"),
                    Err(why) => panic!("a cut: {why:?}"),
                }
            }
            6 | 7 => {
                let end = [Grows::Yes, Grows::No][cx.below(2)];
                let to = (BEGINS + place as u64, some);
                let (kept, moves) = keeps_room(cx, &file, to, ANY, end);
                kept.expect("there is room");
                assert!(moves, "what comes after it");
                if end == Grows::Yes {
                    len = len.max(place + some)
                }
                there[place / PAGE..=(place + some - 1) / PAGE].fill(true)
            }
            _ => {
                let got = read(cx, &file, BEGINS + place as u64, &mut reads[..some]);
                assert_eq!(
                    got,
                    some.min(len.saturating_sub(place)),
                    "how much a read gives"
                );
                same(&reads[..got], &has[place..])
            }
        }
        let pages = there.iter().filter(|there| **there).count();
        assert_eq!(
            file.pages(&mut cx.at),
            Pages(pages),
            "how many pages it has"
        );
        assert_eq!(room.taken(), Pages(pages), "how much room they take");
        let held = tally.held().0;
        // Each block of 512 has a list.
        assert!(
            (pages..=pages + 2).contains(&held),
            "what its container holds: {held} frames for {pages} pages"
        );
        let from = cx.below(ALL);
        for (sought, words) in [
            (Sought::Bytes, "where the next bytes are"),
            (Sought::AHole, "where the next hole is"),
        ] {
            let is_it = |page: &usize| written[*page] == (sought == Sought::Bytes);
            let next = (from / PAGE..PAGES).find(is_it);
            let next = next
                .map(|page| from.max(page * PAGE))
                .filter(|next| *next < len);
            let next = match sought {
                Sought::Bytes => next,
                Sought::AHole => Some(next.unwrap_or(len)),
            };
            let next = next.filter(|_| from < len).map(|next| BEGINS + next as u64);
            assert_eq!(
                finds(cx, &file, BEGINS + from as u64, sought),
                next,
                "{words}"
            )
        }
        let got = read(cx, &file, BEGINS, &mut reads);
        assert_eq!(got, len, "how long it is");
        same(&reads[..got], &has)
    }
    // The hole before it, which is almost a whole block, and the one behind it, which is many.
    cut(cx, &file, 0);
    write(cx, &file, WriteAt::Place(BEGINS), b"x").expect("there is room");
    let far = (5000 * BLOCK * PAGE) as u64;
    write(cx, &file, WriteAt::Place(far), b"x").expect("there is room");
    for (from, sought, next) in [
        (0, Sought::AHole, Some(0)),
        (0, Sought::Bytes, Some(BEGINS)),
        (BEGINS, Sought::AHole, Some(BEGINS + PAGE as u64)),
        (BEGINS + PAGE as u64, Sought::Bytes, Some(far)),
        (far, Sought::AHole, Some(far + 1)),
        (far + 1, Sought::AHole, None),
        (ANY, Sought::Bytes, None),
    ] {
        let found = finds(cx, &file, from, sought);
        assert_eq!(found, next, "{sought:?} from {from} on")
    }
    let got = read(cx, &file, BEGINS - 100, &mut reads[..100]);
    assert!(
        reads[..got].iter().all(|byte| *byte == 0),
        "a hole is zeros"
    );
    cut(cx, &file, 0);
    assert_eq!(tally.held(), Pages(0), "what an empty file holds");
    write(cx, &file, WriteAt::End, b"one more").expect("there is room");
    drop(file);
    cx.drain();
    assert_eq!(tally.held(), Pages(0), "its frames go with it");
    assert_eq!(room.taken(), Pages(0), "its room goes with it")
}
fn same(one: &[u8], other: &[u8]) {
    for (n, (one, other)) in one.iter().zip(other).enumerate() {
        assert_eq!(one, other, "byte {n}")
    }
}

/// A file gets shorter, and then longer in each way that there is: what was there doesn't come back. Also if the end was between two pages, and if it
/// comes back to another page.
fn a_longer_file_shows_zeros(cx: &mut Cx) {
    let room = room(cx, None);
    for short in [10, PAGE, PAGE + 10] {
        for way in 0..4 {
            let file = file(cx, &room, None);
            write(cx, &file, WriteAt::End, &[9; 2 * PAGE]).expect("there is room");
            cut(cx, &file, short as u64);
            let long = match way {
                0 => {
                    cut(cx, &file, 2 * PAGE as u64);
                    2 * PAGE
                }
                1 => {
                    write(cx, &file, WriteAt::Place(short as u64 + 20), b"x").expect("room");
                    short + 20
                }
                2 => {
                    let all = (0, 2 * PAGE);
                    let (kept, _) = keeps_room(cx, &file, all, ANY, Grows::Yes);
                    kept.expect("there is room");
                    2 * PAGE
                }
                _ => {
                    write(cx, &file, WriteAt::Place(2 * PAGE as u64), b"x").expect("room");
                    2 * PAGE
                }
            };
            let mut all = [1; 2 * PAGE];
            read(cx, &file, 0, &mut all[..long]);
            for (n, byte) in all[..long].iter().enumerate() {
                let want = if n < short { 9 } else { 0 };
                assert_eq!(
                    *byte, want,
                    "an old byte is there again: {n}, {short}, {way}"
                )
            }
        }
    }
}

/// If there isn't room for all of it, nothing has changed: no page has come, no time moves, and the file is as long as before. Also where more is asked for
/// than any machine has. And no file gets longer than whoever asks may make it, unless it is already.
fn there_is_room_for_all_or_none(cx: &mut Cx) {
    const ROOM: usize = 700;
    let room = room(cx, Some(Pages(ROOM)));
    let file = file(cx, &room, None);
    let first = (3 * PAGE) as u64;
    write(cx, &file, WriteAt::Place(first), b"x").expect("there is room");
    for (len, most, end) in [
        ((ROOM + 1) * PAGE, ANY, "a page more than there is"),
        (1 << 50, ANY, "more than any machine has"),
        (4 * PAGE, first, "longer than it may be"),
    ] {
        let (kept, moves) = keeps_room(cx, &file, (0, len), most, Grows::Yes);
        let is_right = match kept {
            Err(WriteEnd::TooLarge) => most < ANY,
            Err(WriteEnd::NoRoom) => most == ANY,
            _ => false,
        };
        assert!(is_right, "{end}: {kept:?}");
        assert!(!moves, "{end}: a time has moved");
        assert_eq!(room.taken(), Pages(1), "{end}: what is there after a no");
        assert_eq!(file.len(&mut cx.at), first + 1, "{end}: how long it is");
    }
    let (kept, _) = keeps_room(cx, &file, (0, PAGE), 1, Grows::Yes);
    kept.expect("it's longer already");
    let (kept, _) = keeps_room(cx, &file, (0, ROOM * PAGE), ANY, Grows::No);
    kept.expect("there is room for all of it");
    assert_eq!(room.taken(), Pages(ROOM), "two blocks of it");
    assert_eq!(file.len(&mut cx.at), first + 1, "it stays as long");
    let again = keeps_room(cx, &file, (0, ROOM * PAGE), ANY, Grows::Yes);
    again.0.expect("it has all of them");
    write(cx, &file, WriteAt::Place(0), b"x").expect("its room is there");
    let end = write(cx, &file, WriteAt::End, b"x");
    assert!(matches!(end, Err(WriteEnd::NoRoom)), "a full tree: {end:?}");
    // Room behind the end goes with the next cut, also if the file stays as long.
    let (kept, _) = keeps_room(cx, &file, (0, PAGE), ANY, Grows::No);
    kept.expect("it's there");
    cut(cx, &file, first);
    assert_eq!(room.taken(), Pages(3), "what a cut leaves");
    keeps_room(cx, &file, (first, PAGE), ANY, Grows::No)
        .0
        .expect("there is room");
    cut(cx, &file, first);
    assert_eq!(room.taken(), Pages(3), "what is behind the end goes");
    drop(file);
    cx.drain();
    assert_eq!(room.taken(), Pages(0), "its room goes with it")
}
/// The tree has room for all pages, and the machine hasn't, because their lists take some too. Then the tree has all of its room back.
fn a_machine_without_room_takes_none_in_a_tree(cx: &mut Cx) {
    let Pages(all) = TreeRoom::<OneEach>::of_all();
    let room = room(cx, None);
    let file = file(cx, &room, None);
    let (kept, moves) = keeps_room(cx, &file, (0, all * PAGE), ANY, Grows::Yes);
    assert!(matches!(kept, Err(WriteEnd::NoRoom)), "{kept:?}");
    assert!(!moves, "a time has moved");
    assert_eq!(room.taken(), Pages(0), "the tree's room after a no");
    let taken = TreeRoom::<OneEach>::taken_of_all();
    assert_eq!(taken, Pages(0), "the machine's room after a no")
}
/// At the limit a write says how much is in, and the next one that there is no room. A page that is there can still be written. And there is room again
/// once something has gone.
fn a_full_tree_says_how_much_is_in(cx: &mut Cx) {
    const ROOM: usize = 3;
    let room = room(cx, Some(Pages(ROOM)));
    let [one, other] = array::from_fn(|_| file(cx, &room, None));
    let bytes = [7; (ROOM + 2) * PAGE / 4];
    let mut all = 0;
    for _ in 0..4 {
        all += match write(cx, &one, WriteAt::End, &bytes) {
            Ok(written) => written.count,
            Err(WriteEnd::NoRoom) => break,
            Err(why) => panic!("a full tree: {why:?}"),
        }
    }
    assert_eq!(all, ROOM * PAGE, "how much is in at the limit");
    for file in [&one, &other] {
        let end = write(cx, file, WriteAt::End, b"x");
        assert!(matches!(end, Err(WriteEnd::NoRoom)), "a full tree: {end:?}")
    }
    let again = write(cx, &one, WriteAt::Place(5), b"again").expect("its page is there");
    assert_eq!(again.count, 5);
    let look = |_: &mut At<'_, PagesL>, _| Err::<(), _>("it's asked");
    let never = |_: &mut At<'_, SizeL>| unreachable!("it isn't cut");
    let end = (one.cut(
        &mut cx.at.lend::<PositionL>(),
        &cx.me,
        u64::MAX,
        Until::default(),
        look,
        never,
    ))
    .expect_err("no file is so long");
    assert!(matches!(end, CutEnd::TooLarge), "so long: {end:?}");
    // Longer takes no room. The pages come when somebody writes there.
    cut(cx, &other, 100 * PAGE as u64);
    cut(cx, &one, (PAGE + 1) as u64);
    let has_room = write(cx, &other, WriteAt::Place(0), b"x");
    assert!(has_room.is_ok(), "room again after a cut: {has_room:?}");
    drop(one);
    cx.drain();
    let has_room = write(cx, &other, WriteAt::End, &[1; 2 * PAGE]);
    let count = has_room.expect("room again after a file has gone").count;
    assert_eq!(count, 2 * PAGE, "room again after a file has gone")
}

/// Two trees without a limit fill the machine together. Then there is no more room, and still memory for other things.
fn all_files_leave_some_memory(cx: &mut Cx) {
    let rooms = array::from_fn::<_, 2, _>(|_| room(cx, None));
    let files = [0, 1].map(|n| file(cx, &rooms[n], None));
    let all = TreeRoom::<OneEach>::of_all();
    let mut in_both = 0;
    for (file, share) in [(&files[0], all.0 / 2), (&files[1], all.0)] {
        let len = share * PAGE;
        let to = (WriteAt::Place(0), ANY, len);
        let written = file.write(
            &mut cx.at.lend(),
            &cx.me,
            to,
            Until::default(),
            &mut nothing,
        );
        in_both += written.expect("there is some room").count / PAGE
    }
    let free = OneEach::memory().frames.all().0 - in_both;
    // Each block of pages has a list, and that takes a place too. If only one is left, a page that needs a list doesn't get it.
    let one = all.0 / 2;
    let left = all.0 - one - one.div_ceil(BLOCK);
    let other = left / (BLOCK + 1) * BLOCK + (left % (BLOCK + 1)).saturating_sub(1);
    assert_eq!(
        in_both,
        one + other,
        "two trees without a limit take so many pages, and {free} are left"
    );
    let machine = OneEach::memory().frames.all().0;
    assert_eq!(all.0, machine - machine / 8, "the share of all files");
    for file in &files {
        let end = write(cx, file, WriteAt::End, b"x");
        assert!(matches!(end, Err(WriteEnd::NoRoom)), "full: {end:?}")
    }
    let frame = OneEach::memory().frames.take(&mut cx.at);
    assert!(frame.is_ok(), "some memory is left");
    drop((frame, files));
    cx.drain()
}

/// A file with one page in each block has as many lists as pages. So it gets half as many pages as another one, and the same is left for others.
fn a_list_takes_room_too(cx: &mut Cx) {
    let room = room(cx, None);
    let file = file(cx, &room, None);
    let all = TreeRoom::<OneEach>::of_all().0;
    let mut pages = 0;
    let end = loop {
        let to = WriteAt::Place((pages * BLOCK * PAGE) as u64);
        match write(cx, &file, to, b"x") {
            Ok(_) => pages += 1,
            Err(why) => break why,
        }
    };
    assert!(matches!(end, WriteEnd::NoRoom), "full: {end:?}");
    assert_eq!(pages, all / 2, "places for pages and lists");
    assert_eq!(room.taken(), Pages(pages), "in the tree only pages count");
    let taken = TreeRoom::<OneEach>::taken_of_all();
    assert_eq!(taken, Pages(2 * pages), "what the machine counts");
    // In a block that has its list there may be room for one page more, and then nowhere.
    let last = write(cx, &file, WriteAt::Place(PAGE as u64), b"x");
    assert_eq!(last.is_ok(), all % 2 == 1, "the last place: {last:?}");
    let frame = OneEach::memory().frames.take(&mut cx.at);
    assert!(frame.is_ok(), "some memory is left");
    drop(frame);
    cut(cx, &file, 0);
    let taken = TreeRoom::<OneEach>::taken_of_all();
    assert_eq!(taken, Pages(0), "the lists give their places back")
}

/// A write of three pages in two blocks needs several pieces of memory. Each is refused once. Whatever is in the file by then has its room, and
/// nothing else.
fn a_refusal_gives_room_back(cx: &mut Cx) {
    const FIRST: u64 = ((BLOCK - 1) * PAGE) as u64;
    const ALL: usize = 3 * PAGE;
    let tally = Tally::new(&mut cx.at).expect("room");
    let room = room(cx, None);
    let mut hoard = Array::<Counted<OneEach>, OneEach>::new();
    hoard.reserve(&mut cx.at, 1 << 15).expect("room");
    let mut refused = 0;
    loop {
        let file = file(cx, &room, Some(&tally));
        while let Ok(frame) = OneEach::memory().frames.take(&mut cx.at) {
            hoard.push(frame).ok().expect("there aren't that many")
        }
        (0..refused).for_each(|_| drop(hoard.pop()));
        cx.drain();
        let count = match write(cx, &file, WriteAt::Place(FIRST), &[5; ALL]) {
            Ok(written) => written.count,
            Err(WriteEnd::NoRoom) => 0,
            Err(why) => panic!("without memory: {why:?}"),
        };
        cx.drain();
        let pages = count / PAGE;
        let lists = pages.min(2);
        assert_eq!(file.pages(&mut cx.at), Pages(pages), "pages that are in");
        assert_eq!(room.taken(), Pages(pages), "room after a refusal");
        let taken = TreeRoom::<OneEach>::taken_of_all();
        assert_eq!(
            taken,
            Pages(pages + lists),
            "the machine's room after a refusal"
        );
        assert_eq!(
            tally.held(),
            Pages(pages + lists),
            "what its container holds"
        );
        drop(file);
        cx.drain();
        assert_eq!(
            TreeRoom::<OneEach>::taken_of_all(),
            Pages(0),
            "and after the file"
        );
        if count == ALL {
            break;
        }
        refused += 1
    }
    drop(hoard);
    cx.drain();
    // Three pages and two lists.
    assert!(refused >= 5, "only {refused} frames for all of it")
}

/// The largest length that a write may take a file to, and the largest that there is.
fn where_a_file_ends(cx: &mut Cx) {
    let room = room(cx, None);
    let file = file(cx, &room, None);
    let until = |cx: &mut Cx, to, most, len| {
        let to = (to, most, len);
        file.write(
            &mut cx.at.lend(),
            &cx.me,
            to,
            Until::default(),
            &mut nothing,
        )
    };
    let written = until(cx, WriteAt::End, 10, 100).expect("some of it");
    assert_eq!(written, Written { end: 10, count: 10 }, "up to the limit");
    let end = until(cx, WriteAt::End, 10, 1);
    assert!(matches!(end, Err(WriteEnd::TooLarge)), "behind it: {end:?}");
    let written = until(cx, WriteAt::Place(50), 10, 0).expect("nothing is never too much");
    assert_eq!(written, Written { end: 50, count: 0 }, "nothing");
    assert_eq!(file.len(&mut cx.at), 10, "nothing makes no file longer");
    let last = WriteAt::Place(ANY - 1);
    let written = until(cx, last, u64::MAX, 100).expect("one byte");
    assert_eq!(
        written,
        Written { end: ANY, count: 1 },
        "the last byte of all"
    );
    let end = until(cx, WriteAt::End, u64::MAX, 1);
    assert!(matches!(end, Err(WriteEnd::TooLarge)), "no more: {end:?}");
    let got = read(cx, &file, ANY - 1, &mut [1; 9]);
    assert_eq!(got, 1, "the last byte can be read");
    assert_eq!(
        read(cx, &file, u64::MAX, &mut [1; 9]),
        0,
        "behind all files"
    );
    assert_eq!(file.pages(&mut cx.at), Pages(2), "a hole takes no page");
    cut(cx, &file, 0);
    cut(cx, &file, ANY);
    assert_eq!(file.len(&mut cx.at), ANY, "a cut may make it just as long")
}

/// Nobody finds a file longer before the bytes are in.
fn bytes_come_before_the_length(cx: &mut Cx) {
    let room = room(cx, None);
    let file = file(cx, &room, None);
    let mut before = 0;
    for len in [10, PAGE, 3 * PAGE] {
        let to = (WriteAt::End, ANY, len);
        let written = file.write(
            &mut cx.at.lend(),
            &cx.me,
            to,
            Until::default(),
            &mut |at, _, page| {
                assert_eq!(file.len(at), before, "how long it is while they come");
                before += page.len() as u64;
                (page.len(), Ok(()))
            },
        );
        assert_eq!(written.expect("there is room").end, before)
    }
}

/// Whoever is killed in the middle of a long write goes on with no other page. What is in stays.
fn a_kill_ends_a_long_write(cx: &mut Cx) {
    const AT: usize = 3;
    let room = room(cx, None);
    let file = file(cx, &room, None);
    let mut pages = 0;
    let to = (WriteAt::End, ANY, 100 * PAGE);
    let written = file.write(
        &mut cx.at.lend(),
        &cx.me,
        to,
        Until::default(),
        &mut |at, me, page| {
            pages += 1;
            if pages == AT {
                me.word().kill(at)
            }
            (page.len(), Ok(()))
        },
    );
    assert_eq!(pages - AT, 0, "pages after a kill");
    assert_eq!(written.expect("some is in").count, AT * PAGE, "what is in")
}

/// A read of a large file gives way again and again, and a kill ends it between two pages. It says how much it has read.
fn a_long_read_gives_way_and_ends(cx: &mut Cx) {
    const AT: usize = 3;
    /// It gives way after each 64, and behind the last of these too.
    const PAGES: usize = 3 * 64;
    let room = room(cx, None);
    let file = file(cx, &room, None);
    cut(cx, &file, (PAGES * PAGE) as u64);
    let (mut pages, mut pauses) = (0, 0);
    let mut one_more = || {
        pauses += 1;
        false
    };
    let all = OneEach::during_if(Place::Pauses, &mut one_more, || {
        file.read(
            &mut cx.at.lend(),
            &cx.me,
            0,
            PAGES * PAGE,
            &mut |_, _, _| Ok(()),
        )
    });
    assert_eq!(all.expect("they are zeros"), PAGES * PAGE);
    assert_eq!(pauses, 3, "how often it gives way");
    let read = file.read(
        &mut cx.at.lend(),
        &cx.me,
        0,
        PAGES * PAGE,
        &mut |at, me, _| {
            pages += 1;
            if pages == AT {
                me.word().kill(at)
            }
            Ok(())
        },
    );
    assert_eq!(pages - AT, 0, "pages read after a kill");
    assert_eq!(read.expect("some were read"), AT * PAGE, "how much it read")
}

/// The pages of a cut keep their room until they are on their way back. Then whoever takes the room and finds no frame knows that some are coming.
fn a_cut_gives_room_back_last(cx: &mut Cx) {
    const PAGES: usize = 9;
    let room = room(cx, None);
    let file = file(cx, &room, None);
    write(cx, &file, WriteAt::End, &[1; PAGES * PAGE]).expect("there is room");
    let (mut least, mut went) = (usize::MAX, 0);
    let mut goes = || {
        least = least.min(room.taken().0);
        went += 1;
        false
    };
    // The first page stays, and so does the list. The others go one by one.
    let back = Place::Counts(Count::FrameBack);
    OneEach::during_if(back, &mut goes, || cut(cx, &file, PAGE as u64));
    assert_eq!(went, PAGES - 1, "pages that go");
    assert_eq!(least, PAGES, "room while the pages go");
    assert_eq!(room.taken(), Pages(1), "room after the cut")
}

/// A cut ends in the middle of a page in the middle of a block. More pages go from that block than go in one hold, and all of the next one.
fn a_long_cut_in_a_block_takes_all(cx: &mut Cx) {
    const PAGES: usize = 1_500;
    const STAY: usize = 700;
    let room = room(cx, None);
    let file = file(cx, &room, None);
    let to = (WriteAt::End, ANY, PAGES * PAGE);
    let written = file.write(
        &mut cx.at.lend(),
        &cx.me,
        to,
        Until::default(),
        &mut nothing,
    );
    assert_eq!(written.expect("there is room").count, PAGES * PAGE);
    cut(cx, &file, (STAY * PAGE + 1) as u64);
    let stay = Pages(STAY + 1);
    assert_eq!(file.pages(&mut cx.at), stay, "pages that a long cut leaves");
    assert_eq!(room.taken(), stay, "and their room");
    let taken = TreeRoom::<OneEach>::taken_of_all();
    assert_eq!(taken, Pages(stay.0 + 2), "with two lists")
}

/// Two CPUs have one file.
pub fn with_one_file(cx: &mut Cx, body: impl FnOnce(&mut Cx, &File)) {
    static FILE: AtomicPtr<File> = AtomicPtr::new(null_mut());
    let room = room(cx, None);
    let made = (cx.cpu.0 == 0).then(|| file(cx, &room, None));
    if let Some(made) = &made {
        FILE.store(from_ref(made).cast_mut(), Release)
    }
    cx.meet();
    // SAFETY: the first CPU keeps it until everybody has cloned it.
    let file = unsafe { FILE.load(Acquire).as_ref() }
        .expect("the first one has brought it")
        .clone();
    cx.meet();
    body(cx, &file);
    cx.meet();
    drop((file, made));
    cx.drain();
    cx.meet()
}

/// While the pages of a cut go, a write waits. So nobody makes the file longer before they have gone.
fn a_cut_keeps_the_turn(cx: &mut Cx) {
    static GOES: Meeting = Meeting::new("somebody writes while a cut goes on");
    let rounds = cx.rounds();
    with_one_file(cx, |cx, file| {
        let mut stays = (cx.cpu.0 == 0).then(|| GOES.stays(rounds));
        let mut comes = (cx.cpu.0 == 1).then(|| GOES.comes(rounds));
        for _ in 0..rounds {
            if cx.cpu.0 == 0 {
                write(cx, file, WriteAt::Place(0), &[1; 2 * PAGE]).expect("there is room");
            }
            cx.meet();
            if let Some(goes) = &mut stays {
                let back = Place::Counts(Count::FrameBack);
                OneEach::during(back, || goes.stay(), || cut(cx, file, 0))
            } else if let Some(goes) = &mut comes {
                goes.wait();
                let mut waited = false;
                let waits = || {
                    waited = true;
                    goes.come()
                };
                let end = OneEach::during(Place::HasToWait, waits, || {
                    write(cx, file, WriteAt::End, b"x")
                });
                assert!(waited, "a write goes on beside a cut");
                assert_eq!(end.expect("there is room").end, 1, "it's empty by then")
            }
            cx.meet();
            cx.round_done()
        }
    })
}

/// Whoever waits for the file's turn hears what ends the wait, and has changed nothing. The other CPU has the turn until then.
fn a_wait_for_the_turn_ends(cx: &mut Cx) {
    static HAS: Meeting = Meeting::new("a wait for the turn ends while another has it");
    const CALLED: Alert = Alert::new(3);
    let rounds = cx.rounds();
    with_one_file(cx, |cx, file| {
        let mut stays = (cx.cpu.0 == 0).then(|| HAS.stays(rounds));
        let mut comes = (cx.cpu.0 == 1).then(|| HAS.comes(rounds));
        let until = Until {
            accept: Alerts::NONE.with(CALLED),
            ..Until::default()
        };
        for round in 0..rounds {
            if let Some(has) = &mut stays {
                let to = (WriteAt::Place(0), ANY, 1);
                let written = file.write(
                    &mut cx.at.lend(),
                    &cx.me,
                    to,
                    Until::default(),
                    &mut |_, _, to| {
                        has.stay();
                        (to.len(), Ok(()))
                    },
                );
                written.expect("there is room");
            } else if let Some(has) = &mut comes {
                has.wait();
                cx.me.word().post(&mut cx.at, CALLED);
                let sleeps = || panic!("it sleeps, and was called before");
                let waits = || {
                    if round % 2 == 0 {
                        let to = (WriteAt::End, ANY, 9);
                        let end = file.write(&mut cx.at.lend(), &cx.me, to, until, &mut nothing);
                        match end {
                            Err(WriteEnd::Ended(why)) => why,
                            other => panic!("a write has no turn: {other:?}"),
                        }
                    } else {
                        let end = file.cut(
                            &mut cx.at.lend::<PositionL>(),
                            &cx.me,
                            9,
                            until,
                            |_, _| Ok::<_, ()>(()),
                            |_| (),
                        );
                        match end {
                            Err(CutEnd::Ended(why)) => why,
                            other => panic!("a cut has no turn: {other:?}"),
                        }
                    }
                };
                let end = OneEach::during(Place::FallsAsleep, sleeps, waits);
                assert!(matches!(end, Ended::Attention(_)), "{end:?}");
                assert!(cx.me.word().take_alert(CALLED), "it's still there");
                has.come()
            }
            cx.meet();
            assert_eq!(file.len(&mut cx.at), 1, "nothing else has come");
            cx.meet();
            cx.round_done()
        }
    })
}

/// The first CPU writes at the end, and is in the middle of it. The second one wants to, and waits. So the end isn't yet where it will be. Both do
/// that again and again, and in the end every line is there, each whole.
fn two_at_the_end_lose_nothing(cx: &mut Cx) {
    static BOTH: Meeting = Meeting::new("two write at the end of a file");
    const LINE: usize = 24;
    let (rounds, cpu) = (cx.rounds(), cx.cpu.0 as usize);
    with_one_file(cx, |cx, file| {
        let mut stays = (cpu == 0).then(|| BOTH.stays(rounds));
        let mut comes = (cpu == 1).then(|| BOTH.comes(rounds));
        for round in 0..rounds as usize {
            let line = [(round % 251) as u8 + 1; LINE];
            if let Some(both) = &mut stays {
                let to = (WriteAt::End, ANY, LINE);
                let mut done = 0;
                let written = file.write(
                    &mut cx.at.lend(),
                    &cx.me,
                    to,
                    Until::default(),
                    &mut |_, _, to| {
                        if done == 0 {
                            both.stay()
                        }
                        to.copy_from(&line[done..done + to.len()]);
                        done += to.len();
                        (to.len(), Ok(()))
                    },
                );
                written.expect("there is room");
            } else if let Some(both) = &mut comes {
                both.wait();
                let written = OneEach::during(Place::HasToWait, &mut || both.come(), || {
                    write(cx, file, WriteAt::End, &line)
                });
                let end = written.expect("there is room").end;
                let want = ((round + 1) * 2 * LINE) as u64;
                assert_eq!(end, want, "the second one goes behind the first")
            }
            cx.meet();
            cx.round_done()
        }
        if cpu == 0 {
            for round in 0..rounds as usize {
                let mut lines = [0; 2 * LINE];
                let got = read(cx, file, (round * 2 * LINE) as u64, &mut lines);
                assert_eq!(got, 2 * LINE, "how many lines there are");
                same(&lines, &[(round % 251) as u8 + 1; 2 * LINE])
            }
        }
    })
}

/// Two threads write lines with one descriptor: each has its position from before the file's turn until after it. So every line is there, and the
/// position ends behind the last one.
fn two_write_with_one_position(cx: &mut Cx) {
    static BOTH: Meeting = Meeting::new("two write with one position");
    type Position = Mutex<u64, PositionL, OneEach>;
    static POSITION: AtomicPtr<Position> = AtomicPtr::new(null_mut());
    const LINE: usize = 24;
    let (rounds, cpu) = (cx.rounds(), cx.cpu.0 as usize);
    let mine = Mutex::new(0);
    if cpu == 0 {
        POSITION.store(from_ref(&mine).cast_mut(), Release)
    }
    with_one_file(cx, |cx, file| {
        // SAFETY: the first CPU has brought it before both met, and keeps it until they have met for the last time.
        let position = unsafe { POSITION.load(Acquire).as_ref() };
        let position = position.expect("the first one has brought it");
        let mut stays = (cpu == 0).then(|| BOTH.stays(rounds));
        let mut comes = (cpu == 1).then(|| BOTH.comes(rounds));
        for round in 0..rounds as usize {
            let line = [(2 * round + cpu) as u8 | 1 << 7; LINE];
            let mut writes = |place: &mut u64, at: &mut At<'_, PositionL>| {
                let to = (WriteAt::Place(*place), ANY, LINE);
                let mut done = 0;
                let from =
                    &mut |_: &mut At<'_, StreamL>, _: &Current<'_, OneEach>, to: &Racy<'_>| {
                        if let (0, Some(both)) = (done, &mut stays) {
                            both.stay()
                        }
                        to.copy_from(&line[done..done + to.len()]);
                        done += to.len();
                        (to.len(), Ok(()))
                    };
                let written = file.write(at, &cx.me, to, Until::default(), from);
                *place = written.expect("there is room").end;
                *place
            };
            let until = Until::default();
            let place = if let Some(both) = &mut comes {
                both.wait();
                OneEach::during(Place::HasToWait, &mut || both.come(), || {
                    position.with(&mut cx.at, &cx.me, until, &mut writes)
                })
            } else {
                position.with(&mut cx.at, &cx.me, until, &mut writes)
            };
            let want = ((2 * round + cpu + 1) * LINE) as u64;
            assert_eq!(
                place.expect("nobody is killed"),
                want,
                "a line goes behind the one before"
            );
            cx.meet();
            cx.round_done()
        }
        if cpu == 0 {
            for nr in 0..2 * rounds as usize {
                let mut line = [0; LINE];
                let got = read(cx, file, (nr * LINE) as u64, &mut line);
                assert_eq!(got, LINE, "how many lines there are");
                same(&line, &[nr as u8 | 1 << 7; LINE])
            }
        }
    })
}

/// A file gets its bytes from another one's read, in its own turn. And from its own: a read takes no turn, so it finds what this very write has
/// brought a page before.
fn a_file_is_written_from_a_file(cx: &mut Cx) {
    const PART: usize = 300;
    const LEN: usize = 29 * PART;
    let part = |nr: usize| array::from_fn::<u8, PART, _>(|n| ((nr % 29 * PART + n) % 251) as u8);
    let room = room(cx, None);
    let (from, to) = (file(cx, &room, None), file(cx, &room, None));
    for nr in 0..29 {
        write(cx, &from, WriteAt::End, &part(nr)).expect("there is room");
    }
    let mut copies = |from: &File, to: &File, len: usize| {
        let mut place = 0;
        let to_write = (WriteAt::End, ANY, len);
        let until = Until::default();
        let gives = &mut |at: &mut At<'_, StreamL>, me: &Current<'_, OneEach>, to: &Racy<'_>| {
            let mut done = 0;
            let read = from.read(at, me, place, to.len(), &mut |_, _, piece| {
                let (to, len) = match &piece {
                    Piece::Bytes(bytes) => (to.part(done, bytes.len()), bytes.len()),
                    Piece::Zeros(zeros) => (to.part(done, zeros.len()), zeros.len()),
                };
                let to = to.expect("a read gives no more than somebody wants");
                match piece {
                    Piece::Bytes(bytes) => bytes.move_to(&to),
                    Piece::Zeros(zeros) => to.copy_from(zeros),
                }
                done += len;
                Ok(())
            });
            place += done as u64;
            (done, read.map(drop))
        };
        let written = to.write(&mut cx.at.lend(), &cx.me, to_write, until, gives);
        written.expect("there is room").count
    };
    // More than there is: then the source's end ends it.
    assert_eq!(copies(&from, &to, 3 * LEN), LEN, "how much a copy has");
    // Its own end comes no nearer, so what was wanted ends it.
    assert_eq!(
        copies(&to, &to, 3 * LEN),
        3 * LEN,
        "a file grows by its own bytes"
    );
    for nr in 0..4 * 29 {
        let mut there = [0; PART];
        let got = read(cx, &to, (nr * PART) as u64, &mut there);
        assert_eq!(got, PART, "how long four copies are");
        same(&there, &part(nr))
    }
}
