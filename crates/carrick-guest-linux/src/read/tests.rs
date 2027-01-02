//! Whole programs on the fake CPU that read a file of an image.
extern crate std;

use crate::{
    calls::{
        ANSWERS, DATA, ENDED, F_SETFL, PAGE, Texts, boot_on, call, far, file_with, forks, maps, no,
        program, runs_in, with_handler,
    },
    exec::tests::{KILLED, both_are_at, killed_at},
    mounting::tests::{at, image},
    names::tests::{each_says, each_says_where},
};
use carrick_ladder::{
    alone::alone,
    fake_cpu::Step,
    hosted::{
        DONE, File, ROOM, Slow, launch_in, launch_linux_in, linux_files, linux_path,
        only_one_is_at, stop,
    },
};
use carrick_linux::{About, Contents, Image, Packer, TreePath};
use carrick_linux_abi::{
    Errno, Features, Gid, Iovec, LINUX, Mode, MountAt, Programs, Uid, Word, x86_64::*,
};
use carrick_wire::{Count, Cursor, News, Request, WallTime, bytes_of};
use core::{iter, mem};
use std::vec::Vec;

const F_GETFD: u32 = 1;
const F_GETFL: u32 = 3;
const O_LARGEFILE: u32 = 0o100_000;
const O_PATH: u32 = 0o10_000_000;
const SET: u32 = 0;
const CUR: u32 = 1;
const END: u32 = 2;
const NEXT_DATA: u32 = 3;
const NEXT_HOLE: u32 = 4;

/// One folder, a link to it, and one file in which each word says how many are before it.
pub(crate) fn numbers(words: usize) -> Packer<'static> {
    let mut packer = Packer::new();
    let about = About {
        user: Uid(0),
        group: Gid(0),
        mode: Mode(0o644),
        modified: WallTime(0),
    };
    let path = |path| TreePath::new(path).expect("a path");
    let mut bytes = Vec::with_capacity(words * 8);
    for n in 0..words as u64 {
        bytes.extend(bytes_of(&n))
    }
    packer.folder(&path("/folder"), about).expect("it's new");
    let link = packer.link(&path("/to_folder"), about, b"folder");
    link.expect("it's new");
    let bytes = Contents::Here(bytes);
    packer
        .file(&path("/numbers"), about, bytes)
        .expect("so is that");
    packer
}
/// The words of what a program has written.
pub(crate) fn words(out: &[u8]) -> Vec<u64> {
    assert_eq!(out.len() % 8, 0, "whole words");
    let mut out = Cursor::new(out);
    iter::from_fn(|| out.take()).collect()
}
/// Files begin with 3: 0 to 2 are the null device, the output and the null device.
const FILE: u32 = 3;

/// The child ends before its parent reads.
#[test]
fn the_child_reads_on() {
    alone("read::tests::the_child_reads_on", || {
        let mut texts = Texts::default();
        let path = texts.at("/numbers");
        let to = DATA + 1024;
        let two_words = |fd| [call(SYS_READ, [fd, to, 16]), call(SYS_WRITE, [1, to, 16])];
        let open = [call(SYS_OPEN, [path, 0])];
        let parent = [
            &[call(SYS_WAIT4, [u32::MAX, 0, 0, 0])],
            &two_words(FILE)[..],
            &open,
            &two_words(FILE + 1),
            &[call(SYS_DUP, [FILE])],
            &two_words(FILE + 2),
        ];
        let both = forks(&two_words(FILE), &parent.concat());
        let steps = [&open, &two_words(FILE)[..], &both].concat();
        let mut host = boot_on(2);
        let image = numbers(512);
        let (out, answers) = runs_in(&mut host, image, 1, &program(&steps, &texts.0));
        let [first, child, parent, another, dup] = [[0, 1], [2, 3], [4, 5], [0, 1], [6, 7]];
        let want = [first, child, parent, another, dup].concat();
        assert_eq!(
            words(&out),
            want,
            "the child goes on, and then the parent: {answers:?}"
        );
        stop(host)
    })
}

/// Both have claimed their stretch before either copies a byte: they are held where their buffers begin.
#[test]
fn two_processes_share_a_position() {
    const LEN: u32 = 3 << 20;
    const TIMES: usize = 3;
    const WORDS: u64 = LEN as u64 / 8;
    alone("read::tests::two_processes_share_a_position", || {
        let mut texts = Texts::default();
        let path = texts.at("/numbers");
        let to = DATA + PAGE as u32;
        texts.0.resize(1024, 0);
        let word = |at: u32| Iovec {
            base: Word::from(u64::from(at)),
            len: Word::from(8),
        };
        texts.0.extend(bytes_of(&[word(to), word(to + LEN - 8)]));
        let read = [
            call(SYS_READ, [FILE, to, LEN]),
            call(SYS_WRITEV, [1, DATA + 1024, 2]),
        ];
        let steps = [
            &[call(SYS_OPEN, [path, 0]), call(SYS_FORK, [])],
            &read.repeat(TIMES)[..],
            // The first program takes its children with it when it ends.
            &[call(SYS_WAIT4, [u32::MAX, 0, 0, 0])],
        ];
        let program = file_with(&steps.concat(), &texts.0, PAGE + LEN as usize);
        let program = linux_files(Features::default(), &[File::unnamed(&program)]);
        let mut host = boot_on(2);
        let image = numbers(2 * TIMES * WORDS as usize);
        host.hold(to.into());
        let mut slow = Slow::new(ROOM);
        launch_linux_in(&mut host, image, 1, [0, 1, 0], &program);
        slow.serve(&mut host, |_, _| ());
        both_are_at(&host, [to, to]);
        host.let_go(to.into());
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.news.last(), Some(&(1, ENDED)));
        let (reads, rest) = slow.closed[0].as_chunks::<16>();
        assert!(rest.is_empty(), "two words for each read");
        let mut begins = Vec::new();
        for read in reads {
            let ends = words(read);
            assert_eq!(ends[1], ends[0] + WORDS - 1, "a read comes from one place");
            begins.push(ends[0])
        }
        begins.sort();
        let want: Vec<_> = (0..2 * TIMES as u64).map(|n| n * WORDS).collect();
        assert_eq!(begins, want, "each byte is read once");
        stop(host)
    })
}

/// The buffer's last 96 bytes are the last that the program has.
#[test]
fn a_hole_sets_the_position_back() {
    alone("read::tests::a_hole_sets_the_position_back", || {
        let mut texts = Texts::default();
        let path = texts.at("/numbers");
        let end = DATA + 2 * PAGE as u32;
        let (to, child) = (end - 96, DATA + 1024);
        let open = call(SYS_OPEN, [path, 0]);
        let into_the_hole = call(SYS_READ, [FILE, to, 1000]);
        let place = call(SYS_LSEEK, [FILE, 0, CUR]);
        let program = |steps: &[Step]| {
            let program = file_with(steps, &texts.0, 2 * PAGE);
            linux_files(Features::default(), &[File::unnamed(&program)])
        };
        let mut host = boot_on(2);
        let image = || numbers(1024);

        let all_of_it = call(SYS_READ, [FILE, end, 10]);
        let readv = call(SYS_READV, [FILE, DATA + 2048, 2]);
        let steps = [open, into_the_hole, place, all_of_it, place, readv, place];
        let (_, answers) = runs_in(&mut host, image(), 1, &program(&steps));
        let fault = no(Errno::EFAULT);
        assert_eq!(
            answers[..5],
            [3, 96, 96, fault, 96],
            "it goes on at the hole"
        );
        // That list is all zeros, so it asks for nothing.
        assert_eq!(answers[5..], [0, 96]);

        let moves = [Step::Load(child.into()), call(SYS_LSEEK, [FILE, 5000, SET])];
        let steps = [&[open][..], &forks(&moves, &[into_the_hole, place])].concat();
        host.hold(child.into());
        host.hold(to.into());
        let mut slow = Slow::new(ROOM);
        launch_linux_in(&mut host, image(), 2, [0; 3], &program(&steps));
        slow.serve(&mut host, |_, _| ());
        both_are_at(&host, [child, to]);
        host.let_go(child.into());
        slow.serve(&mut host, |_, _| ());
        host.let_go(to.into());
        slow.serve(&mut host, |_, _| ());
        let answers = mem::take(&mut *ANSWERS.lock().unwrap());
        assert!(
            answers.ends_with(&[5000, 96, 5000]),
            "somebody else has moved it: {answers:?}"
        );
        stop(host)
    })
}

/// A read of 1,000 bytes stands before a hole, and 96 of them fit. Meanwhile the other process makes this call at the same open file. Returns its answer,
/// what the read says, and where the position is in the end.
fn beside_a_hole(nr: u32, [second, third]: [u32; 2]) -> Vec<i64> {
    let mut texts = Texts::default();
    let path = texts.at("/numbers");
    let (to, child) = (DATA + 2 * PAGE as u32 - 96, DATA + 1024);
    let open = call(SYS_OPEN, [path, 0]);
    let into_the_hole = call(SYS_READ, [FILE, to, 1000]);
    let place = call(SYS_LSEEK, [FILE, 0, CUR]);
    let its = [Step::Load(child.into()), call(nr, [FILE, second, third])];
    let steps = [&[open][..], &forks(&its, &[into_the_hole, place])].concat();
    let program = file_with(&steps, &texts.0, 2 * PAGE);
    let program = linux_files(Features::default(), &[File::unnamed(&program)]);
    let mut host = boot_on(2);
    host.hold(child.into());
    host.hold(to.into());
    let mut slow = Slow::new(ROOM);
    launch_linux_in(&mut host, numbers(1024), 2, [0; 3], &program);
    slow.serve(&mut host, |_, _| ());
    both_are_at(&host, [child, to]);
    host.let_go(child.into());
    slow.serve(&mut host, |_, _| ());
    host.let_go(to.into());
    slow.serve(&mut host, |_, _| ());
    let mut answers = mem::take(&mut *ANSWERS.lock().unwrap());
    stop(host);
    answers.split_off(answers.len() - 3)
}
/// The other process seeks to the very place where the read would have ended. That came last, so it stays.
#[test]
fn a_position_that_was_set_twice_to_the_same_place() {
    let name = "read::tests::a_position_that_was_set_twice_to_the_same_place";
    alone(name, || {
        let answers = beside_a_hole(SYS_LSEEK, [1000, SET]);
        assert_eq!(answers, [1000, 96, 1000], "a seek that came later is lost")
    })
}
/// The other process only asks where it is. Then the rest is there for the next read.
#[test]
fn whoever_only_asks_sets_no_position() {
    let name = "read::tests::whoever_only_asks_sets_no_position";
    alone(name, || {
        let answers = beside_a_hole(SYS_LSEEK, [0, CUR]);
        assert_eq!(answers, [1000, 96, 96], "nobody has moved it")
    })
}
/// The same with one that reads, and wants nothing.
#[test]
fn whoever_reads_nothing_sets_no_position() {
    let name = "read::tests::whoever_reads_nothing_sets_no_position";
    alone(name, || {
        let answers = beside_a_hole(SYS_READ, [DATA, 0]);
        assert_eq!(answers, [0, 96, 96], "nobody has moved it")
    })
}

/// The same with one that reads to where there is no memory. It took its bytes, and gives all of them back.
#[test]
fn whoever_gets_efault_sets_no_position() {
    let name = "read::tests::whoever_gets_efault_sets_no_position";
    alone(name, || {
        let answers = beside_a_hole(SYS_READ, [1, 10]);
        assert_eq!(answers, [-14, 96, 96], "nobody has moved it")
    })
}

/// The same, but there is a whole stretch before the hole, and 96 bytes of the next one.
#[test]
fn a_hole_behind_the_first_stretch() {
    const LEN: u32 = 1 << 20;
    const FITS: i64 = LEN as i64 + 96;
    alone("read::tests::a_hole_behind_the_first_stretch", || {
        let mut texts = Texts::default();
        let path = texts.at("/numbers");
        let to = DATA + 2 * PAGE as u32 - 96;
        let steps = [
            call(SYS_OPEN, [path, 0]),
            call(SYS_READ, [FILE, to, 2 * LEN]),
            call(SYS_LSEEK, [FILE, 0, CUR]),
            call(SYS_PREAD64, [FILE, to, 2 * LEN, 0]),
        ];
        let program = file_with(&steps, &texts.0, LEN as usize + 2 * PAGE);
        let program = linux_files(Features::default(), &[File::unnamed(&program)]);
        let mut host = boot_on(1);
        let image = numbers(3 * LEN as usize / 8);
        let (_, answers) = runs_in(&mut host, image, 1, &program);
        let want = [FILE.into(), FITS, FITS, FITS];
        assert_eq!(answers, want, "what fitted into both stretches counts");
        stop(host)
    })
}

/// It reads 8 MiB. There is one CPU, so nobody hears of the kill unless the read gives way.
#[test]
fn a_long_read_is_killed() {
    const LEN: u32 = 8 << 20;
    alone("read::tests::a_long_read_is_killed", || {
        let mut texts = Texts::default();
        let path = texts.at("/numbers");
        let to = DATA + PAGE as u32;
        let steps = [call(SYS_OPEN, [path, 0]), call(SYS_READ, [FILE, to, LEN])];
        let program = file_with(&steps, &texts.0, PAGE + LEN as usize);
        let program = linux_files(Features::default(), &[File::unnamed(&program)]);
        let mut host = boot_on(1);
        let image = numbers(LEN as usize / 8);
        let soon = to + (2 << 20);
        let news = killed_at(&mut host, image, 1, &program, &[to], soon, "reading");
        assert_eq!(news, [News::Loaded, News::Ended(KILLED)]);
        stop(host)
    })
}

/// The child reads, and its parent sends it SIGQUIT. Their container goes on, so only the signal ends the read. SIGKILL wouldn't do
/// here: it ends the process at once, and whoever breathes hears of that anyway. This one waits until the thread takes it.
#[test]
fn a_signal_ends_a_long_read() {
    const LEN: u32 = 8 << 20;
    const CHILD: u32 = 2;
    const SIGQUIT: u32 = 3;
    alone("read::tests::a_signal_ends_a_long_read", || {
        let mut texts = Texts::default();
        let path = texts.at("/numbers");
        let (parent, status) = (DATA + 1024, DATA + 2048);
        let to = DATA + PAGE as u32;
        let kills = [
            Step::Load(parent.into()),
            call(SYS_KILL, [CHILD, SIGQUIT]),
            call(SYS_WAIT4, [CHILD, status, 0, 0]),
            call(SYS_LSEEK, [FILE, 0, CUR]),
            call(SYS_WRITE, [1, status, 8]),
        ];
        let both = forks(&[call(SYS_READ, [FILE, to, LEN])], &kills);
        let steps = [&[call(SYS_OPEN, [path, 0])], &both[..]].concat();
        let program = file_with(&steps, &texts.0, PAGE + LEN as usize);
        let program = linux_files(Features::default(), &[File::unnamed(&program)]);
        let mut host = boot_on(2);
        let image = numbers(LEN as usize / 8);
        let soon = to + (2 << 20);
        for place in [parent, to, soon] {
            host.hold(place.into())
        }
        let mut slow = Slow::new(ROOM);
        launch_linux_in(&mut host, image, 1, [0, 1, 0], &program);
        slow.serve(&mut host, |_, _| ());
        both_are_at(&host, [parent, to]);
        host.let_go(parent.into());
        slow.serve(&mut host, |_, _| ());
        host.let_go(to.into());
        slow.serve(&mut host, |_, _| ());
        assert_eq!(host.held(), [], "it goes on and on");
        assert_eq!(slow.news.last(), Some(&(1, ENDED)));
        assert_eq!(words(&slow.closed[0]), [u64::from(SIGQUIT)], "its status");
        let answers = mem::take(&mut *ANSWERS.lock().unwrap());
        assert!(
            answers.ends_with(&[CHILD.into(), 1 << 20, 8]),
            "the next one begins where it stopped: {answers:?}"
        );
        stop(host)
    })
}

/// A caught signal arrives while a child is halfway through an 8 MiB regular-file read.
/// `signal::breathe` leaves the caught signal pending so the full read completes (never `EINTR`)
/// and the handler runs on the way out.
#[test]
fn a_handler_keeps_a_long_read_whole() {
    const LEN: u32 = 8 << 20;
    const CHILD: u32 = 2;
    const SIGUSR1: u32 = 10;
    alone("read::tests::a_handler_keeps_a_long_read_whole", || {
        let mut texts = Texts::default();
        let path = texts.at("/numbers");
        let (action_at, handled_at, parent, status) =
            (DATA + 512, DATA + 600, DATA + 1024, DATA + 2048);
        let to = DATA + PAGE as u32;
        let child = [
            call(SYS_READ, [FILE, to, LEN]),
            call(SYS_WRITE, [1, handled_at, 8]),
        ];
        let kills = [
            Step::Load(parent.into()),
            call(SYS_KILL, [CHILD, SIGUSR1]),
            call(SYS_WAIT4, [CHILD, status, 0, 0]),
            call(SYS_LSEEK, [FILE, 0, CUR]),
            call(SYS_WRITE, [1, status, 4]),
        ];
        let body = [&[call(SYS_OPEN, [path, 0])], &forks(&child, &kills)[..]].concat();
        let steps = with_handler(SIGUSR1, action_at, handled_at, &body);
        let program = file_with(&steps, &texts.0, PAGE + LEN as usize);
        let program = linux_files(Features::default(), &[File::unnamed(&program)]);
        let mut host = boot_on(2);
        let image = numbers(LEN as usize / 8);
        let soon = to + (2 << 20);
        for place in [parent, to, soon] {
            host.hold(place.into())
        }
        let mut slow = Slow::new(ROOM);
        launch_linux_in(&mut host, image, 1, [0, 1, 0], &program);
        slow.serve(&mut host, |_, _| ());
        both_are_at(&host, [parent, to]);
        host.let_go(parent.into());
        slow.serve(&mut host, |_, _| ());
        host.let_go(to.into());
        slow.serve(&mut host, |_, _| ());
        only_one_is_at(&host, soon.into());
        host.let_go(soon.into());
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.news.last(), Some(&(1, ENDED)));
        let out: Vec<u8> = slow.closed.iter().flatten().copied().collect();
        assert_eq!(out, [bytes_of(&1u64), bytes_of(&0u32)].concat());
        let answers = mem::take(&mut *ANSWERS.lock().unwrap());
        assert!(
            !answers.contains(&no(Errno::EINTR)),
            "read on regular file must not answer EINTR: {answers:?}"
        );
        assert!(
            answers.ends_with(&[CHILD.into(), i64::from(LEN), 4]),
            "file position advanced through the whole 8 MiB read: {answers:?}"
        );
        stop(host)
    })
}

/// The last place is 2^63 - 1, and what would go behind it is EINVAL, also for a folder. That is what Linux 7.0.14 (x86-64) said.
/// A number here has 47 bits at most, so it takes many seeks to get there.
#[test]
fn a_read_never_goes_behind_the_last_place() {
    const SEEKS: u64 = 1 << 16;
    const STEP: u64 = (1 << 47) - 1;
    /// Nine bytes before the last place.
    const FAR: u64 = i64::MAX as u64 - 9;
    const REST: u32 = (FAR - SEEKS * STEP) as u32;
    alone(
        "read::tests::a_read_never_goes_behind_the_last_place",
        || {
            let mut texts = Texts::default();
            let to = DATA + 1024;
            let there = |path, fd: u32, up_to_the_end| {
                let read = |len| call(SYS_READ, [fd, to, len]);
                let here = call(SYS_LSEEK, [fd, 0, CUR]);
                let first = [
                    call(SYS_OPEN, [path, 0]),
                    far(SYS_LSEEK, fd.into(), STEP, [CUR, 0]),
                    Step::Repeat {
                        back: 1,
                        times: SEEKS - 1,
                    },
                ];
                // Two pieces of 0 bytes. Nobody writes there.
                let nothing = call(SYS_READV, [fd, DATA + 2048, 2]);
                let then = [
                    ("far away", call(SYS_LSEEK, [fd, REST, CUR]), FAR as i64),
                    ("up to the last place", read(9), up_to_the_end),
                    ("behind the last place", read(10), no(Errno::EINVAL)),
                    ("no bytes from there", nothing, 0),
                    ("it's still there", here, FAR as i64),
                ];
                (first, then)
            };
            let folder = there(texts.at("/folder"), FILE, no(Errno::EISDIR));
            let file = there(texts.at("/numbers"), FILE + 1, 0);
            let both = [folder, file];
            let steps =
                both.map(|(first, then)| [&first[..], &then.map(|(_, step, _)| step)].concat());
            let mut host = boot_on(1);
            let image = numbers(64);
            let program = program(&steps.concat(), &texts.0);
            let (_, answers) = runs_in(&mut host, image, 1, &program);
            let (of_each, rest) = answers.as_chunks::<{ 1 + SEEKS as usize + 5 }>();
            assert_eq!((of_each.len(), rest.len()), (2, 0));
            for (which, ((_, then), answers)) in both.iter().zip(of_each).enumerate() {
                let last = &answers[1 + SEEKS as usize..];
                for ((what, _, want), answer) in then.iter().zip(last) {
                    assert_eq!(answer, want, "{what}, {which}")
                }
            }
            stop(host)
        },
    )
}

/// Each call, and what Linux 7.0.14 (x86-64) said to it. #4846 has the programs that asked.
#[test]
fn a_seek_says_where_it_goes() {
    const WORDS: usize = 1536;
    const SIZE: u32 = WORDS as u32 * 8;
    alone("read::tests::a_seek_says_where_it_goes", || {
        let mut texts = Texts::default();
        let (numbers_path, folder) = (texts.at("/numbers"), texts.at("/folder"));
        let to = DATA + 1024;
        let (seek, read) = (
            |fd, by, whence| call(SYS_LSEEK, [fd, by, whence]),
            |fd, len| call(SYS_READ, [fd, to, len]),
        );
        // Two pieces of 0 bytes. Nobody writes there.
        let readv = |fd, pieces| call(SYS_READV, [fd, DATA + 2048, pieces]);
        let pread = |fd, len, from| call(SYS_PREAD64, [fd, to, len, from]);
        let fcntl = |fd, command, to| call(SYS_FCNTL, [fd, command, to]);
        let [bad, is_folder, pipe] = [Errno::EBADF, Errno::EISDIR, Errno::ESPIPE].map(no);
        let (invalid, nothing) = (no(Errno::EINVAL), no(Errno::ENXIO));
        const FOLDER: u32 = FILE + 1;
        const PLACE: u32 = FILE + 2;
        let size = i64::from(SIZE);
        let all = [
            ("a file", call(SYS_OPEN, [numbers_path, 0]), FILE.into()),
            ("from the start", seek(FILE, 100, SET), 100),
            ("from here", seek(FILE, 50, CUR), 150),
            ("behind the end", seek(FILE, 10, END), size + 10),
            ("nothing is there", read(FILE, 8), 0),
            ("data", seek(FILE, SIZE - 8, NEXT_DATA), size - 8),
            ("the last word", read(FILE, 100), 8),
            ("a hole", seek(FILE, 5, NEXT_HOLE), size),
            ("no data", seek(FILE, SIZE, NEXT_DATA), nothing),
            ("no hole", seek(FILE, SIZE, NEXT_HOLE), nothing),
            ("nobody knows that", seek(FILE, 0, 5), invalid),
            ("a mistake leaves it", seek(FILE, 0, CUR), size),
            ("elsewhere", pread(FILE, 16, 24), 16),
            ("pread leaves it", seek(FILE, 0, CUR), size),
            ("written", call(SYS_WRITE, [1, to, 16]), 16),
            ("its flags", fcntl(FILE, F_GETFL, 0), O_LARGEFILE.into()),
            ("a folder", call(SYS_OPEN, [folder, 0]), FOLDER.into()),
            ("a folder's place", seek(FOLDER, 5, SET), 5),
            ("a folder's end", seek(FOLDER, 0, END), invalid),
            ("a folder's data", seek(FOLDER, 0, NEXT_DATA), invalid),
            ("a folder is no file", read(FOLDER, 0), is_folder),
            ("nor here", pread(FOLDER, 8, 0), is_folder),
            ("a pipe", seek(1, 0, SET), pipe),
            ("first the whence", seek(1, 0, 9), invalid),
            ("a pipe has no places", pread(1, 8, 0), pipe),
            ("the null device", seek(0, 7, SET), 0),
            ("it's empty", pread(0, 8, 7), 0),
            (
                "a place",
                call(SYS_OPEN, [numbers_path, O_PATH]),
                PLACE.into(),
            ),
            ("no seek", seek(PLACE, 0, SET), bad),
            ("no read", read(PLACE, 8), bad),
            ("no pread", pread(PLACE, 8, 0), bad),
            ("no write", call(SYS_WRITE, [PLACE, to, 8]), bad),
            ("a place's flags", fcntl(PLACE, F_GETFL, 0), O_PATH.into()),
            ("they stay", fcntl(PLACE, F_SETFL, 0), bad),
            ("nobody has that", fcntl(PLACE, 99, 0), bad),
            ("the number's own", fcntl(PLACE, F_GETFD, 0), 0),
            (
                "a file can't be written",
                call(SYS_WRITE, [FILE, to, 8]),
                bad,
            ),
            ("no pieces of a folder", readv(FOLDER, 0), 0),
            ("empty pieces of a folder", readv(FOLDER, 2), 0),
            ("empty pieces of a place", readv(PLACE, 2), bad),
        ];
        let steps = all.map(|(_, step, _)| step);
        let mut host = boot_on(1);
        let image = numbers(WORDS);
        let (out, answers) = runs_in(&mut host, image, 1, &program(&steps, &texts.0));
        for ((what, _, want), answer) in all.iter().zip(&answers) {
            assert_eq!(answer, want, "{what}")
        }
        assert_eq!(answers.len(), all.len());
        assert_eq!(words(&out), [3, 4], "what pread has read");
        stop(host)
    })
}

/// An open file never caches its attributes or size from `open`: `fstat`, `read`, `pread64`,
/// `lseek(SEEK_END)`, and `ioctl(FIONREAD)` each ask `carrick-files::Node::attr` anew.
#[cfg(carrick_planted)]
#[test]
fn an_open_file_asks_its_attributes_each_time() {
    use carrick_files::later::{Op, count};
    const FIONREAD: u32 = 0x541b;
    alone(
        "read::tests::an_open_file_asks_its_attributes_each_time",
        || {
            let mut texts = Texts::default();
            let path = texts.at("/numbers");
            let buf = DATA + 1024;
            let gates: [u32; 6] = core::array::from_fn(|i| DATA + 2048 + (i as u32) * 8);
            let steps = [
                call(SYS_OPEN, [path, 0]),
                Step::Load(gates[0].into()),
                call(SYS_FSTAT, [FILE, buf]),
                Step::Load(gates[1].into()),
                call(SYS_READ, [FILE, buf, 16]),
                Step::Load(gates[2].into()),
                call(SYS_PREAD64, [FILE, buf, 16, 0]),
                Step::Load(gates[3].into()),
                call(SYS_LSEEK, [FILE, 0, END]),
                Step::Load(gates[4].into()),
                call(SYS_IOCTL, [FILE, FIONREAD, buf]),
                Step::Load(gates[5].into()),
            ];
            let mut host = boot_on(1);
            for gate in gates {
                host.hold(gate.into());
            }
            let mut slow = Slow::new(ROOM);
            launch_linux_in(
                &mut host,
                numbers(64),
                1,
                [0, 1, 0],
                &program(&steps, &texts.0),
            );
            slow.serve(&mut host, |_, _| ());
            assert_eq!(host.held().len(), 1, "stopped after open");
            let calls = [
                "fstat",
                "read",
                "pread64",
                "lseek(SEEK_END)",
                "ioctl(FIONREAD)",
            ];
            for (i, name) in calls.iter().enumerate() {
                let before = count(Op::Attr);
                host.let_go(gates[i].into());
                slow.serve(&mut host, |_, _| ());
                assert_eq!(host.held().len(), 1, "stopped after {name}");
                let after = count(Op::Attr);
                assert!(
                    after > before,
                    "{name} asks the file's attributes each time (before={before}, after={after})"
                );
            }
            host.let_go(gates[5].into());
            slow.serve(&mut host, |_, _| ());
            assert_eq!(slow.news.last(), Some(&(1, ENDED)));
            let answers = mem::take(&mut *ANSWERS.lock().expect("nobody panicked"));
            assert_eq!(answers, [FILE.into(), 0, 16, 16, 64 * 8, 0]);
            stop(host)
        },
    )
}

/// Two programs in two containers on one mapped image meet right before touching the same page of
/// `/numbers` for the first time. Both first reads share the image frame with zero copies; a private
/// write in the first container copies only once and leaves the second container's view unchanged.
#[test]
fn two_containers_touch_one_image_page_together() {
    const PROT_READ: u32 = 1;
    const PROT_WRITE: u32 = 2;
    const MAP_PRIVATE: u32 = 2;
    const MAP_FIXED: u32 = 0x10;
    const FREE: u32 = 0x1000_0000;
    const AFTER_READ: u32 = DATA + 1024;
    const WRITTEN: u64 = 0xaa;
    alone(
        "read::tests::two_containers_touch_one_image_page_together",
        || {
            let mut texts = Texts::default();
            // Both sleep here until both are loaded.
            let waits = call(SYS_READ, [0, DATA + 2048, 1]);
            let path = texts.at("/numbers");
            let first_steps = [
                waits,
                call(SYS_OPEN, [path, 0]),
                maps(
                    FREE,
                    PAGE as u32,
                    PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_FIXED,
                    FILE,
                    0,
                ),
                Step::Load(FREE.into()),
                Step::Load(AFTER_READ.into()),
                Step::Store(FREE.into(), WRITTEN),
                call(SYS_WRITE, [1, FREE, 16]),
            ];
            let second_steps = [
                waits,
                call(SYS_OPEN, [path, 0]),
                maps(
                    FREE,
                    PAGE as u32,
                    PROT_READ,
                    MAP_PRIVATE | MAP_FIXED,
                    FILE,
                    0,
                ),
                Step::Load(FREE.into()),
                Step::Load(AFTER_READ.into()),
                call(SYS_WRITE, [1, FREE, 16]),
            ];
            let first_elf = file_with(&first_steps, &texts.0, 2 * PAGE);
            let second_elf = file_with(&second_steps, &texts.0, 2 * PAGE);
            let mut packer = numbers(512);
            let exec = About {
                user: Uid(0),
                group: Gid(0),
                mode: Mode(0o755),
                modified: WallTime(0),
            };
            packer
                .file(
                    &TreePath::new("/first").expect("a path"),
                    exec,
                    Contents::Here(first_elf),
                )
                .expect("it's new");
            packer
                .file(
                    &TreePath::new("/second").expect("a path"),
                    exec,
                    Contents::Here(second_elf),
                )
                .expect("it's new");
            let image = Image::of(packer).expect("room for image");
            let mut host = boot_on(2);
            let there = host.map_image(image.file());
            let mut slow = Slow::new(ROOM);
            launch_in(
                &mut host,
                LINUX,
                Some(&there),
                1,
                [3, 1, 0],
                &linux_path(c"/first").payload,
            );
            launch_in(
                &mut host,
                LINUX,
                Some(&there),
                2,
                [4, 2, 0],
                &linux_path(c"/second").payload,
            );
            let both = slow.keep(&mut host, |_, asked| matches!(asked, Request::Recv { .. }));
            assert_eq!(both.len(), 2, "both wait for their input");
            host.hold(FREE.into());
            host.hold(AFTER_READ.into());
            // A CPU that is held doesn't hear what the host says. So both answers are there before any CPU goes on.
            let late: Vec<_> = (both.into_iter())
                .filter_map(|asked| host.answer_ahead(asked, DONE))
                .collect();
            late.into_iter().for_each(|late| host.interrupts(late));
            slow.serve(&mut host, |_, _| ());
            both_are_at(&host, [FREE, FREE]);
            let copied_before = host.counts()[Count::PageCopied as usize];
            host.let_go(FREE.into());
            slow.serve(&mut host, |_, _| ());
            both_are_at(&host, [AFTER_READ, AFTER_READ]);
            assert_eq!(
                host.counts()[Count::PageCopied as usize],
                copied_before,
                "two containers share the image page with zero copies on read"
            );
            host.let_go(AFTER_READ.into());
            slow.serve(&mut host, |_, _| ());
            assert!(
                slow.news.contains(&(1, ENDED)) && slow.news.contains(&(2, ENDED)),
                "both containers ended cleanly: {:?}",
                slow.news
            );
            assert_eq!(
                host.counts()[Count::PageCopied as usize],
                copied_before + 1,
                "only the first container's private write copies the page"
            );
            let mut outs: Vec<Vec<u64>> = slow.closed.iter().map(|bytes| words(bytes)).collect();
            outs.retain(|out| !out.is_empty()); // their inputs
            outs.sort();
            assert_eq!(
                outs,
                [&[0, 1][..], &[WRITTEN, 1][..]],
                "second container sees untouched image bytes while first sees its private write"
            );
            stop(host);
            drop(image)
        },
    )
}

/// One process closes an open file while a forked child sharing that open file is held in the middle of a
/// multi-stretch read. The parent's close succeeds and makes its own descriptor EBADF, while the child
/// finishes the read, reads the next word from the same open file, closes its descriptor, and every kernel
/// resource comes back at the end.
#[test]
fn a_close_beside_a_read() {
    const LEN: u32 = 3 << 20;
    const WORDS: u64 = LEN as u64 / 8;
    const CHILD: u32 = 2;
    alone("read::tests::a_close_beside_a_read", || {
        let mut texts = Texts::default();
        let path = texts.at("/numbers");
        let (parent, pbuf, status, tail) = (DATA + 512, DATA + 520, DATA + 528, DATA + 536);
        let to = DATA + PAGE as u32;
        texts.0.resize(1024, 0);
        let word = |at: u32| Iovec {
            base: Word::from(u64::from(at)),
            len: Word::from(8),
        };
        texts.0.extend(bytes_of(&[word(to), word(to + LEN - 8)]));
        let child_steps = [
            call(SYS_READ, [FILE, to, LEN]),
            call(SYS_WRITEV, [1, DATA + 1024, 2]),
            call(SYS_READ, [FILE, tail, 8]),
            call(SYS_WRITE, [1, tail, 8]),
            call(SYS_CLOSE, [FILE]),
        ];
        let parent_steps = [
            Step::Load(parent.into()),
            call(SYS_CLOSE, [FILE]),
            call(SYS_READ, [FILE, pbuf, 8]),
            call(SYS_WAIT4, [CHILD, status, 0, 0]),
        ];
        let steps = [
            &[call(SYS_OPEN, [path, 0])][..],
            &forks(&child_steps, &parent_steps),
        ]
        .concat();
        let program = file_with(&steps, &texts.0, PAGE + LEN as usize);
        let program = linux_files(Features::default(), &[File::unnamed(&program)]);
        let mut host = boot_on(2);
        let image = numbers(WORDS as usize + 1);
        host.hold(parent.into());
        host.hold(to.into());
        let mut slow = Slow::new(ROOM);
        launch_linux_in(&mut host, image, 1, [0, 1, 0], &program);
        slow.serve(&mut host, |_, _| ());
        both_are_at(&host, [parent, to]);
        host.let_go(parent.into());
        slow.serve(&mut host, |_, _| ());
        only_one_is_at(&host, to.into());
        host.let_go(to.into());
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.news.last(), Some(&(1, ENDED)));
        assert_eq!(
            words(&slow.closed[0]),
            [0, WORDS - 1, WORDS],
            "child finished its read and kept the shared open file after parent closed"
        );
        let answers = mem::take(&mut *ANSWERS.lock().expect("nobody panicked"));
        assert!(
            answers.contains(&no(Errno::EBADF)),
            "parent's descriptor is closed: {answers:?}"
        );
        assert!(
            answers.contains(&i64::from(LEN)),
            "child read the whole 3 MiB stretch: {answers:?}"
        );
        stop(host)
    })
}

/// System calls on `/proc` on the fake CPU: partial reads at a memory hole (and position
/// advance), `read` of 0 bytes on a gone process, `chdir`/`stat`/`open`/`fchdir`/`getcwd`/
/// `getdents64` on a gone process folder, `access(W_OK)`, `O_WRONLY`, and `O_CREAT` on `/proc`.
#[test]
fn proc_syscalls_on_fake_cpu() {
    alone("read::tests::proc_syscalls_on_fake_cpu", || {
        let mut t = Texts::default();
        let stat = t.at("/proc/self/stat");
        let kid = t.at("/proc/2");
        let kidstat = t.at("/proc/2/stat");
        let dot = t.at(".");
        let rel = t.at("stat");
        let new = t.at("/proc/xyz");
        let empty = t.at("");
        let end = DATA + 2 * PAGE as u32;
        let buf = DATA + 2048;
        let esrch = no(Errno::ESRCH);
        let enoent = no(Errno::ENOENT);
        const AT_EMPTY_PATH: u32 = 0x1000;
        let parent = [
            call(SYS_OPEN, [stat, 0]),                          // [2] fd 3
            call(SYS_READ, [3, end - 10, 100]),                 // [3] 10 (hole after 10 bytes)
            call(SYS_LSEEK, [3, 0, CUR]),                       // [4] 10
            call(SYS_PREAD64, [3, end - 10, 100, 0]),           // [5] 10
            call(SYS_LSEEK, [3, 0, CUR]),                       // [6] 10 (pread64 leaves pos)
            call(SYS_FACCESSAT2, [3, empty, 2, AT_EMPTY_PATH]), // [7] 0 (W_OK via AT_EMPTY_PATH)
            call(SYS_OPEN, [kidstat, 0]),                       // [8] fd 4
            call(SYS_OPEN, [kid, 0]),                           // [9] fd 5
            call(SYS_CHDIR, [kid]),                             // [10] 0
            call(SYS_WAIT4, [u32::MAX, 0, 0, 0]),               // [11] 2
            call(SYS_READ, [4, buf, 0]),                        // [12] 0 (0-byte read on gone)
            call(SYS_CHDIR, [dot]),                             // [13] -ESRCH
            call(SYS_STAT, [dot, buf]),                         // [14] -ESRCH
            call(SYS_OPEN, [dot, O_PATH]),                      // [15] -ESRCH
            call(SYS_OPEN, [dot, 0]),                           // [16] -ESRCH
            call(SYS_OPEN, [rel, 0]),                           // [17] -ESRCH
            call(SYS_FCHDIR, [5]),                              // [18] -ESRCH
            call(SYS_GETCWD, [buf, 100]),                       // [19] -ENOENT
            call(SYS_GETDENTS64, [5, buf, 512]),                // [20] -ENOENT
            call(SYS_READ, [4, buf, 512]),                      // [21] -ESRCH
            call(SYS_ACCESS, [stat, 2]),                        // [22] 0 (W_OK on /proc)
            call(SYS_OPEN, [stat, 1]),                          // [23] fd 6 (O_WRONLY on /proc)
            call(SYS_OPEN, [new, 0o101, 0o600]),                // [24] -ENOENT (O_CREAT on /proc)
            call(SYS_LSEEK, [3, 0, SET]),                       // [25] 0
            call(SYS_READ, [3, buf, 512]),                      // [26] > 0
            call(SYS_WRITE, [1, buf, 100]),                     // [27] 100
        ];
        let steps = forks(&[], &parent);
        let program = file_with(&steps, &t.0, 2 * PAGE);
        let program = linux_files(Features::default(), &[File::unnamed(&program)]);
        let mut host = boot_on(1);
        let (out, answers) = runs_in(&mut host, numbers(8), 1, &program);
        assert_eq!(answers[2], 3, "open /proc/self/stat");
        assert_eq!(answers[3], 10, "read before hole returns 10 bytes");
        assert_eq!(answers[4], 10, "position advances by 10");
        assert_eq!(answers[5], 10, "pread64 before hole returns 10 bytes");
        assert_eq!(answers[6], 10, "pread64 leaves open position alone");
        assert_eq!(answers[7], 0, "faccessat2 AT_EMPTY_PATH W_OK on /proc");
        assert_eq!(answers[8], 4, "open /proc/2/stat");
        assert_eq!(answers[9], 5, "open /proc/2");
        assert_eq!(answers[10], 0, "chdir /proc/2");
        assert_eq!(answers[11], 2, "wait4 reaped child 2");
        assert_eq!(answers[12], 0, "0-byte read on gone process returns 0");
        assert_eq!(answers[13], esrch, "chdir . in gone /proc/2");
        assert_eq!(answers[14], esrch, "stat . in gone /proc/2");
        assert_eq!(answers[15], esrch, "open . O_PATH in gone /proc/2");
        assert_eq!(answers[16], esrch, "open . in gone /proc/2");
        assert_eq!(answers[17], esrch, "open stat in gone /proc/2");
        assert_eq!(answers[18], esrch, "fchdir gone /proc/2");
        assert_eq!(answers[19], enoent, "getcwd in gone /proc/2");
        assert_eq!(answers[20], enoent, "getdents64 on gone /proc/2");
        assert_eq!(answers[21], esrch, "read on gone /proc/2/stat");
        assert_eq!(answers[22], 0, "access W_OK on /proc/self/stat");
        assert!(answers[23] >= 0, "open O_WRONLY on /proc/self/stat");
        assert_eq!(answers[24], enoent, "open O_CREAT on /proc/xyz");
        assert_eq!(answers[25], 0, "lseek 0");
        assert!(answers[26] > 0, "read stat after lseek 0");
        assert!(
            core::str::from_utf8(&out)
                .unwrap_or("")
                .starts_with("1 (it) R "),
            "stat output: {:?}",
            core::str::from_utf8(&out)
        );
        stop(host);
    })
}

/// A child process (PID 2) reading `/proc/self` sees its own PID `"2"`, not PID 1.
#[test]
fn proc_child_sees_own_self() {
    alone("read::tests::proc_child_sees_own_self", || {
        let mut t = Texts::default();
        let self_link = t.at("/proc/self");
        let buf = DATA + 2048;
        let child = [
            call(SYS_READLINK, [self_link, buf, 32]),
            call(SYS_WRITE, [1, buf, 1]),
        ];
        let parent = [call(SYS_WAIT4, [u32::MAX, 0, 0, 0])];
        let steps = forks(&child, &parent);
        let program = file_with(&steps, &t.0, 2 * PAGE);
        let program = linux_files(Features::default(), &[File::unnamed(&program)]);
        let mut host = boot_on(1);
        let (out, _answers) = runs_in(&mut host, numbers(8), 1, &program);
        assert_eq!(
            out.as_slice(),
            b"2",
            "child pid must be seen through /proc/self"
        );
        stop(host);
    })
}

/// Each call comes when the last read was long before the last write. So it moves the time of reading if it counts as a read, and leaves it otherwise. How
/// often that is so, and by what time, `carrick-files` says.
#[test]
fn what_moves_the_time_of_reading() {
    const CWD: u32 = (-100i32).cast_unsigned();
    const NOFOLLOW: u32 = 0x100;
    const O_CREAT: u32 = 0o100;
    const O_NOATIME: u32 = 0o1_000_000;
    /// Where `st_atime` is in `struct stat`: stat(3type) and the header files.
    const READ: u32 = 72;
    const OLD: i64 = 1000;
    const TO: u32 = DATA + PAGE as u32;
    const HOLE: u32 = 8;
    alone("read::tests::what_moves_the_time_of_reading", || {
        let mut texts = Texts::default();
        let [file, link, folder, start] =
            ["file", "link", "a_folder", "no_program"].map(|path| texts.at(path));
        texts.0.resize(texts.0.len().next_multiple_of(8), 0);
        let old = DATA + texts.0.len() as u32;
        texts.0.extend(bytes_of(&[OLD, 0, 2 * OLD, 0]));
        let mut rows = Vec::from([
            ("a file", call(SYS_OPEN, [file, O_CREAT | 2, 0o644]), 3),
            ("its bytes", call(SYS_WRITE, [3, file, 4]), 4),
            ("a link", call(SYS_SYMLINK, [file, link]), 0),
            ("a folder", call(SYS_MKDIR, [folder, 0o755]), 0),
            ("opened", call(SYS_OPEN, [folder, 0]), 4),
            ("quietly", call(SYS_OPEN, [file, O_NOATIME]), 5),
            (
                "something to start",
                call(SYS_OPEN, [start, O_CREAT | 1, 0o755]),
                6,
            ),
            ("no program", call(SYS_WRITE, [6, file, 4]), 4),
            ("closed", call(SYS_CLOSE, [6]), 0),
        ]);
        let fault = no(Errno::EFAULT);
        let free = DATA + 64 * PAGE as u32;
        let calls = [
            ("a read", file, call(SYS_PREAD64, [3, TO, 1, 0]), 1, true),
            (
                "a read at the end",
                file,
                call(SYS_PREAD64, [3, TO, 1, 4]),
                0,
                true,
            ),
            (
                "a read of nothing",
                file,
                call(SYS_PREAD64, [3, TO, 0, 0]),
                0,
                true,
            ),
            (
                "a read to nowhere",
                file,
                call(SYS_PREAD64, [3, HOLE, 1, 0]),
                fault,
                true,
            ),
            (
                "a read where it is",
                file,
                call(SYS_READ, [3, TO, 1]),
                0,
                true,
            ),
            (
                "a read with O_NOATIME",
                file,
                call(SYS_PREAD64, [5, TO, 1, 0]),
                1,
                false,
            ),
            ("an open", file, call(SYS_OPEN, [file, 0]), 6, false),
            (
                "a mapping",
                file,
                maps(free, PAGE as u32, 1, 2 | 0x10, 3, 0),
                free.into(),
                true,
            ),
            (
                "a listing without room",
                folder,
                call(SYS_GETDENTS64, [4, TO, 8]),
                no(Errno::EINVAL),
                true,
            ),
            (
                "a listing",
                folder,
                call(SYS_GETDENTS64, [4, TO, 512]),
                48,
                true,
            ),
            ("readlink", link, call(SYS_READLINK, [link, TO, 8]), 4, true),
            (
                "a walk through a link",
                link,
                call(SYS_OPEN, [link, 0]),
                7,
                true,
            ),
            (
                "a start",
                start,
                call(SYS_EXECVE, [start, 0, 0]),
                no(Errno::ENOEXEC),
                true,
            ),
        ];
        for (what, path, step, answer, _) in calls {
            rows.extend([
                (
                    "long ago",
                    call(SYS_UTIMENSAT, [CWD, path, old, NOFOLLOW]),
                    0,
                ),
                (what, step, answer),
                (
                    "its times",
                    call(SYS_NEWFSTATAT, [CWD, path, TO, NOFOLLOW]),
                    0,
                ),
                ("when it was read", call(SYS_WRITE, [1, TO + READ, 8]), 8),
            ])
        }
        let mut host = boot_on(1);
        let may_run = MountAt {
            programs: Programs::MayRun,
            ..at(c"/folder")
        };
        let said = each_says_where(&mut host, (image(), 1), may_run, &rows, &texts);
        let old = OLD.cast_unsigned();
        for ((what, .., moves), read) in calls.iter().zip(words(&said)) {
            assert_eq!(read != old, *moves, "whether it was read: {what}")
        }
        stop(host)
    })
}
/// Only bytes count here, in and out. A read moves the time of reading, and a write the other two *(record: `read_otherwise`)*.
#[test]
fn what_moves_a_named_pipes_times() {
    const BOTH_AND_AT_ONCE: u32 = 0o4_002;
    /// Where the last read and the last write are in `struct stat`: stat(3type) and the header files.
    const TIMES: [u32; 2] = [72, 88];
    const OLD: i64 = 1000;
    const TO: u32 = DATA + PAGE as u32;
    alone("read::tests::what_moves_a_named_pipes_times", || {
        let mut texts = Texts::default();
        let pipe = texts.at("pipe");
        texts.0.resize(texts.0.len().next_multiple_of(8), 0);
        let old = DATA + texts.0.len() as u32;
        texts.0.extend(bytes_of(&[OLD, 0, OLD, 0]));
        let mut rows = Vec::from([
            ("made", call(SYS_MKNOD, [pipe, 0o010_644, 0]), 0),
            ("opened", call(SYS_OPEN, [pipe, BOTH_AND_AT_ONCE]), 3),
        ]);
        let calls = [
            (
                "an empty one",
                call(SYS_READ, [3, TO, 1]),
                no(Errno::EAGAIN),
                [false, false],
            ),
            (
                "no bytes go in",
                call(SYS_WRITE, [3, pipe, 0]),
                0,
                [false, false],
            ),
            ("a write", call(SYS_WRITE, [3, pipe, 2]), 2, [false, true]),
            (
                "no bytes come out",
                call(SYS_READ, [3, TO, 0]),
                0,
                [false, false],
            ),
            ("a read", call(SYS_READ, [3, TO, 1]), 1, [true, false]),
        ];
        for (what, step, answer, _) in calls {
            rows.extend([
                ("long ago", call(SYS_UTIMENSAT, [3, 0, old, 0]), 0),
                (what, step, answer),
                ("its times", call(SYS_FSTAT, [3, TO]), 0),
            ]);
            rows.extend(TIMES.map(|at| ("one", call(SYS_WRITE, [1, TO + at, 8]), 8)))
        }
        let mut host = boot_on(1);
        let said = each_says(&mut host, (image(), 1), &rows, &texts);
        let old = OLD.cast_unsigned();
        for ((what, .., moves), times) in calls.iter().zip(words(&said).chunks(TIMES.len())) {
            let moved: Vec<_> = times.iter().map(|at| *at != old).collect();
            assert_eq!(moved, moves, "which times have moved: {what}")
        }
        stop(host)
    })
}
