//! Whole programs on the fake CPU that list a folder of an image.
extern crate std;

use crate::{
    calls::{
        ANSWERS, DATA, ENDED, PAGE, Texts, boot_on, call, file_with, forks, no, program, runs_in,
        with_handler,
    },
    exec::tests::{KILLED, both_are_at, killed_at},
    mounting::tests::image as mount_image,
    names::tests::each_says,
};
use carrick_ladder::{
    alone::alone,
    fake_cpu::{FakeCpu, Host, Step},
    hosted::{
        self, File, LinuxLaunch, ROOM, Slow, launch_linux_in, linux_files, only_one_is_at, stop,
    },
};
use carrick_linux::{About, Contents, Device, Packer, Special, TreePath};
use carrick_linux_abi::{EntryHead, Errno, Features, Gid, Inode, Mode, StatX86, Uid, x86_64::*};
use carrick_wire::{CpuId, Cursor, News, Ticks, WallTime, bytes_of};
use core::{iter, mem};
use std::{
    collections::{BTreeMap, BTreeSet},
    format,
    string::String,
    vec,
    vec::Vec,
};

const SET: u32 = 0;
/// The first descriptor that a program opens.
const FOLDER: u32 = 3;
const HEAD: usize = size_of::<EntryHead>();
/// As the record of `whatfiles lists` has it.
const NO_MORE: i64 = 0;

/// What is in `/all` beside its files.
const OTHERS: [&str; 7] = [".", "..", "a disk", "a folder", "a link", "a pipe", "null"];
/// `/empty`, and `/all` with these files and one thing of each other kind.
fn tree(files: impl Iterator<Item = String>) -> Packer<'static> {
    let mut packer = Packer::new();
    let about = About {
        user: Uid(0),
        group: Gid(0),
        mode: Mode(0o755),
        modified: WallTime(0),
    };
    let path = |path: &str| TreePath::new(path).expect("a path");
    for folder in ["/empty", "/all", "/all/a folder"] {
        packer.folder(&path(folder), about).expect("it's new")
    }
    let link = packer.link(&path("/all/a link"), about, b"a folder");
    link.expect("it's new");
    let devices = [
        ("/all/a disk", Special::Blocks(Device(0x800))),
        ("/all/a pipe", Special::Pipe),
        ("/all/null", Special::Characters(Device::NULL)),
    ];
    for (name, what) in devices {
        let done = packer.device(&path(name), about, what);
        done.expect("it's new")
    }
    for name in files {
        let bytes = Contents::Here(Vec::new());
        let done = packer.file(&path(&format!("/all/{name}")), about, bytes);
        done.expect("it's new")
    }
    packer
}
/// Names of 1 to 255 bytes.
fn of_any_length() -> impl Iterator<Item = String> {
    (1..=255_usize)
        .step_by(7)
        .chain([255])
        .enumerate()
        .map(|(n, len)| {
            let name = format!("{n}");
            format!("{name}{}", "x".repeat(len.saturating_sub(name.len())))
        })
}

struct Entry {
    nr: Inode,
    /// Where a list goes on behind it.
    behind: i64,
    /// `d_type` in readdir(3).
    kind: u8,
    name: String,
}
/// What one call has written: whole entries, and nothing behind the last one.
fn entries(mut list: &[u8]) -> Vec<Entry> {
    let mut all = Vec::new();
    while !list.is_empty() {
        let head = |at: usize| list.get(at..).map(Cursor::new);
        let field = |at| head(at).expect("a whole head");
        let len: u16 = field(16).take().expect("its length");
        let len = usize::from(len);
        assert!(
            len <= list.len() && len.is_multiple_of(8),
            "an entry of {len} bytes, and there is room for {}",
            list.len()
        );
        let (one, rest) = list.split_at(len);
        let (_, name) = one.split_at(HEAD);
        let name = name.split(|byte| *byte == 0).next().expect("a name");
        let needs = (HEAD + name.len() + 1).next_multiple_of(8);
        assert_eq!(len, needs, "an entry is as long as its name needs");
        all.push(Entry {
            nr: field(0).take().expect("a number"),
            behind: field(8).take().expect("a place"),
            kind: field(18).take().expect("a kind"),
            name: String::from_utf8(name.to_vec()).expect("our own name"),
        });
        list = rest
    }
    all
}
fn names(all: &[Entry]) -> Vec<&str> {
    all.iter().map(|entry| &*entry.name).collect()
}
/// A program that opens a folder, lists it so many times, and writes the whole buffer after each.
fn lists(folder: &str, room: u32, times: usize) -> LinuxLaunch {
    let mut texts = Texts::default();
    let (path, to) = (texts.at(folder), DATA + PAGE as u32);
    let steps = [
        call(SYS_OPEN, [path, 0]),
        call(SYS_GETDENTS64, [FOLDER, to, room]),
        call(SYS_WRITE, [1, to, room]),
        Step::Repeat {
            back: 2,
            times: times as u64 - 1,
        },
    ];
    let in_memory = PAGE + (room as usize).next_multiple_of(PAGE);
    let program = file_with(&steps, &texts.0, in_memory);
    linux_files(Features::default(), &[File::unnamed(&program)])
}
/// The answers to those lists, and what each has written.
fn listed(room: u32, (out, answers): (Vec<u8>, Vec<i64>)) -> Vec<Vec<Entry>> {
    let answers = answers[1..].iter().step_by(2);
    let all = answers.zip(out.chunks(room as usize)).map(|(len, list)| {
        let len = usize::try_from(*len).expect("no error");
        entries(&list[..len])
    });
    all.collect()
}

#[test]
fn a_list_with_each_size_of_buffer() {
    alone("folders::tests::a_list_with_each_size_of_buffer", || {
        let mut host = boot_on(1);
        let image = || tree(of_any_length());
        let large = 64 << 10;
        let whole = listed(
            large,
            runs_in(&mut host, image(), 1, &lists("/all", large, 2)),
        );
        let [all, nothing] = &whole[..] else {
            unreachable!("two lists")
        };
        assert!(nothing.is_empty(), "it goes on and on");
        let mut want: Vec<_> = of_any_length().collect();
        want.extend(OTHERS.map(String::from));
        want.sort();
        let mut sorted = names(all);
        assert_eq!(sorted[..2], [".", ".."], "Linux begins with them");
        sorted.sort();
        assert_eq!(sorted, want);

        // The longest entry has 280 bytes. Any more that is no 8 bytes makes no difference.
        let sizes = (280..840).step_by(8).chain([281, 287, 1000, 4096]);
        for (job, room) in (2..).zip(sizes) {
            // Each list has one name at least, so that many are enough, and one more has none.
            let times = want.len().div_ceil((room as usize / 280).max(1)) + 1;
            let lists = listed(
                room,
                runs_in(&mut host, image(), job, &lists("/all", room, times)),
            );
            assert!(
                lists.last().is_some_and(Vec::is_empty),
                "it goes on and on: {room}"
            );
            let some: Vec<_> = lists.iter().flat_map(|list| names(list)).collect();
            assert_eq!(some, names(all), "with room for {room}")
        }
        let two = listed(
            280,
            runs_in(&mut host, image(), 100, &lists("/empty", 280, 2)),
        );
        assert_eq!(names(&two[0]), [".", ".."]);
        assert!(two[1].is_empty());
        stop(host)
    })
}

/// Its number is the one that `lstat` says, and its kind too. Behind it a list goes on with the next one.
#[test]
fn an_entry_says_what_the_file_is() {
    alone("folders::tests::an_entry_says_what_the_file_is", || {
        const STAT: u32 = size_of::<StatX86>() as u32;
        let mut host = boot_on(1);
        let image = || tree(["one", "two", "three"].map(String::from).into_iter());
        let list = listed(
            4096,
            runs_in(&mut host, image(), 1, &lists("/all", 4096, 1)),
        );
        let [all] = &list[..] else {
            unreachable!("one list")
        };
        let kinds: BTreeMap<_, _> = all.iter().map(|one| (&*one.name, one.kind)).collect();
        // Such as `DT_FIFO`: the four bits of `st_mode` that say it.
        let [a_pipe, characters, a_folder, blocks, a_file, a_link] = [1, 2, 4, 6, 8, 10];
        let want = [
            (".", a_folder),
            ("..", a_folder),
            ("a disk", blocks),
            ("a folder", a_folder),
            ("a link", a_link),
            ("a pipe", a_pipe),
            ("null", characters),
            ("one", a_file),
            ("three", a_file),
            ("two", a_file),
        ];
        assert_eq!(kinds, want.into());

        let mut texts = Texts::default();
        let (folder, to) = (texts.at("/all"), DATA + 1024);
        let mut steps = vec![call(SYS_OPEN, [folder, 0])];
        for one in all {
            let path = texts.at(&format!("/all/{}", one.name));
            let behind = u32::try_from(one.behind).expect("a small number");
            steps.extend([
                call(SYS_LSTAT, [path, to]),
                call(SYS_WRITE, [1, to, STAT]),
                call(SYS_LSEEK, [FOLDER, behind, SET]),
                call(SYS_GETDENTS64, [FOLDER, to, 32]),
                call(SYS_WRITE, [1, to, 32]),
            ])
        }
        assert!(texts.0.len() < 1024);
        let (out, answers) = runs_in(&mut host, image(), 2, &program(&steps, &texts.0));
        let answers = answers[1..].chunks(5);
        let next = all.iter().skip(1).map(Some).chain([None]);
        let (said, rest) = out.as_chunks::<{ STAT as usize + 32 }>();
        assert!(rest.is_empty());
        for (((one, next), said), answers) in all.iter().zip(next).zip(said).zip(answers) {
            let (stat, list) = said.split_at(STAT as usize);
            let mut stat = Cursor::new(stat);
            let _: Option<Device> = stat.take();
            assert_eq!(stat.take(), Some(one.nr), "the number of {}", one.name);
            let _: Option<u64> = stat.take();
            let Mode(mode) = stat.take().expect("its mode");
            assert_eq!(mode >> 12, u32::from(one.kind), "the kind of {}", one.name);
            let list = entries(&list[..usize::try_from(answers[3]).expect("no error")]);
            let next: Vec<_> = next.map(|next| &*next.name).into_iter().collect();
            assert_eq!(names(&list), next, "behind {}", one.name)
        }
        stop(host)
    })
}

/// Both want the first names at once. One of them is held where his buffer begins, and the other one waits for his turn meanwhile.
/// Every list is full, so there are just as many as the names need.
#[test]
fn two_processes_list_one_folder() {
    const TIMES: usize = 20;
    const NAMES: usize = 10;
    /// Each name takes 24 bytes.
    const LEN: u32 = NAMES as u32 * 24;
    alone("folders::tests::two_processes_list_one_folder", || {
        let mut packer = Packer::new();
        let about = About {
            user: Uid(0),
            group: Gid(0),
            mode: Mode(0o755),
            modified: WallTime(0),
        };
        let folder = TreePath::new("/all").expect("a path");
        packer.folder(&folder, about).expect("it's new");
        for n in 2..2 * TIMES * NAMES {
            let path = TreePath::new(format!("/all/{n}")).expect("a path");
            let file = packer.file(&path, about, Contents::Here(Vec::new()));
            file.expect("it's new")
        }
        let mut texts = Texts::default();
        let (path, to) = (texts.at("/all"), DATA + PAGE as u32);
        let steps = [
            call(SYS_OPEN, [path, 0]),
            call(SYS_FORK, []),
            call(SYS_GETDENTS64, [FOLDER, to, LEN]),
            call(SYS_WRITE, [1, to, LEN]),
            Step::Repeat {
                back: 2,
                times: TIMES as u64 - 1,
            },
            // The first program takes its children with it when it ends.
            call(SYS_WAIT4, [u32::MAX, 0, 0, 0]),
        ];
        let program = file_with(&steps, &texts.0, 2 * PAGE);
        let program = linux_files(Features::default(), &[File::unnamed(&program)]);
        let mut host = boot_on(2);
        host.hold(to.into());
        let mut slow = Slow::new(ROOM);
        launch_linux_in(&mut host, packer, 1, [0, 1, 0], &program);
        slow.serve(&mut host, |_, _| ());
        only_one_is_at(&host, to.into());
        host.let_go(to.into());
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.news.last(), Some(&(1, ENDED)));
        let lists = slow.closed[0].chunks(LEN as usize).map(entries);
        let mut all: Vec<_> = lists.flatten().map(|one| one.name).collect();
        all.sort();
        let own = [".", ".."].map(String::from);
        let mut want: Vec<_> = (2..2 * TIMES * NAMES).map(|n| format!("{n}")).collect();
        want.extend(own);
        want.sort();
        assert_eq!(all, want, "each name once");
        stop(host)
    })
}

/// Others get a turn after each 256 names, and the program sees nothing of it: if it has room for 3,000, or for 700 and a hole
/// behind them, one answer has as many.
#[test]
fn a_long_list_is_one_answer() {
    alone("folders::tests::a_long_list_is_one_answer", || {
        const FILES: usize = 3000;
        let mut host = boot_on(1);
        let image = || tree((0..FILES).map(|n| format!("{n}")));
        let mut want: Vec<_> = (0..FILES).map(|n| format!("{n}")).collect();
        want.extend(OTHERS.map(String::from));
        // The order of an image, and `.` and `..` come first in that too.
        want.sort();
        let room = 32 * want.len() as u32;
        let all = lists("/all", room, 2);
        let all = runs_in(&mut host, image(), 1, &all);
        let long = want.iter().map(|name| EntryHead::whole(name.len()));
        assert_eq!(all.1[1], long.sum::<usize>() as i64, "in one answer");
        let all = listed(room, all);
        assert_eq!(names(&all[0]), want);
        assert!(all[1].is_empty(), "and then no more");

        // A short name takes 24 bytes.
        const SOME: usize = 700;
        const LEN: usize = SOME * 24;
        const IN_MEMORY: usize = 8 * PAGE;
        let mut texts = Texts::default();
        let (path, to) = (texts.at("/all"), DATA + (IN_MEMORY - LEN) as u32);
        let times = want.len().div_ceil(SOME);
        let steps = [
            call(SYS_OPEN, [path, 0]),
            call(SYS_GETDENTS64, [FOLDER, to, 1 << 20]),
            call(SYS_WRITE, [1, to, LEN as u32]),
            Step::Repeat {
                back: 2,
                times: times as u64 - 1,
            },
        ];
        let program = file_with(&steps, &texts.0, IN_MEMORY);
        let program = linux_files(Features::default(), &[File::unnamed(&program)]);
        let some = runs_in(&mut host, image(), 2, &program);
        let some = listed(LEN as u32, some);
        let some: Vec<_> = some.iter().map(|list| names(list)).collect();
        let want: Vec<_> = want.chunks(SOME).collect();
        assert_eq!(some, want, "up to the hole");
        stop(host)
    })
}

/// A child seeks back to the beginning while its parent has 256 names and copies the next ones. It waits until they are copied, as it
/// does on Linux until the whole list is done.
#[test]
fn a_seek_in_the_middle_waits_for_the_copy() {
    alone(
        "folders::tests::a_seek_in_the_middle_waits_for_the_copy",
        || a_child_seeks_back(When::InTheCopy),
    )
}
/// The same while the parent copies nothing. There is one CPU, and the child sleeps. Its time comes while the first stretch copies. So the
/// parent gives way at the pause, and the child seeks back.
///
/// Nothing else can wake the child, for the clock stands. An interrupt of the host may take the parent's CPU at any time before its list, and
/// one does (#5638).
///
/// The child may have to wait for a page of its program before it sleeps. So the parent sleeps too, for less, and the test wakes it only once both do.
#[test]
fn a_seek_in_the_pause_ends_a_list() {
    alone("folders::tests::a_seek_in_the_pause_ends_a_list", || {
        a_child_seeks_back(When::InThePause)
    })
}
enum When {
    InTheCopy,
    InThePause,
}
/// The parent's list ends there, and no answer has a name twice. The next list begins where the child went.
fn a_child_seeks_back(when: When) {
    const ROOM: u32 = 15 * PAGE as u32;
    let mut host = boot_on(match when {
        When::InTheCopy => 2,
        When::InThePause => 1,
    });
    if matches!(when, When::InThePause) {
        // It may run from the start: `CARRICK_FAKE_CLOCK=run`.
        host.stop_the_clock();
    }
    let image = tree((0..600).map(|n| format!("{n}")));
    let mut texts = Texts::default();
    let (path, gate) = (texts.at("/all"), DATA + 1024);
    // Half a millisecond for the parent, and four for the child: no seconds, and so many nanoseconds.
    let less = DATA + texts.0.len() as u32;
    texts.0.extend(bytes_of(&[0, 500_000_u64]));
    let a_while = DATA + texts.0.len() as u32;
    texts.0.extend(bytes_of(&[0, 4_000_000_u64]));
    let to = DATA + PAGE as u32;
    // The child comes here once it has gone back.
    let behind = gate + 8;
    let stop_here = Step::Load(gate.into());
    let (childs, parents) = match when {
        When::InTheCopy => (vec![stop_here], vec![]),
        When::InThePause => (
            vec![call(SYS_NANOSLEEP, [a_while, 0])],
            vec![call(SYS_NANOSLEEP, [less, 0]), stop_here],
        ),
    };
    let back = [call(SYS_LSEEK, [FOLDER, 0, SET]), Step::Load(behind.into())];
    let child = [childs, back.to_vec()].concat();
    let lists = [
        call(SYS_GETDENTS64, [FOLDER, to, ROOM]),
        call(SYS_WRITE, [1, to, ROOM]),
        call(SYS_WAIT4, [u32::MAX, 0, 0, 0]),
        call(SYS_GETDENTS64, [FOLDER, to, 24]),
        call(SYS_WRITE, [1, to, 24]),
    ];
    let opens = [call(SYS_OPEN, [path, 0])];
    let both = forks(&child, &[&parents[..], &lists].concat());
    let steps = [&opens[..], &both].concat();
    let program = file_with(&steps, &texts.0, 17 * PAGE);
    let program = linux_files(Features::default(), &[File::unnamed(&program)]);
    // 256 names take 6 KiB.
    let second = to + 2 * PAGE as u32;
    match when {
        When::InTheCopy => {
            host.hold(gate.into());
            host.hold(second.into());
        }
        When::InThePause => {
            host.hold(gate.into());
            host.hold(to.into());
        }
    }
    let mut slow = Slow::new(hosted::ROOM);
    launch_linux_in(&mut host, image, 1, [0, 1, 0], &program);
    slow.serve(&mut host, |_, _| ());
    match when {
        When::InTheCopy => {
            both_are_at(&host, [gate, second]);
            host.hold(behind.into());
            host.let_go(gate.into());
            slow.serve(&mut host, |_, _| ());
            only_one_is_at(&host, second.into());
            host.let_go(behind.into());
            host.let_go(second.into())
        }
        When::InThePause => {
            // Both sleep, and only the parent's time has come.
            assert_eq!(host.held(), [], "the parent sleeps first");
            host.time_passes(Ticks(FakeCpu::HZ / 1000));
            assert_eq!(host.ring_due(), 1, "the parent's time");
            slow.serve(&mut host, |_, _| ());
            // The child sleeps, and the parent is about to list.
            only_one_is_at(&host, gate.into());
            host.interrupts_for_nothing(CpuId(0));
            host.let_go(gate.into());
            slow.serve(&mut host, |_, _| ());
            only_one_is_at(&host, to.into());
            host.time_passes(Ticks(5 * FakeCpu::HZ / 1000));
            host.let_go(to.into())
        }
    }
    slow.serve(&mut host, |_, _| ());
    assert_eq!(slow.news.last(), Some(&(1, ENDED)));
    let answers = mem::take(&mut *ANSWERS.lock().expect("nobody has failed"));
    let first = answers.iter().max_by_key(|n| **n % i64::from(ROOM));
    let first = usize::try_from(*first.expect("a list")).expect("no error");
    let (list, next) = slow.closed[0].split_at(ROOM as usize);
    let list = entries(&list[..first]);
    let once: BTreeSet<_> = names(&list).into_iter().collect();
    assert_eq!(once.len(), list.len(), "a name twice in one answer");
    let before = match when {
        When::InTheCopy => 512,
        When::InThePause => 256,
    };
    assert_eq!(list.len(), before, "what it had before the seek");
    assert_eq!(names(&entries(next)), ["."]);
    stop(host)
}

/// A child lists a folder and is held in the middle of the copy. Another one wants that folder too, and waits. Its parent sends it a
/// signal, and it's gone while the first one is still held.
///
/// This was a list that lost its place to somebody who seeks all the time, tried again and again, and didn't hear SIGQUIT.
#[test]
fn whoever_waits_for_a_folder_hears_a_signal() {
    const LISTS: u32 = 2;
    const WAITS: u32 = 3;
    const SIGQUIT: u32 = 3;
    const SIGKILL: u32 = 9;
    const LEN: u32 = 1000;
    alone(
        "folders::tests::whoever_waits_for_a_folder_hears_a_signal",
        || {
            let mut host = boot_on(3);
            let to = DATA + PAGE as u32;
            // The other one has a buffer where nobody is held.
            let other = to + 2048;
            let (waits, kills, gone, status) = (DATA + 1024, DATA + 1032, DATA + 1040, DATA + 1048);
            let list = |to| call(SYS_GETDENTS64, [FOLDER, to, LEN]);
            let rows = [
                ("a list", list(other), SIGQUIT),
                ("a list", list(other), SIGKILL),
                ("a seek", call(SYS_LSEEK, [FOLDER, 0, SET]), SIGQUIT),
                ("a read", call(SYS_READ, [FOLDER, other, LEN]), SIGQUIT),
            ];
            for (job, (what, step, signal)) in (1..).zip(rows) {
                let mut texts = Texts::default();
                let path = texts.at("/all");
                let parent = [
                    Step::Load(kills.into()),
                    call(SYS_KILL, [WAITS, signal]),
                    call(SYS_WAIT4, [WAITS, status, 0, 0]),
                    call(SYS_WRITE, [1, status, 4]),
                    Step::Load(gone.into()),
                    call(SYS_WAIT4, [LISTS, status, 0, 0]),
                    call(SYS_WRITE, [1, status, 4]),
                ];
                let both = forks(&[Step::Load(waits.into()), step], &parent);
                let steps = [&[call(SYS_OPEN, [path, 0])], &forks(&[list(to)], &both)[..]].concat();
                let program = file_with(&steps, &texts.0, 2 * PAGE);
                let program = linux_files(Features::default(), &[File::unnamed(&program)]);
                for place in [waits, kills, gone, to] {
                    host.hold(place.into())
                }
                let mut slow = Slow::new(ROOM);
                let image = tree((0..10).map(|n| format!("{n}")));
                launch_linux_in(&mut host, image, job, [0, 1, 0], &program);
                slow.serve(&mut host, |_, _| ());
                let at = |host: &Host| {
                    let mut held: Vec<_> = host.held().into_iter().map(|(_, at)| at).collect();
                    held.sort();
                    held
                };
                assert_eq!(at(&host), [waits, kills, to].map(u64::from));
                host.let_go(waits.into());
                slow.serve(&mut host, |_, _| ());
                assert_eq!(at(&host), [kills, to].map(u64::from), "{what} waits");
                host.let_go(kills.into());
                slow.serve(&mut host, |_, _| ());
                assert_eq!(
                    at(&host),
                    [gone, to].map(u64::from),
                    "{what} waits for its turn, and gets signal {signal}: it hears nothing"
                );
                host.let_go(gone.into());
                host.let_go(to.into());
                slow.serve(&mut host, |_, _| ());
                assert_eq!(slow.news.last(), Some(&(job, ENDED)));
                assert_eq!(
                    slow.closed[0],
                    bytes_of(&[signal, 0]),
                    "{what}: how both ended"
                );
            }
            stop(host)
        },
    )
}

/// There is one CPU, so nobody hears of the kill unless the list gives way.
#[test]
fn a_long_list_is_killed() {
    alone("folders::tests::a_long_list_is_killed", || {
        const NAMES: usize = 3000;
        let mut host = boot_on(1);
        let image = tree((0..NAMES).map(|n| format!("{n}")));
        let to = DATA + PAGE as u32;
        let program = lists("/all", 32 * NAMES as u32, 1);
        // 256 names fit into 8 KiB.
        let soon = to + (16 << 10);
        let news = killed_at(&mut host, image, 1, &program, &[to], soon, "a list");
        assert_eq!(news, [News::Loaded, News::Ended(KILLED)]);
        stop(host)
    })
}

/// The child lists the folder, and its parent sends it SIGQUIT. Their container goes on, so only the signal ends the list. As in
/// `a_signal_ends_a_long_read`, SIGKILL wouldn't do here.
#[test]
fn a_signal_ends_a_long_list() {
    const NAMES: usize = 3000;
    const ROOM_FOR_ALL: u32 = 32 * NAMES as u32;
    const CHILD: u32 = 2;
    const SIGQUIT: u32 = 3;
    alone("folders::tests::a_signal_ends_a_long_list", || {
        let mut texts = Texts::default();
        let path = texts.at("/all");
        let (parent, status) = (DATA + 1024, DATA + 2048);
        let to = DATA + PAGE as u32;
        let kills = [
            Step::Load(parent.into()),
            call(SYS_KILL, [CHILD, SIGQUIT]),
            call(SYS_WAIT4, [CHILD, status, 0, 0]),
            call(SYS_WRITE, [1, status, 4]),
        ];
        let both = forks(&[call(SYS_GETDENTS64, [FOLDER, to, ROOM_FOR_ALL])], &kills);
        let steps = [&[call(SYS_OPEN, [path, 0])], &both[..]].concat();
        let program = file_with(&steps, &texts.0, PAGE + ROOM_FOR_ALL as usize);
        let program = linux_files(Features::default(), &[File::unnamed(&program)]);
        let mut host = boot_on(2);
        let image = tree((0..NAMES).map(|n| format!("{n}")));
        // 256 names fit into 8 KiB.
        let soon = to + (16 << 10);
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
        assert_eq!(slow.closed[0], bytes_of(&SIGQUIT), "its status");
        stop(host)
    })
}

/// A caught signal arrives while a child is mid-copy inside `getdents64` on 3000 names.
/// `signal::breathe` leaves the caught signal pending so no names are lost and the handler runs
/// on the way out after `getdents64` returns its full byte count.
#[test]
fn a_handler_keeps_a_long_list_whole() {
    const NAMES: usize = 3000;
    const ROOM_FOR_ALL: u32 = 32 * NAMES as u32;
    const CHILD: u32 = 2;
    const SIGUSR1: u32 = 10;
    alone("folders::tests::a_handler_keeps_a_long_list_whole", || {
        let mut texts = Texts::default();
        let path = texts.at("/all");
        let (action_at, handled_at, parent, status) =
            (DATA + 512, DATA + 600, DATA + 1024, DATA + 2048);
        let to = DATA + PAGE as u32;
        let child = [
            call(SYS_GETDENTS64, [FOLDER, to, ROOM_FOR_ALL]),
            call(SYS_WRITE, [1, handled_at, 8]),
        ];
        let kills = [
            Step::Load(parent.into()),
            call(SYS_KILL, [CHILD, SIGUSR1]),
            call(SYS_WAIT4, [CHILD, status, 0, 0]),
            call(SYS_WRITE, [1, status, 4]),
        ];
        let body = [&[call(SYS_OPEN, [path, 0])], &forks(&child, &kills)[..]].concat();
        let steps = with_handler(SIGUSR1, action_at, handled_at, &body);
        let program = file_with(&steps, &texts.0, PAGE + ROOM_FOR_ALL as usize);
        let program = linux_files(Features::default(), &[File::unnamed(&program)]);
        let mut host = boot_on(2);
        let image = tree((0..NAMES).map(|n| format!("{n}")));
        let soon = to + (16 << 10);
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
        // Child wrote `handled_at = 1` (8 bytes) and parent wrote child's wait status `0` (4 bytes).
        assert_eq!(out, [bytes_of(&1u64), bytes_of(&0u32)].concat());
        let answers = mem::take(&mut *ANSWERS.lock().unwrap());
        let eintr = no(Errno::EINTR);
        assert!(
            !answers.contains(&eintr),
            "getdents64 must not answer EINTR: {answers:?}"
        );
        assert!(
            answers.iter().any(|&a| a > 70_000),
            "getdents64 returned the whole 3000-entry listing: {answers:?}"
        );
        stop(host)
    })
}

/// A child waiting for a folder's turn (`getdents64`, `lseek`, or `read` on a folder) receives a
/// caught signal while another process holds the turn. `wait_until_fatal` keeps waiting for the
/// turn, answers normally (never `EINTR`), and runs the handler on the way out.
#[test]
fn whoever_waits_for_a_folder_keeps_going_beside_a_handler() {
    const LISTS: u32 = 2;
    const WAITS: u32 = 3;
    const SIGUSR1: u32 = 10;
    const LEN: u32 = 1000;
    alone(
        "folders::tests::whoever_waits_for_a_folder_keeps_going_beside_a_handler",
        || {
            let mut host = boot_on(3);
            let to = DATA + PAGE as u32;
            let other = to + 2048;
            let (action_at, handled_at) = (DATA + 512, DATA + 600);
            let (waits, kills, status) = (DATA + 1024, DATA + 1032, DATA + 1048);
            let list = |to| call(SYS_GETDENTS64, [FOLDER, to, LEN]);
            let rows = [
                ("a list", list(other), None),
                ("a seek", call(SYS_LSEEK, [FOLDER, 0, SET]), Some(0i64)),
                (
                    "a read",
                    call(SYS_READ, [FOLDER, other, LEN]),
                    Some(no(Errno::EISDIR)),
                ),
            ];
            for (job, (what, step, exact_answer)) in (1..).zip(rows) {
                let _ = mem::take(&mut *ANSWERS.lock().unwrap());
                let mut texts = Texts::default();
                let path = texts.at("/all");
                let parent = [
                    Step::Load(kills.into()),
                    call(SYS_KILL, [WAITS, SIGUSR1]),
                    call(SYS_WAIT4, [WAITS, status, 0, 0]),
                    call(SYS_WRITE, [1, status, 4]),
                    call(SYS_WAIT4, [LISTS, status, 0, 0]),
                    call(SYS_WRITE, [1, status, 4]),
                ];
                let waiter = [
                    Step::Load(waits.into()),
                    step,
                    call(SYS_WRITE, [1, handled_at, 8]),
                ];
                let both = forks(&waiter, &parent);
                let body = [&[call(SYS_OPEN, [path, 0])], &forks(&[list(to)], &both)[..]].concat();
                let steps = with_handler(SIGUSR1, action_at, handled_at, &body);
                let program = file_with(&steps, &texts.0, 2 * PAGE);
                let program = linux_files(Features::default(), &[File::unnamed(&program)]);
                for place in [waits, kills, to] {
                    host.hold(place.into())
                }
                let mut slow = Slow::new(ROOM);
                let image = tree((0..10).map(|n| format!("{n}")));
                launch_linux_in(&mut host, image, job, [0, 1, 0], &program);
                slow.serve(&mut host, |_, _| ());
                let at = |host: &Host| {
                    let mut held: Vec<_> = host.held().into_iter().map(|(_, at)| at).collect();
                    held.sort();
                    held
                };
                assert_eq!(at(&host), [waits, kills, to].map(u64::from), "{what}");
                host.let_go(waits.into());
                slow.serve(&mut host, |_, _| ());
                assert_eq!(at(&host), [kills, to].map(u64::from), "{what} waits");
                host.let_go(kills.into());
                slow.serve(&mut host, |_, _| ());
                // Unlike fatal signals, the waiter stays asleep waiting for LISTS (at `to`),
                // so only LISTS is held and WAITS has not exited with EINTR.
                assert_eq!(
                    at(&host),
                    [u64::from(to)],
                    "{what}: caught signal did not interrupt turn wait"
                );
                host.let_go(to.into());
                slow.serve(&mut host, |_, _| ());
                assert_eq!(slow.news.last(), Some(&(job, ENDED)), "{what}");
                let out: Vec<u8> = slow.closed.iter().flatten().copied().collect();
                assert_eq!(
                    out,
                    [bytes_of(&1u64), bytes_of(&[0u32, 0u32])].concat(),
                    "{what}: handler ran after turn completed and both exited 0"
                );
                let answers = mem::take(&mut *ANSWERS.lock().unwrap());
                assert!(
                    !answers.contains(&no(Errno::EINTR)),
                    "{what}: answered EINTR: {answers:?}"
                );
                if let Some(want) = exact_answer {
                    assert!(
                        answers.contains(&want),
                        "{what}: expected answer {want} in {answers:?}"
                    );
                }
            }
            stop(host)
        },
    )
}

/// What Linux 6.12.115 said to `whatfiles lists`: a program with too little room, or a hole where the names go, or something that
/// isn't a folder. The lengths of 2^31 and more are beside Linux in `tests/linux.rs`.
#[test]
fn linux_said_it_of_each_mistake() {
    alone("folders::tests::linux_said_it_of_each_mistake", || {
        const NOT_OPEN: u32 = 99;
        const FILE: u32 = 4;
        const PLACE: u32 = 5;
        const PIPE: u32 = 6;
        /// The program itself. It can only read there.
        const CODE: u32 = 0x40_0800;
        let mut texts = Texts::default();
        let (empty, file, pipe) = (texts.at("/empty"), texts.at("/all/one"), DATA + 1024);
        let to = DATA + 2048;
        // The page behind the program's data.
        let hole = DATA + PAGE as u32;
        let begin = call(SYS_LSEEK, [FOLDER, 0, SET]);
        let list = |to, room| call(SYS_GETDENTS64, [FOLDER, to, room]);
        let of = |fd, to| call(SYS_GETDENTS64, [fd, to, 1000]);
        let [invalid, fault, not_a_folder, bad] =
            [Errno::EINVAL, Errno::EFAULT, Errno::ENOTDIR, Errno::EBADF].map(no);
        const O_PATH: u32 = 0o10_000_000;
        let rows = [
            ("the folder", call(SYS_OPEN, [empty, 0]), FOLDER.into()),
            ("a file", call(SYS_OPEN, [file, 0]), FILE.into()),
            ("a place", call(SYS_OPEN, [empty, O_PATH]), PLACE.into()),
            ("a pipe", call(SYS_PIPE, [pipe]), 0),
            ("a list of a file", of(FILE, to), not_a_folder),
            ("and no place for it", of(FILE, hole), not_a_folder),
            ("of the null device", of(0, to), not_a_folder),
            ("of a pipe", of(PIPE, to), not_a_folder),
            ("of a place", of(PLACE, to), bad),
            ("of nothing", of(NOT_OPEN, to), bad),
            ("room for 0", list(to, 0), invalid),
            ("room for 1", list(to, 1), invalid),
            ("room for 23", list(to, 23), invalid),
            // Its length is an `int`.
            ("room for 2^31", list(to, 1 << 31), invalid),
            ("room for less than 0", list(to, u32::MAX), invalid),
            ("no place", list(hole, 1000), fault),
            ("no place and no room", list(hole, 23), invalid),
            ("one may only read there", list(CODE, 1000), fault),
            ("room for 47", list(to, 47), 24),
            ("and it goes on", list(to, 1000), 24),
            ("at the end", list(to, 1000), NO_MORE),
            ("without room", list(to, 0), NO_MORE),
            ("with less than that", list(to, u32::MAX), NO_MORE),
            ("without a place", list(hole, 1000), NO_MORE),
            ("back again", begin, 0),
            ("a hole behind both", list(hole - 48, 1000), 48),
            ("once more", list(to, 1000), NO_MORE),
            ("back again", begin, 0),
            ("a hole behind the first", list(hole - 24, 1000), 24),
            ("once more", list(to, 1000), 24),
            ("back again", begin, 0),
            ("and 8 bytes", list(hole - 32, 1000), 24),
            ("once more", list(to, 1000), 24),
            ("back again", begin, 0),
            ("a hole in the first", list(hole - 16, 1000), fault),
            ("once more", list(to, 1000), 48),
            (
                "far behind",
                call(SYS_LSEEK, [FOLDER, 1 << 30, SET]),
                1 << 30,
            ),
            ("and there is nothing", list(to, 1000), NO_MORE),
        ];
        let steps = rows.map(|(_, step, _)| step);
        let mut host = boot_on(1);
        let image = tree(iter::once("one".into()));
        let (_, answers) = runs_in(&mut host, image, 1, &program(&steps, &texts.0));
        for ((what, _, want), said) in rows.iter().zip(&answers) {
            assert_eq!(said, want, "{what}")
        }
        assert_eq!(answers.len(), rows.len());
        stop(host)
    })
}

/// A child holds a folder's position while waiting inside `carrick-files::Node::list`, and another
/// child waits for that position. Sending SIGKILL or SIGQUIT to the holder ends the wait under the
/// position immediately, releases the lock, and lets the waiter finish cleanly.
#[cfg(carrick_planted)]
#[test]
fn a_kill_ends_a_wait_under_the_position() {
    use carrick_files::later::{Op, hold_next};
    const LISTS: u32 = 2;
    const WAITS: u32 = 3;
    const SIGQUIT: u32 = 3;
    const SIGKILL: u32 = 9;
    const LEN: u32 = 1000;
    alone(
        "folders::tests::a_kill_ends_a_wait_under_the_position",
        || {
            let mut host = boot_on(3);
            let to = DATA + PAGE as u32;
            let other = to + 2048;
            let (waits, kills, gone, status) = (DATA + 1024, DATA + 1032, DATA + 1040, DATA + 1048);
            let list = |to| call(SYS_GETDENTS64, [FOLDER, to, LEN]);
            let rows = [
                ("a list", list(other), SIGKILL),
                ("a seek", call(SYS_LSEEK, [FOLDER, 0, SET]), SIGKILL),
                ("a list", list(other), SIGQUIT),
                ("a seek", call(SYS_LSEEK, [FOLDER, 0, SET]), SIGQUIT),
            ];
            for (job, (what, step, signal)) in (1..).zip(rows) {
                let mut texts = Texts::default();
                let path = texts.at("/all");
                let parent = [
                    Step::Load(kills.into()),
                    call(SYS_KILL, [LISTS, signal]),
                    call(SYS_WAIT4, [LISTS, status, 0, 0]),
                    call(SYS_WRITE, [1, status, 4]),
                    call(SYS_WAIT4, [WAITS, status, 0, 0]),
                    call(SYS_WRITE, [1, status, 4]),
                    Step::Load(gone.into()),
                ];
                let both = forks(&[Step::Load(waits.into()), step], &parent);
                let steps = [&[call(SYS_OPEN, [path, 0])], &forks(&[list(to)], &both)[..]].concat();
                let program = file_with(&steps, &texts.0, 2 * PAGE);
                let program = linux_files(Features::default(), &[File::unnamed(&program)]);
                for place in [waits, kills, gone] {
                    host.hold(place.into())
                }
                let hold = hold_next(Op::List);
                let mut slow = Slow::new(ROOM);
                let image = tree((0..10).map(|n| format!("{n}")));
                launch_linux_in(&mut host, image, job, [0, 1, 0], &program);
                slow.serve(&mut host, |_, _| ());
                let at = |host: &Host| {
                    let mut held: Vec<_> = host.held().into_iter().map(|(_, at)| at).collect();
                    held.sort();
                    held
                };
                assert!(hold.arrived(), "{what} ({signal}): holder parked in list");
                assert_eq!(at(&host), [waits, kills].map(u64::from));
                host.let_go(waits.into());
                slow.serve(&mut host, |_, _| ());
                assert_eq!(
                    at(&host),
                    [u64::from(kills)],
                    "{what} ({signal}): waiter blocked on position"
                );
                host.let_go(kills.into());
                slow.serve(&mut host, |_, _| ());
                assert_eq!(
                    at(&host),
                    [u64::from(gone)],
                    "{what} ({signal}): a kill did not end the wait under the position"
                );
                host.let_go(gone.into());
                slow.serve(&mut host, |_, _| ());
                assert_eq!(slow.news.last(), Some(&(job, ENDED)));
                assert_eq!(
                    slow.closed[0],
                    bytes_of(&[signal, 0]),
                    "{what} ({signal}): holder died and waiter finished"
                );
            }
            stop(host)
        },
    )
}

/// Another thread does this and leaves, and its maker goes on with the rest.
fn beside(does: &[Step], rest: &[Step]) -> Vec<Step> {
    const A_THREAD: u32 = 0x1_0f00;
    let over = does.len() as u64 + 2;
    let to_the_rest = Step::Until {
        back: over.wrapping_neg(),
        n: 0,
    };
    [
        &[call(SYS_CLONE, [A_THREAD, 0, 0]), to_the_rest],
        does,
        &[call(SYS_EXIT, [0])],
        rest,
    ]
    .concat()
}
/// SIGTSTP comes to a process whose first thread waits for a folder's turn, where only a kill cuts it short. That one hears of the signal, sleeps
/// on, and doesn't pass it on. So the other thread makes its calls until the first one is back, and only then all stand.
#[test]
fn a_stop_waits_for_whoever_waits_for_a_folder() {
    const LISTS: u32 = 2;
    const WAITS: u32 = 3;
    const SIGTSTP: u32 = 20;
    const SIGCONT: u32 = 18;
    const WUNTRACED: u32 = 2;
    alone(
        "folders::tests::a_stop_waits_for_whoever_waits_for_a_folder",
        || {
            let mut host = boot_on(4);
            let to = DATA + PAGE as u32;
            let status = DATA + 1024;
            let [waits, kills, has_sent, goes_on] = [1032, 1040, 1048, 1056].map(|at| DATA + at);
            let mut texts = Texts::default();
            let path = texts.at("/all");
            let sender = [
                Step::Load(kills.into()),
                call(SYS_KILL, [WAITS, SIGTSTP]),
                Step::Load(has_sent.into()),
                call(SYS_GETPID, []),
                Step::Load(goes_on.into()),
            ];
            let waiter = [Step::Load(waits.into()), call(SYS_LSEEK, [FOLDER, 0, SET])];
            let parent = [
                call(SYS_WAIT4, [WAITS, status, WUNTRACED, 0]),
                call(SYS_WRITE, [1, status, 4]),
                call(SYS_KILL, [WAITS, SIGCONT]),
                call(SYS_WAIT4, [WAITS, status, 0, 0]),
                call(SYS_WRITE, [1, status, 4]),
                call(SYS_WAIT4, [LISTS, status, 0, 0]),
                call(SYS_EXIT_GROUP, [0]),
            ];
            // Or its group would have no tie to the session, and SIGTSTP would do nothing.
            let own_group = [call(SYS_SETPGID, [0, 0])];
            let stops = [&own_group, &beside(&sender, &waiter)[..]].concat();
            let body = forks(
                &[call(SYS_GETDENTS64, [FOLDER, to, 1000])],
                &forks(&stops, &parent),
            );
            let steps = [&[call(SYS_OPEN, [path, 0])], &body[..]].concat();
            let program = file_with(&steps, &texts.0, 2 * PAGE);
            let program = linux_files(Features::default(), &[File::unnamed(&program)]);
            for place in [waits, kills, has_sent, goes_on, to] {
                host.hold(place.into())
            }
            let mut slow = Slow::new(ROOM);
            let image = tree((0..10).map(|n| format!("{n}")));
            launch_linux_in(&mut host, image, 1, [0, 1, 0], &program);
            slow.serve(&mut host, |_, _| ());
            let mut goes = |host: &mut Host, from: Option<u32>| {
                if let Some(from) = from {
                    host.let_go(from.into());
                    slow.serve(host, |_, _| ())
                }
                let mut held: Vec<_> = host.held().into_iter().map(|(_, at)| at).collect();
                held.sort();
                held
            };
            let both = |other: u32| [other, to].map(u64::from);
            assert_eq!(goes(&mut host, None), [waits, kills, to].map(u64::from));
            assert_eq!(goes(&mut host, Some(waits)), both(kills), "it waits");
            // If somebody else takes the stop, this thread stands before its next step or behind it.
            assert_eq!(
                goes(&mut host, Some(kills)),
                both(has_sent),
                "whether the other thread goes on until the first one is back: it has just sent the signal"
            );
            assert_eq!(
                goes(&mut host, Some(has_sent)),
                both(goes_on),
                "whether the other thread goes on until the first one is back"
            );
            goes(&mut host, Some(goes_on));
            assert_eq!(goes(&mut host, Some(to)), [0; 0], "all are through");
            assert_eq!(slow.news.last(), Some(&(1, ENDED)));
            let out: Vec<u8> = slow.closed.iter().flatten().copied().collect();
            assert_eq!(
                out,
                bytes_of(&[SIGTSTP << 8 | 0x7f, 0]),
                "it stopped, and then it ended"
            );
            stop(host)
        },
    )
}

/// Threads 1 and 4 wait for a folder's turn (`lseek`), while thread 5 sleeps in `pause`.
/// All let `SIGUSR1` through: the search passes over the uninterruptible waiters and wakes thread 5 without livelocking.
/// No mistake: fake-CPU witness for `OnlyFatalTakesCaughtSignal` (which uses the fast loom witness so planted runs do not livelock).
#[test]
fn two_wait_for_a_folder_and_one_sleeps() {
    const SIGUSR1: u32 = 10;
    const LEN: u32 = 1000;
    alone(
        "folders::tests::two_wait_for_a_folder_and_one_sleeps",
        || {
            let mut host = boot_on(5);
            let to = DATA + PAGE as u32;
            let (action_at, handled_at) = (DATA + 512, DATA + 600);
            let (one, two, kills) = (DATA + 1024, DATA + 1032, DATA + 1040);
            let _ = mem::take(&mut *ANSWERS.lock().unwrap());
            let mut texts = Texts::default();
            let path = texts.at("/all");
            let seek = call(SYS_LSEEK, [FOLDER, 0, SET]);
            let main = [Step::Load(one.into()), seek];
            let sleeper = [call(SYS_PAUSE, []), call(SYS_WRITE, [1, handled_at, 8])];
            let waiter = [Step::Load(two.into()), seek];
            let threads = beside(&waiter, &beside(&sleeper, &main));
            let killer = [Step::Load(kills.into()), call(SYS_KILL, [1, SIGUSR1])];
            let both = forks(
                &[call(SYS_GETDENTS64, [FOLDER, to, LEN])],
                &forks(&killer, &threads),
            );
            let body = [&[call(SYS_OPEN, [path, 0])], &both[..]].concat();
            let steps = with_handler(SIGUSR1, action_at, handled_at, &body);
            let program = file_with(&steps, &texts.0, 2 * PAGE);
            let program = linux_files(Features::default(), &[File::unnamed(&program)]);
            for place in [one, two, kills, to] {
                host.hold(place.into())
            }
            let mut slow = Slow::new(ROOM);
            launch_linux_in(
                &mut host,
                tree((0..10).map(|n| format!("{n}"))),
                1,
                [0, 1, 0],
                &program,
            );
            let at = |host: &Host| {
                let mut held: Vec<_> = host.held().into_iter().map(|(_, at)| at).collect();
                held.sort();
                held
            };
            slow.serve(&mut host, |_, _| ());
            assert_eq!(at(&host), [one, two, kills, to].map(u64::from));
            host.let_go(one.into());
            host.let_go(two.into());
            slow.serve(&mut host, |_, _| ());
            assert_eq!(at(&host), [kills, to].map(u64::from), "both wait");
            host.let_go(kills.into());
            slow.serve(&mut host, |_, _| ());
            let eintr = no(Errno::EINTR);
            assert!(
                ANSWERS.lock().unwrap().contains(&eintr),
                "the one that sleeps never heard of the signal"
            );
            host.let_go(to.into());
            slow.serve(&mut host, |_, _| ());
            stop(host)
        },
    )
}

/// Listing the root of a mounted tree (`getdents64`) keeps `..` inside the mount's own tree
/// (its own root inode) instead of crossing the mount border to the outer parent folder.
#[test]
fn dots_at_mount_top_stay_in_the_mount() {
    use crate::{
        linux::Linux,
        node::{Mounts, Node},
    };
    use carrick_files::{Name, Writable};
    use carrick_kernel::{
        AllIdle, Cx, Exiting, Finding, Launch, Named, Personality, Real, Roles, ThreadRole,
        Trouble, run,
    };
    use carrick_linux_abi::{FileSystemKind, LINUX, Position};
    use carrick_mem::{Bytes, ImageBytes, Pool, Pooled, Ref};
    use carrick_sync::{Alerts, At, Drain, Top};
    use carrick_wire::{PersonalityName, StartError};
    use core::ops::ControlFlow::Continue;
    use std::sync::atomic::{AtomicBool, Ordering::Relaxed};

    static CHECKED: AtomicBool = AtomicBool::new(false);
    struct CheckDots {
        linux: Linux<Real<FakeCpu>>,
        threads: Pool<CheckThread>,
    }
    struct CheckThread {
        linux: &'static Linux<Real<FakeCpu>>,
        image: ImageBytes,
        inner: Ref<dyn ThreadRole<Real<FakeCpu>>>,
    }
    impl Pooled for CheckDots {
        fn last(&mut self, _: &mut At<'_, Drain>) {}
    }
    impl Pooled for CheckThread {
        fn last(&mut self, _: &mut At<'_, Drain>) {}
    }
    impl Named for CheckDots {
        const NAME: PersonalityName = LINUX;
    }
    impl Personality<Real<FakeCpu>> for CheckDots {
        fn admit(
            &'static self,
            at: &mut At<'_, Top>,
            what: &Launch<Real<FakeCpu>>,
        ) -> Result<Roles<Real<FakeCpu>>, StartError> {
            let Roles { process, thread } = self.linux.admit(at, what)?;
            let wrapped = Ref::new(
                at,
                &self.threads,
                CheckThread {
                    linux: &self.linux,
                    image: what.image.expect("outer image"),
                    inner: thread,
                },
            )?;
            let thread = carrick_mem::as_dyn!(wrapped, dyn ThreadRole<Real<FakeCpu>>);
            Ok(Roles { process, thread })
        }
        fn audit(&self, idle: &mut AllIdle<'_, Real<FakeCpu>>) -> Result<(), Finding> {
            self.linux.audit(idle)
        }
    }
    impl ThreadRole<Real<FakeCpu>> for CheckThread {
        fn load(
            &self,
            cx: &mut Cx<'_, Real<FakeCpu>>,
            payload: &Bytes<Real<FakeCpu>>,
        ) -> Result<(), StartError> {
            let outer_img = self.image;
            let outer_root = Node::root_of(outer_img).expect("outer root");
            let mut mounts = Mounts::new(outer_root.clone(), Writable::No);
            let top = mounts.root();
            let probe = self.linux.thread_with_mounts(
                &mut cx.at,
                payload,
                Mounts::new(outer_root.clone(), Writable::No),
            )?;
            let a_place = mounts
                .lookup_by(
                    &mut crate::load::Steps::new(cx, &probe),
                    &top,
                    Name::new(b"a").expect("a"),
                )
                .expect("lookup a")
                .expect("/a exists");
            mounts
                .mount(
                    &mut cx.at,
                    a_place.clone(),
                    Name::new(b"sub").expect("sub"),
                    None,
                    outer_root,
                    (Writable::No, FileSystemKind::Image),
                )
                .expect("mount on /a/sub");
            let sub = mounts
                .lookup_by(
                    &mut crate::load::Steps::new(cx, &probe),
                    &a_place,
                    Name::new(b"sub").expect("sub"),
                )
                .expect("lookup sub")
                .expect("/a/sub exists");
            assert_ne!(
                a_place.id().nr,
                sub.id().nr,
                "/a and mounted /a/sub have distinct inodes"
            );
            let mounted_thread = self.linux.thread_with_mounts(&mut cx.at, payload, mounts)?;
            let mut dotdot = None;
            let all = (Position::START, super::behind(carrick_files::Mark::LAST));
            let _ = super::entries(cx, &mounted_thread, &sub, all, |_, _, entry| {
                if entry.name == b".." {
                    let nr: Inode = Cursor::new(bytes_of(&entry.head)).take().expect("inode");
                    dotdot = Some(nr.0);
                }
                Continue(())
            })
            .ok()
            .expect("entries on mounted root");
            assert_eq!(
                dotdot,
                Some(sub.id().nr),
                "getdents64 `..` at mount top must stay in the mount's own tree"
            );
            CHECKED.store(true, Relaxed);
            self.inner.load(cx, payload)
        }
        fn syscall(&self, cx: &mut Cx<'_, Real<FakeCpu>>, imm: u16) {
            self.inner.syscall(cx, imm)
        }
        fn trouble(&self, cx: &mut Cx<'_, Real<FakeCpu>>, trouble: Trouble) {
            self.inner.trouble(cx, trouble)
        }
        fn attention(&self, cx: &mut Cx<'_, Real<FakeCpu>>, alerts: Alerts) {
            self.inner.attention(cx, alerts)
        }
        fn ending(&self, cx: &mut Exiting<'_, Real<FakeCpu>>) {
            self.inner.ending(cx)
        }
    }

    alone(
        "folders::tests::dots_at_mount_top_stay_in_the_mount",
        || {
            CHECKED.store(false, Relaxed);
            let about = About {
                user: Uid(0),
                group: Gid(0),
                mode: Mode(0o755),
                modified: WallTime(0),
            };
            let path = |p: &str| TreePath::new(p).expect("path");
            let mut outer = Packer::new();
            outer.folder(&path("/a"), about).expect("/a");
            outer.folder(&path("/a/sub"), about).expect("/a/sub");

            let mut host = hosted::boot_with(1, 16 * 1024 * 1024, |record, cpu| {
                run::<FakeCpu>(record, cpu, |kinds, at| {
                    let linux = Linux::new(kinds, at)?;
                    let threads = Pool::new::<Real<FakeCpu>>();
                    kinds.add(at, CheckDots { linux, threads })
                })
            });
            let _ = runs_in(&mut host, outer, 1, &program(&[], &[]));
            assert!(CHECKED.load(Relaxed), "mount-top getdents64 check ran");
            stop(host)
        },
    )
}

/// Whole program on the fake CPU: forks 70 children (leaving them unreaped so PIDs 2..=71 fill
/// the table past `PROC_SCAN_LIMIT = 64`), then lists `/proc/71/task` with `getdents64`.
/// Portion 1 scans PIDs 1..=64 and returns an empty portion (`More(65)`); `getdents64` must
/// breathe and continue so `"71"` is emitted.
#[test]
fn proc_task_getdents64_continues_past_empty_portions() {
    alone(
        "folders::tests::proc_task_getdents64_continues_past_empty_portions",
        || {
            let mut texts = Texts::default();
            let path_71 = texts.at("/proc/71/task");
            let path_1 = texts.at("/proc/1/task");
            let buf = DATA + PAGE as u32;
            let mut steps = forks(&[], &[]);
            // Repeat the 3-step fork+child-exit 69 more times -> 70 unreaped children (PIDs 2..=71).
            steps.push(Step::Repeat { back: 3, times: 69 });
            // List /proc/71/task (hits an empty portion across PIDs 1..=64 before finding 71).
            steps.push(call(SYS_OPEN, [path_71, 0]));
            steps.push(call(SYS_GETDENTS64, [3, buf, 4096]));
            steps.push(call(SYS_WRITE, [1, buf, 4096]));
            steps.push(call(SYS_CLOSE, [3]));
            // Also list /proc/1/task (finds 1 in portion 1, then hits an empty portion across 2..=71).
            steps.push(call(SYS_OPEN, [path_1, 0]));
            steps.push(call(SYS_GETDENTS64, [3, buf, 4096]));
            steps.push(call(SYS_CLOSE, [3]));

            let program = file_with(&steps, &texts.0, 2 * PAGE);
            let program = linux_files(Features::default(), &[File::unnamed(&program)]);
            let mut host = boot_on(1);
            let (out, answers) = runs_in(&mut host, tree(core::iter::empty()), 1, &program);
            let n71 = answers[answers.len() - 6];
            let n1 = answers[answers.len() - 2];
            assert!(n71 > 0, "getdents64 /proc/71/task returned {n71}");
            assert!(n1 > 0, "getdents64 /proc/1/task returned {n1}");
            let got = entries(&out[..n71 as usize]);
            let listed = names(&got);
            assert!(
                listed.contains(&"71"),
                "/proc/71/task must list 71 after empty portion, got {listed:?}"
            );
            stop(host)
        },
    )
}

/// A real kill arrives during a long `getdents64` on `/proc` with 120 children on 1 CPU.
/// Because `Node::list_made` caps non-empty portions per call (`MAX_PORTIONS = 8`), `getdents64`
/// breathes and hears the kill instead of running to the end of the listing.
#[test]
fn proc_long_list_is_killed() {
    alone("folders::tests::proc_long_list_is_killed", || {
        const KIDS: usize = 120;
        let mut texts = Texts::default();
        let path = texts.at("/proc");
        let to = DATA + PAGE as u32;
        let room = 32 * (KIDS as u32 + 16);
        let mut steps = forks(&[], &[]);
        steps.push(Step::Repeat {
            back: 3,
            times: (KIDS - 1) as u64,
        });
        steps.push(call(SYS_OPEN, [path, 0]));
        steps.push(call(SYS_GETDENTS64, [3, to, room]));
        let program = file_with(&steps, &texts.0, PAGE + room as usize);
        let program = linux_files(Features::default(), &[File::unnamed(&program)]);
        let mut host = boot_on(1);
        // 8 portions * 12 entries = 96 entries (~2.3 KiB); hold after 3 KiB so the kill must be
        // heard on a breathe after MAX_PORTIONS.
        let soon = to + 3072;
        let news = killed_at(
            &mut host,
            tree(core::iter::empty()),
            1,
            &program,
            &[to],
            soon,
            "a /proc list",
        );
        assert_eq!(news, [News::Loaded, News::Ended(KILLED)]);
        stop(host)
    })
}

/// A list ends at the name that was the last one at its first read *(records: `list_places`, `list_and_change`)*. So a program that makes a new name for each
/// one that it gets comes to an end. In a folder that has gone there is no list at all *(record: `removed_folders`)*.
#[test]
fn what_is_new_comes_in_the_next_list() {
    alone("folders::tests::what_is_new_comes_in_the_next_list", || {
        const O_DIRECTORY: u32 = 0o200000;
        // A head of 19 bytes, and a name of up to 4 and a zero.
        const ONE: u32 = 24;
        let mut host = boot_on(1);
        let mut texts = Texts::default();
        let [here, a, b, c, d, gone] = [".", "a", "b", "c", "d", "gone"].map(|name| texts.at(name));
        let makes = |name| call(SYS_MKDIR, [name, 0o755]);
        let opens = |name| call(SYS_OPEN, [name, O_DIRECTORY]);
        let one = call(SYS_GETDENTS64, [3, DATA + PAGE as u32, ONE]);
        let all = call(SYS_GETDENTS64, [3, DATA + PAGE as u32, PAGE as u32]);
        let goes_to = |place| call(SYS_LSEEK, [3, place, 0]);
        let next = i64::from(ONE);
        let rows = [
            ("a folder", makes(a), 0),
            ("the list", opens(here), 3),
            ("one that came after the open", makes(b), 0),
            ("the first", one, next),
            ("the second", one, next),
            ("the third", one, next),
            ("one that came after the first read", makes(c), 0),
            ("the last", one, next),
            ("there is no new one", one, NO_MORE),
            ("nor later", all, NO_MORE),
            ("from the beginning", goes_to(0), 0),
            ("the new one too", all, 5 * next),
            ("and another one", makes(d), 0),
            ("from the middle", goes_to(2), 2),
            ("the same as before", all, 3 * next),
            ("it closes", call(SYS_CLOSE, [3]), 0),
            ("a list", opens(here), 3),
            ("that begins in the middle", goes_to(2), 2),
            ("all that is there", all, 4 * next),
            ("it closes too", call(SYS_CLOSE, [3]), 0),
            ("a folder that goes", makes(gone), 0),
            ("somebody has it", opens(gone), 3),
            ("it goes", call(SYS_RMDIR, [gone]), 0),
            ("what was in it", all, no(Errno::ENOENT)),
        ];
        each_says(&mut host, (mount_image(), 1), &rows, &texts);
        stop(host)
    })
}
